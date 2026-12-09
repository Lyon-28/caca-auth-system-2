import logging
import math
import threading
import time

import httpx
import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings

logger = logging.getLogger("caca.db")


def normalize_url(url: str) -> str:
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def build_engine():
    url = normalize_url(settings.database_url)
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url, pool_size=5, max_overflow=10, pool_pre_ping=True, pool_recycle=300)


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class MemoryBackend:
    def __init__(self):
        self.data: dict[str, tuple[str, float | None]] = {}
        self.lock = threading.Lock()

    def _get(self, key):
        item = self.data.get(key)
        if item is None:
            return None
        if item[1] is not None and item[1] <= time.time():
            del self.data[key]
            return None
        return item[0]

    def _purge(self):
        now = time.time()
        for key in [k for k, (_, exp) in self.data.items() if exp is not None and exp <= now]:
            del self.data[key]

    def cmd(self, *args):
        op = str(args[0]).upper()
        with self.lock:
            if op == "PING":
                return "PONG"
            if op == "GET":
                return self._get(args[1])
            if op == "SET":
                if len(self.data) > 20000:
                    self._purge()
                expires = None
                if len(args) >= 5 and str(args[3]).upper() == "EX":
                    expires = time.time() + int(args[4])
                self.data[args[1]] = (str(args[2]), expires)
                return "OK"
            if op == "DEL":
                removed = 0
                for key in args[1:]:
                    if self._get(key) is not None:
                        del self.data[key]
                        removed += 1
                return removed
            if op == "INCR":
                key = args[1]
                current = self._get(key)
                number = int(current or 0) + 1
                expires = self.data[key][1] if current is not None else None
                self.data[key] = (str(number), expires)
                return number
            if op == "EXPIRE":
                key = args[1]
                current = self._get(key)
                if current is None:
                    return 0
                self.data[key] = (current, time.time() + int(args[2]))
                return 1
            if op == "TTL":
                key = args[1]
                if self._get(key) is None:
                    return -2
                expires = self.data[key][1]
                if expires is None:
                    return -1
                return max(math.ceil(expires - time.time()), 0)
        raise ValueError(f"unsupported command {op}")


class TcpBackend:
    def __init__(self, url: str):
        self.client = redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_timeout=3,
            socket_connect_timeout=3,
            health_check_interval=30,
        )

    def cmd(self, *args):
        return self.client.execute_command(*args)


class RestBackend:
    def __init__(self, url: str, token: str):
        self.client = httpx.Client(
            base_url=url.rstrip("/"),
            headers={"Authorization": f"Bearer {token}"},
            timeout=3.0,
        )

    def cmd(self, *args):
        response = self.client.post("/", json=[str(item) for item in args])
        response.raise_for_status()
        body = response.json()
        if "error" in body:
            raise RuntimeError(body["error"])
        return body.get("result")


class Cache:
    def __init__(self, url: str, token: str):
        self.memory = MemoryBackend()
        if not url:
            self.primary = None
            self.kind = "memory"
        elif url.startswith("http://") or url.startswith("https://"):
            self.primary = RestBackend(url, token)
            self.kind = "rest"
        else:
            self.primary = TcpBackend(url)
            self.kind = "tcp"

    def _run(self, *args):
        if self.primary is not None:
            try:
                return self.primary.cmd(*args)
            except Exception as exc:
                logger.warning("cache backend error, using memory fallback: %s", exc)
        return self.memory.cmd(*args)

    def get(self, key: str):
        return self._run("GET", key)

    def set(self, key: str, value, ex: int | None = None):
        args = ["SET", key, value]
        if ex:
            args += ["EX", int(ex)]
        return self._run(*args)

    def delete(self, *keys: str):
        return self._run("DEL", *keys)

    def incr(self, key: str, ex: int | None = None) -> int:
        number = int(self._run("INCR", key))
        if ex and number == 1:
            self._run("EXPIRE", key, int(ex))
        return number

    def expire(self, key: str, seconds: int):
        return self._run("EXPIRE", key, int(seconds))

    def ttl(self, key: str) -> int:
        return int(self._run("TTL", key))

    def exists(self, key: str) -> bool:
        return self.get(key) is not None

    def health(self) -> dict:
        start = time.perf_counter()
        if self.primary is None:
            return {"backend": "memory", "ok": True, "response_time_ms": 0.0}
        try:
            self.primary.cmd("PING")
            healthy = True
        except Exception:
            healthy = False
        return {
            "backend": self.kind,
            "ok": healthy,
            "response_time_ms": round((time.perf_counter() - start) * 1000, 2),
        }


cache = Cache(settings.redis_url, settings.redis_rest_token)