import asyncio
import logging

from app import jobs
from app.db import cache
from app.main import app

logger = logging.getLogger("caca.appwrite")

LOOP = asyncio.new_event_loop()
LIFESPAN = app.router.lifespan_context(app)
STATE = {"started": False}


def read(obj, *names, default=None):
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return default


def start() -> None:
    if not STATE["started"]:
        LOOP.run_until_complete(LIFESPAN.__aenter__())
        STATE["started"] = True


def request_body(req) -> bytes:
    binary = read(req, "body_binary", "bodyBinary")
    if isinstance(binary, (bytes, bytearray)):
        return bytes(binary)
    text = read(req, "body_raw", "bodyRaw", default="")
    return text.encode("utf-8") if isinstance(text, str) else b""


def build_scope(req) -> dict:
    headers = [(str(key).lower().encode("latin-1"), str(value).encode("latin-1")) for key, value in (req.headers or {}).items()]
    path = read(req, "path", default="/") or "/"
    query = read(req, "query_string", "queryString", default="") or ""
    host = str(read(req, "host", default="localhost"))
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": str(req.method).upper(),
        "scheme": str(read(req, "scheme", default="https")),
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "root_path": "",
        "headers": headers,
        "client": ((req.headers or {}).get("x-forwarded-for", "0.0.0.0").split(",")[-1].strip() or "0.0.0.0", 0),
        "server": (host, 443),
    }


async def call_app(req) -> tuple[int, list, bytes]:
    body = request_body(req)
    sent = {"done": False}
    result = {"status": 500, "headers": [], "chunks": []}

    async def receive():
        if not sent["done"]:
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            result["status"] = message["status"]
            result["headers"] = message.get("headers", [])
        elif message["type"] == "http.response.body":
            result["chunks"].append(message.get("body", b""))

    await app(build_scope(req), receive, send)
    return result["status"], result["headers"], b"".join(result["chunks"])


def run_jobs() -> None:
    for name, interval, func in jobs.JOBS:
        try:
            if cache.incr(f"job:lock:{name}", ex=max(interval - 1, 1)) == 1:
                func()
        except Exception:
            logger.exception("job failed: %s", name)


def main(context):
    start()
    headers = context.req.headers or {}
    if str(headers.get("x-appwrite-trigger", "")).lower() == "schedule":
        run_jobs()
        return context.res.json({"ok": True})
    status, raw_headers, body = LOOP.run_until_complete(call_app(context.req))
    merged = {}
    for key, value in raw_headers:
        merged[key.decode("latin-1")] = value.decode("latin-1")
    return context.res.binary(body, status, merged)