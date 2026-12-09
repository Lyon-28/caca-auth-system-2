import asyncio
import hashlib
import logging
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.access import auto_block, ip_decision, ip_rules_stale, load_ip_rules, quota_guard
from app.config import settings
from app.db import SessionLocal, cache, engine
from app.jobs import start_scheduler
from app.logs import log_event, setup_logging
from app.models import Tenant, utcnow
from app.providers import env
from app.routers import admin, auth, identities, login_methods, mfa, sso, tenant, users
from app.schemas import AppError, error_body, ok
from app.security import client_ip

logger = logging.getLogger("caca.app")
access_logger = logging.getLogger("caca.access")

BASE_DIR = Path(__file__).resolve().parent.parent
REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.\-]{8,64}$")
HTTP_ERROR_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    429: "rate_limited",
}
STARTED_AT = time.time()
maintenance_state = {"value": False, "checked_at": 0.0}
QUIET_PREFIXES = ("/health", "/static", "/files")


def run_migrations() -> None:
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BASE_DIR / "alembic"))
    command.upgrade(config, "head")


def ensure_default_tenant() -> None:
    if settings.mode != "single":
        return
    with SessionLocal() as db:
        existing = db.scalar(select(Tenant).where(Tenant.slug == settings.default_tenant_slug))
        if existing is not None:
            return
        tenant_row = Tenant(
            name=settings.default_tenant_name,
            slug=settings.default_tenant_slug,
            client_id="caca_" + secrets.token_hex(12),
            client_secret_hash=hashlib.sha256(secrets.token_urlsafe(32).encode("utf-8")).hexdigest(),
            plan="unlimited",
        )
        db.add(tenant_row)
        db.commit()
        log_event(logger, logging.INFO, "default tenant created", client_id=tenant_row.client_id)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging(settings.log_level)
    if settings.auto_migrate:
        run_migrations()
    ensure_default_tenant()
    await run_in_threadpool(load_ip_rules)
    stop = start_scheduler() if settings.scheduler_enabled else None
    yield
    if stop is not None:
        stop.set()


app = FastAPI(title=settings.app_name, version=settings.app_version, lifespan=lifespan)


def error_response(request: Request, status_code: int, code: str, message: str, details=None, headers=None):
    request_id = getattr(request.state, "request_id", None)
    merged = dict(headers or {})
    if request_id:
        merged["X-Request-ID"] = request_id
    return JSONResponse(
        status_code=status_code,
        content=error_body(code, message, details, request_id),
        headers=merged,
    )


async def maintenance_enabled() -> bool:
    if settings.maintenance_mode:
        return True
    now = time.monotonic()
    if now - maintenance_state["checked_at"] > 5:
        value = await run_in_threadpool(cache.get, "maintenance:enabled")
        maintenance_state["value"] = value == "1"
        maintenance_state["checked_at"] = now
    return maintenance_state["value"]


def maintenance_details() -> tuple[str, int]:
    message = cache.get("maintenance:message") or "Service is under maintenance, please try again later"
    retry = cache.get("maintenance:retry")
    return message, int(retry) if retry else settings.maintenance_retry_after


@app.middleware("http")
async def maintenance_guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/health") or path.startswith("/admin") or request.method == "OPTIONS":
        return await call_next(request)
    if not await maintenance_enabled():
        return await call_next(request)
    if client_ip(request) in settings.maintenance_ip_list:
        return await call_next(request)
    message, retry_after = await run_in_threadpool(maintenance_details)
    return error_response(
        request,
        503,
        "maintenance",
        message,
        {"retry_after": retry_after},
        {"Retry-After": str(retry_after)},
    )


@app.middleware("http")
async def ip_guard(request: Request, call_next):
    if request.url.path.startswith("/health") or request.method == "OPTIONS":
        return await call_next(request)
    if ip_rules_stale():
        await run_in_threadpool(load_ip_rules)
    if ip_decision(client_ip(request)) == "block":
        return error_response(request, 403, "ip_blocked", "Access from this IP address is blocked")
    return await call_next(request)


def record_traffic(path: str, status_code: int, ip: str, tenant_id: str | None) -> None:
    day = utcnow().strftime("%Y%m%d")
    if tenant_id:
        cache.incr(f"usage:req:{tenant_id}:{day}", ex=9 * 86400)
    if status_code >= 500:
        cache.incr(f"metrics:errors:{day}", ex=9 * 86400)
    if status_code == 429 or (status_code in (401, 403) and path.startswith("/auth/")):
        count = cache.incr(f"ipf:{ip}", ex=600)
        if count == settings.ip_auto_block_threshold:
            auto_block(ip, settings.ip_auto_block_minutes, "too many failed or limited requests")


@app.middleware("http")
async def request_context(request: Request, call_next):
    incoming = request.headers.get("x-request-id", "")
    request_id = incoming if REQUEST_ID_PATTERN.fullmatch(incoming) else uuid.uuid4().hex
    request.state.request_id = request_id
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    ip = client_ip(request)
    tenant_id = getattr(request.state, "tenant_id", None)
    log_event(
        access_logger,
        logging.INFO,
        "request",
        method=request.method,
        path=request.url.path,
        status=response.status_code,
        duration_ms=duration_ms,
        ip=ip,
        request_id=request_id,
        tenant_id=tenant_id,
    )
    if not request.url.path.startswith(QUIET_PREFIXES):
        asyncio.get_running_loop().run_in_executor(
            None, record_traffic, request.url.path, response.status_code, ip, tenant_id
        )
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "Retry-After"],
)


@app.exception_handler(AppError)
async def handle_app_error(request: Request, exc: AppError):
    return error_response(request, exc.status_code, exc.code, exc.message, exc.details, exc.headers)


@app.exception_handler(StarletteHTTPException)
async def handle_http_error(request: Request, exc: StarletteHTTPException):
    code = HTTP_ERROR_CODES.get(exc.status_code, f"http_{exc.status_code}")
    return error_response(request, exc.status_code, code, str(exc.detail), None, dict(exc.headers or {}))


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError):
    fields = [
        {
            "field": ".".join(str(part) for part in item["loc"] if part != "body"),
            "message": item["msg"],
            "type": item["type"],
        }
        for item in exc.errors()
    ]
    return error_response(request, 400, "validation_error", "Request validation failed", {"fields": fields})


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception):
    logger.exception("unhandled error")
    return error_response(request, 500, "internal_error", "Internal server error")


@app.get("/health", tags=["health"])
async def health(request: Request):
    maintenance = await maintenance_enabled()
    return ok(
        request,
        {
            "status": "maintenance" if maintenance else "ok",
            "mode": settings.mode,
            "version": settings.app_version,
            "uptime_seconds": int(time.time() - STARTED_AT),
        },
    )


@app.get("/health/db", tags=["health"])
def health_db(request: Request):
    start = time.perf_counter()
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        raise AppError(503, "db_unavailable", "Database is unreachable")
    return ok(request, {"status": "ok", "response_time_ms": round((time.perf_counter() - start) * 1000, 2)})


@app.get("/health/redis", tags=["health"])
def health_redis(request: Request):
    result = cache.health()
    if not result["ok"]:
        raise AppError(503, "redis_unavailable", "Redis is unreachable", {"backend": result["backend"]})
    return ok(request, {"status": "ok", **result})


guard = [Depends(quota_guard)]
app.include_router(auth.router, dependencies=guard)
app.include_router(login_methods.router, dependencies=guard)
app.include_router(sso.router)
app.include_router(users.router)
app.include_router(users.terms_router)
app.include_router(identities.router, dependencies=guard)
app.include_router(mfa.router, dependencies=guard)
app.include_router(mfa.login_router, dependencies=guard)
app.include_router(tenant.router)
app.include_router(tenant.server_router)
app.include_router(admin.router)
app.mount("/files", StaticFiles(directory=env("LOCAL_STORAGE_DIR", "uploads"), check_dir=False), name="files")
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static"), check_dir=False), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=settings.port)