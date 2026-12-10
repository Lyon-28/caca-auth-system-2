import json
import logging
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import Request
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache
from app.models import AuditLog, Tenant, utcnow
from app.models import Session as UserSession
from app.security import client_ip

logger = logging.getLogger("caca.logs")
AUDIT_HOOKS: list = []


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        payload.update(getattr(record, "extra_data", {}))
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def setup_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    logging.getLogger("uvicorn.access").disabled = True


def log_event(logger_obj: logging.Logger, level: int, message: str, **data) -> None:
    logger_obj.log(level, message, extra={"extra_data": data})


def register_audit_hook(hook) -> None:
    AUDIT_HOOKS.append(hook)


def write_audit(
    db: DbSession,
    tenant_id: str | None,
    user_id: str | None,
    event: str,
    request: Request | None = None,
    details: dict | None = None,
) -> None:
    ip = client_ip(request) if request is not None else None
    request_id = getattr(request.state, "request_id", None) if request is not None else None
    payload = details or {}
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=user_id,
            event=event,
            ip=ip,
            request_id=request_id,
            details=payload,
        )
    )
    log_event(
        logging.getLogger("caca.audit"),
        logging.INFO,
        event,
        tenant_id=tenant_id,
        user_id=user_id,
        ip=ip,
        request_id=request_id,
        details=payload,
    )
    for hook in AUDIT_HOOKS:
        try:
            hook(db, tenant_id, user_id, event, ip, request_id, payload)
        except Exception:
            logger.exception("audit hook failed")


def audit_dict(row: AuditLog) -> dict:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "user_id": row.user_id,
        "event": row.event,
        "ip": row.ip,
        "request_id": row.request_id,
        "details": row.details or {},
        "created_at": row.created_at.isoformat(),
    }


def siem_request(rows: list[dict]):
    provider = settings.siem_provider.lower()
    key = settings.siem_api_key
    if not provider or not key:
        return None
    if provider == "datadog":
        url = settings.siem_url or f"https://http-intake.logs.{settings.siem_site}/api/v2/logs"
        headers = {"DD-API-KEY": key, "Content-Type": "application/json"}
        body = [
            {"ddsource": "caca-auth", "service": "caca-auth", "ddtags": f"tenant:{row['tenant_id']}", "message": row["event"], **row}
            for row in rows
        ]
        return url, headers, body
    if provider == "axiom":
        url = settings.siem_url or f"https://api.axiom.co/v1/datasets/{settings.siem_dataset}/ingest"
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        return url, headers, [{"_time": row["created_at"], **row} for row in rows]
    if provider == "betterstack":
        url = settings.siem_url or "https://in.logs.betterstack.com"
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        return url, headers, [{"dt": row["created_at"], "message": row["event"], **row} for row in rows]
    return None


def siem_enabled() -> bool:
    return siem_request([]) is not None


def ship_siem(rows: list[dict]) -> bool:
    spec = siem_request(rows)
    if spec is None:
        return True
    url, headers, body = spec
    try:
        response = httpx.post(url, headers=headers, content=json.dumps(body, default=str), timeout=10)
    except httpx.HTTPError:
        return False
    return response.status_code < 300


def recent_days(count: int) -> list[str]:
    today = utcnow()
    return [(today - timedelta(days=offset)).strftime("%Y%m%d") for offset in range(count)]


def counter_series(prefix: str, days: int = 7) -> list[dict]:
    return [{"date": day, "value": int(cache.get(f"{prefix}:{day}") or 0)} for day in reversed(recent_days(days))]


def count_event(db: DbSession, event: str, since: datetime, tenant_id: str | None) -> int:
    stmt = select(func.count(AuditLog.id)).where(AuditLog.event == event, AuditLog.created_at >= since)
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    return db.scalar(stmt) or 0


def active_users(db: DbSession, since: datetime, tenant_id: str | None) -> int:
    stmt = select(func.count(distinct(AuditLog.user_id))).where(
        AuditLog.event == "login_success", AuditLog.created_at >= since, AuditLog.user_id.is_not(None)
    )
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    return db.scalar(stmt) or 0


def metrics_summary(db: DbSession, tenant_id: str | None = None) -> dict:
    cache_key = f"metrics:sum:{tenant_id or 'all'}"
    cached = cache.get(cache_key)
    if cached:
        return json.loads(cached)
    now = utcnow()
    day = now - timedelta(days=1)
    week = now - timedelta(days=7)
    month = now - timedelta(days=30)
    registered = count_event(db, "user_registered", month, tenant_id)
    verified = count_event(db, "email_verified", month, tenant_id)
    success_day = count_event(db, "login_success", day, tenant_id)
    failed_day = count_event(db, "login_failed", day, tenant_id)
    success_week = count_event(db, "login_success", week, tenant_id)
    failed_week = count_event(db, "login_failed", week, tenant_id)
    methods_stmt = select(AuditLog.details).where(AuditLog.event == "login_success", AuditLog.created_at >= month)
    sessions_stmt = select(UserSession.created_at, UserSession.revoked_at, UserSession.last_active_at).where(
        UserSession.created_at >= month
    )
    if tenant_id:
        methods_stmt = methods_stmt.where(AuditLog.tenant_id == tenant_id)
        sessions_stmt = sessions_stmt.where(UserSession.tenant_id == tenant_id)
    methods = Counter()
    for details in db.scalars(methods_stmt.limit(50000)).all():
        methods[(details or {}).get("method", "unknown")] += 1
    durations = []
    for created, revoked, last_active in db.execute(sessions_stmt.limit(5000)).all():
        end = revoked or last_active
        if end is not None:
            durations.append(max((end - created).total_seconds(), 0))
    tenant_ids = [tenant_id] if tenant_id else db.scalars(select(Tenant.id)).all()
    api_usage = []
    for item in reversed(recent_days(7)):
        total = sum(int(cache.get(f"usage:req:{tid}:{item}") or 0) for tid in tenant_ids)
        api_usage.append({"date": item, "value": total})
    result = {
        "generated_at": now.isoformat(),
        "dau": active_users(db, day, tenant_id),
        "mau": active_users(db, month, tenant_id),
        "registrations_30d": registered,
        "email_verified_30d": verified,
        "registration_conversion_rate": round(min(verified / registered, 1.0), 4) if registered else None,
        "login_success_24h": success_day,
        "login_failed_24h": failed_day,
        "login_success_rate_24h": round(success_day / (success_day + failed_day), 4) if success_day + failed_day else None,
        "login_success_7d": success_week,
        "login_failed_7d": failed_week,
        "auth_methods": [{"method": name, "count": count} for name, count in methods.most_common()],
        "average_session_seconds": round(sum(durations) / len(durations), 1) if durations else None,
        "api_usage_7d": api_usage,
        "errors_7d": counter_series("metrics:errors"),
        "ui_fallback_7d": counter_series("metrics:ui_fallback"),
    }
    cache.set(cache_key, json.dumps(result, default=str), ex=60)
    return result


def daily_series(db: DbSession, tenant_id: str | None, days: int) -> list[dict]:
    since = utcnow() - timedelta(days=days)
    day_col = func.date(AuditLog.created_at)
    stmt = (
        select(day_col, AuditLog.event, func.count(AuditLog.id))
        .where(
            AuditLog.created_at >= since,
            AuditLog.event.in_(("user_registered", "login_success", "login_failed")),
        )
        .group_by(day_col, AuditLog.event)
    )
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    table: dict = {}
    for day, event, count in db.execute(stmt).all():
        entry = table.setdefault(str(day), {"date": str(day), "user_registered": 0, "login_success": 0, "login_failed": 0})
        entry[event] = count
    return [table[key] for key in sorted(table)]
