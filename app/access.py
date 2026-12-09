import ipaddress
import json
import re
import socket
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import SessionLocal, cache, get_db
from app.logs import write_audit
from app.models import ApiKey, IpRule, Tenant, Webhook, new_id, utcnow
from app.schemas import AppError
from app.security import (
    AuthContext,
    bearer_scheme,
    client_ip,
    decode_access_token,
    enforce_rate_limit,
    fingerprint,
    generate_token,
    get_auth,
    get_tenant,
    require_verified,
    sha256_hex,
    unauthorized,
)

PERMISSIONS = {
    "owner": {"*"},
    "admin": {
        "users:*",
        "apikeys:*",
        "webhooks:*",
        "tenant:*",
        "templates:*",
        "sso:*",
        "audit:read",
        "profile:*",
        "data:*",
    },
    "moderator": {"users:read", "users:block", "audit:read", "profile:*", "data:*"},
    "user": {"profile:*", "data:*"},
    "anonymous": {"profile:read"},
}

PLANS = {
    "free": {"otp_monthly": 100, "api_rate": "60/60", "max_api_keys": 2, "max_webhooks": 2},
    "pro": {"otp_monthly": 5000, "api_rate": "300/60", "max_api_keys": 10, "max_webhooks": 10},
    "business": {"otp_monthly": 50000, "api_rate": "1200/60", "max_api_keys": 50, "max_webhooks": 50},
    "unlimited": {"otp_monthly": 0, "api_rate": "6000/60", "max_api_keys": 200, "max_webhooks": 100},
}

API_SCOPES = ("users:read", "auth:verify", "audit:read", "config:read")

WEBHOOK_EVENTS = (
    "login_failed_repeated",
    "account_locked",
    "account_unlocked",
    "identity_added",
    "identity_removed",
    "logout_all",
    "api_key_suspicious",
    "wa_number_blocked",
    "providers_all_failed",
    "suspicious_activity",
)

EVENT_MAP = {
    "account_locked": "account_locked",
    "account_unlocked": "account_unlocked",
    "identity_added": "identity_added",
    "identity_removed": "identity_removed",
    "logout_all": "logout_all",
    "api_key_suspicious": "api_key_suspicious",
    "wa_number_blocked": "wa_number_blocked",
    "otp_delivered_via_ui": "providers_all_failed",
    "verification_delivery_failed": "providers_all_failed",
    "suspicious_activity": "suspicious_activity",
}

SEND_PATHS = re.compile(
    r"^/(auth/otp/request|auth/magic-link/request|auth/mfa/send|auth/mfa/telegram/send|mfa/reauth/send"
    r"|users/me/identities(/[^/]+/(resend|change))?)$"
)


def has_permission(role: str, permission: str) -> bool:
    granted = PERMISSIONS.get(role, set())
    if "*" in granted or permission in granted:
        return True
    return f"{permission.split(':')[0]}:*" in granted


def require_permission(permission: str):
    def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if not has_permission(ctx.user.role, permission):
            raise AppError(403, "forbidden", "You do not have permission to perform this action")
        if permission.endswith(":write") and "write:data" not in str(ctx.payload.get("scope", "")).split():
            raise AppError(403, "insufficient_scope", "The access token scope does not allow this action")
        return ctx

    return dependency


def require_scope(scope: str):
    def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if scope not in str(ctx.payload.get("scope", "")).split():
            raise AppError(403, "insufficient_scope", "The access token scope does not allow this action")
        return ctx

    return dependency


def require_verified_permission(permission: str):
    inner = require_permission(permission)

    def dependency(ctx: AuthContext = Depends(inner), db: DbSession = Depends(get_db)) -> AuthContext:
        return require_verified(ctx, db)

    return dependency


def plan_limits(tenant: Tenant) -> dict:
    name = "unlimited" if settings.mode == "single" else tenant.plan
    limits = dict(PLANS.get(name, PLANS["free"]))
    override = (tenant.options or {}).get("quota")
    if isinstance(override, dict):
        for key, value in override.items():
            if key in limits:
                limits[key] = value
    return limits


def otp_usage(tenant_id: str, period: str | None = None) -> int:
    period = period or utcnow().strftime("%Y%m")
    return int(cache.get(f"quota:otp:{tenant_id}:{period}") or 0)


def resolve_tenant(request: Request, db: DbSession) -> Tenant | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        try:
            payload = decode_access_token(header[7:].strip())
            return db.get(Tenant, payload["tid"])
        except AppError:
            pass
    try:
        return get_tenant(request, db)
    except AppError:
        return None


def quota_guard(request: Request, db: DbSession = Depends(get_db)) -> None:
    if request.method != "POST" or not SEND_PATHS.match(request.url.path):
        return
    tenant = resolve_tenant(request, db)
    if tenant is None:
        return
    limits = plan_limits(tenant)
    enforce_rate_limit("plan_send", tenant.id, str(limits["api_rate"]))
    cap = int(limits.get("otp_monthly") or 0)
    if cap and otp_usage(tenant.id) >= cap:
        raise AppError(
            429, "quota_exceeded", "The monthly message quota for this tenant has been reached", {"limit": cap}
        )


class IpRules:
    def __init__(self):
        self.lock = threading.Lock()
        self.items: list = []
        self.loaded_at = 0.0


ip_rules = IpRules()


def ip_rules_stale() -> bool:
    return time.monotonic() - ip_rules.loaded_at > 10


def invalidate_ip_rules() -> None:
    ip_rules.loaded_at = 0.0


def load_ip_rules() -> None:
    try:
        with SessionLocal() as db:
            rows = db.scalars(
                select(IpRule).where(or_(IpRule.expires_at.is_(None), IpRule.expires_at > utcnow()))
            ).all()
    except Exception:
        ip_rules.loaded_at = time.monotonic()
        return
    items = []
    for row in rows:
        try:
            items.append((ipaddress.ip_network(row.ip, strict=False), row.kind))
        except ValueError:
            continue
    with ip_rules.lock:
        ip_rules.items = items
        ip_rules.loaded_at = time.monotonic()


def ip_decision(ip: str) -> str | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    verdict = None
    with ip_rules.lock:
        items = list(ip_rules.items)
    for network, kind in items:
        if address in network:
            if kind == "allow":
                return "allow"
            verdict = "block"
    return verdict


def auto_block(ip: str, minutes: int, reason: str) -> bool:
    try:
        if not ipaddress.ip_address(ip).is_global:
            return False
    except ValueError:
        return False
    if ip_rules_stale():
        load_ip_rules()
    if ip_decision(ip) is not None:
        return False
    with SessionLocal() as db:
        db.add(IpRule(ip=ip, kind="block", reason=reason[:200], auto=True, expires_at=utcnow() + timedelta(minutes=minutes)))
        write_audit(db, None, None, "ip_auto_blocked", None, {"ip_fp": fingerprint(ip), "minutes": minutes})
        db.commit()

    load_ip_rules()
    return True


def assert_public_https(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("the URL must use HTTPS")
    if parsed.username or parsed.password:
        raise ValueError("the URL must not contain credentials")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("the URL could not be resolved") from exc
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("the URL is not publicly reachable")


def tenant_webhooks(db: DbSession, tenant_id: str) -> list[dict]:
    key = f"wh:list:{tenant_id}"
    cached = cache.get(key)
    if cached is not None:
        return json.loads(cached)
    rows = db.scalars(select(Webhook).where(Webhook.tenant_id == tenant_id, Webhook.active.is_(True))).all()
    data = [{"id": row.id, "events": list(row.events or [])} for row in rows]
    cache.set(key, json.dumps(data), ex=60)
    return data


def invalidate_webhooks(tenant_id: str) -> None:
    cache.delete(f"wh:list:{tenant_id}")


def create_key_pair(
    db: DbSession,
    tenant_id: str,
    name: str,
    scopes: list[str],
    expires_at: datetime | None,
    rate_limit: str | None,
    created_by: str | None,
) -> tuple[str, list[tuple[ApiKey, str]]]:
    group = new_id()
    items = []
    for kind in ("sk", "pk"):
        raw = generate_token(f"caca-{kind}_", 32)
        row = ApiKey(
            tenant_id=tenant_id,
            group_id=group,
            kind=kind,
            name=name,
            prefix=raw[:16],
            key_hash=sha256_hex(raw),
            scopes=list(scopes) if kind == "sk" else ["config:read"],
            rate_limit=rate_limit,
            expires_at=expires_at,
            created_by=created_by,
        )
        db.add(row)
        items.append((row, raw))
    db.flush()
    return group, items


def key_status(row: ApiKey) -> str:
    if row.revoked_at is not None:
        return "revoked"
    if row.expires_at is not None and row.expires_at <= utcnow():
        return "expired"
    return "active"


def key_out(row: ApiKey) -> dict:
    return {
        "id": row.id,
        "group_id": row.group_id,
        "kind": row.kind,
        "name": row.name,
        "prefix": row.prefix,
        "scopes": row.scopes,
        "rate_limit": row.rate_limit,
        "status": key_status(row),
        "expires_at": row.expires_at,
        "revoked_at": row.revoked_at,
        "last_used_at": row.last_used_at,
        "created_at": row.created_at,
    }


class ApiKeyContext:
    def __init__(self, key: ApiKey, tenant: Tenant):
        self.key = key
        self.tenant = tenant


def api_key_auth(*scopes: str, kinds: tuple = ("sk",)):
    def dependency(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
        db: DbSession = Depends(get_db),
    ) -> ApiKeyContext:
        raw = credentials.credentials if credentials is not None else request.headers.get("x-api-key", "")
        if not raw.startswith("caca-"):
            raise unauthorized("invalid_api_key", "A valid API key is required")
        row = db.scalar(select(ApiKey).where(ApiKey.key_hash == sha256_hex(raw)))
        if row is None or key_status(row) != "active":
            raise unauthorized("invalid_api_key", "A valid API key is required")
        if row.kind not in kinds:
            raise AppError(403, "wrong_key_type", "This API key type cannot be used for this endpoint")
        missing = [item for item in scopes if item not in (row.scopes or [])]
        if missing:
            raise AppError(403, "insufficient_scope", "The API key scope does not allow this action", {"required": missing})
        tenant = db.get(Tenant, row.tenant_id)
        if tenant is None or tenant.status != "active":
            raise AppError(403, "tenant_inactive", "This tenant is not active")
        limit = row.rate_limit or str(plan_limits(tenant)["api_rate"])
        enforce_rate_limit("apikey", row.id, limit)
        ip = client_ip(request)
        if cache.incr(f"akip:{row.id}:{fingerprint(ip)}", ex=600) == 1:
            distinct_ips = cache.incr(f"akipc:{row.id}", ex=600)
            if distinct_ips > 5 and cache.incr(f"aks:{row.id}", ex=3600) == 1:
                write_audit(db, tenant.id, None, "api_key_suspicious", request, {"key_id": row.id, "distinct_ips": distinct_ips})
        now = utcnow()
        if row.last_used_at is None or (now - row.last_used_at).total_seconds() > 60:
            row.last_used_at = now
        write_audit(db, tenant.id, None, "api_key_used", request, {"key_id": row.id, "path": request.url.path})
        db.commit()
        request.state.tenant_id = tenant.id
        return ApiKeyContext(row, tenant)

    return dependency
