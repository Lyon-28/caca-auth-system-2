import hmac
import ipaddress
import json
import logging
import time
import uuid
from collections import deque
from datetime import datetime, timedelta
from typing import Literal

import bcrypt
import jwt
from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator
from sqlalchemy import delete, event, func, inspect, or_, select, text
from sqlalchemy.orm import Session as DbSession

from app.access import PLANS, invalidate_ip_rules, plan_limits
from app.config import settings
from app.db import SessionLocal, cache, engine, get_db
from app.jobs import purge_complete
from app.logs import audit_dict, daily_series, metrics_summary, ship_siem, siem_enabled, write_audit
from app.models import (
    ApiKey,
    AuditLog,
    BackupCode,
    IpRule,
    Session,
    Tenant,
    User,
    UserIdentity,
    Webhook,
    default_methods,
    utcnow,
)
from app.providers import ALIASES, DEFAULT_ORDERS, provider_health, remove_file
from app.providers import router as provider_router
from app.routers.otp import notify_user_email
from app.schemas import AppError, check_password_strength, ok
from app.security import (
    bearer_scheme,
    client_ip,
    enforce_rate_limit,
    fingerprint,
    generate_token,
    hash_password,
    ip_limiter,
    revoke_all_sessions,
    revoke_session,
    sha256_hex,
    unauthorized,
)

logger = logging.getLogger("caca.admin")

ROLES = ("owner", "admin", "moderator", "user")
ASSIGNABLE_ROLES = ("user", "moderator", "admin")
USER_STATUSES = ("active", "blocked", "disabled")
ALERT_EVENTS = (
    "otp_delivered_via_ui",
    "verification_delivery_failed",
    "wa_number_blocked",
    "ip_auto_blocked",
    "api_key_suspicious",
    "suspicious_activity",
    "account_locked",
)
SLOW_QUERIES: deque = deque(maxlen=50)

router = APIRouter(prefix="/admin", tags=["admin"])
secured = APIRouter(dependencies=[Depends(lambda: None)])


@event.listens_for(engine, "before_cursor_execute")
def start_query_timer(conn, cursor, statement, parameters, context, executemany):
    conn.info.setdefault("query_start", []).append(time.perf_counter())


@event.listens_for(engine, "after_cursor_execute")
def stop_query_timer(conn, cursor, statement, parameters, context, executemany):
    stack = conn.info.get("query_start")
    if not stack:
        return
    elapsed = (time.perf_counter() - stack.pop()) * 1000
    if elapsed >= settings.slow_query_ms:
        SLOW_QUERIES.append(
            {"ms": round(elapsed, 1), "statement": " ".join(statement.split())[:300], "at": utcnow().isoformat()}
        )


def create_admin_token() -> tuple[str, int]:
    now = int(time.time())
    ttl = settings.admin_token_ttl_minutes * 60
    payload = {
        "iss": settings.jwt_issuer,
        "sub": "platform-owner",
        "typ": "admin",
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256"), ttl


def get_admin(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    if credentials is None:
        raise unauthorized("missing_token", "Authorization header with a Bearer token is required")
    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "jti", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise unauthorized("token_expired", "Admin token has expired")
    except jwt.InvalidTokenError:
        raise unauthorized("invalid_token", "Admin token is invalid")
    if payload.get("typ") != "admin":
        raise unauthorized("invalid_token", "Admin token is invalid")
    if cache.get(f"bl:jti:{payload['jti']}"):
        raise unauthorized("token_revoked", "Admin token has been revoked")
    enforce_rate_limit("admin_api", payload["jti"], "600/60")
    return payload


secured = APIRouter(dependencies=[Depends(get_admin)])


def admin_password_ok(candidate: str) -> bool:
    stored = settings.admin_password
    if stored.startswith("$2"):
        try:
            return bcrypt.checkpw(candidate.encode("utf-8"), stored.encode("utf-8"))
        except ValueError:
            return False
    return hmac.compare_digest(candidate.encode("utf-8"), stored.encode("utf-8"))


def admin_audit(db: DbSession, request: Request, event_name: str, tenant_id=None, user_id=None, details=None) -> None:
    write_audit(db, tenant_id, user_id, event_name, request, {"actor": "platform_admin", **(details or {})})


def like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def users_out(db: DbSession, users: list[User]) -> list[dict]:
    ids = [item.id for item in users]
    rows = (
        db.scalars(
            select(UserIdentity).where(UserIdentity.user_id.in_(ids), UserIdentity.type.in_(("email", "phone")))
        ).all()
        if ids
        else []
    )
    by_user: dict = {}
    for row in sorted(rows, key=lambda item: (not item.is_primary, item.created_at)):
        by_user.setdefault(row.user_id, {}).setdefault(row.type, row)
    output = []
    for user in users:
        email = by_user.get(user.id, {}).get("email")
        phone = by_user.get(user.id, {}).get("phone")
        output.append(
            {
                "id": user.id,
                "tenant_id": user.tenant_id,
                "name": user.name,
                "role": user.role,
                "status": user.status,
                "is_anonymous": user.is_anonymous,
                "mfa_enabled": user.mfa_enabled,
                "email": email.value if email else None,
                "email_verified": bool(email and email.verified_at),
                "phone": phone.value if phone else None,
                "created_at": user.created_at,
                "last_login_at": user.last_login_at,
                "locked_until": user.locked_until,
                "deletion_scheduled_at": user.deletion_scheduled_at,
            }
        )
    return output


def list_users(db, tenant_id, q, status, role, page, per_page) -> tuple[list[dict], int]:
    stmt = select(User).where(User.deleted_at.is_(None))
    if tenant_id:
        stmt = stmt.where(User.tenant_id == tenant_id)
    if status:
        stmt = stmt.where(User.status == status)
    if role:
        stmt = stmt.where(User.role == role)
    if q:
        pattern = like_escape(q.strip().lower())
        identity_ids = select(UserIdentity.user_id).where(UserIdentity.value.ilike(f"{pattern}%", escape="\\"))
        stmt = stmt.where(
            or_(User.id == q.strip(), User.name.ilike(f"%{pattern}%", escape="\\"), User.id.in_(identity_ids))
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(User.created_at.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    return users_out(db, list(rows)), total


class ActionIn(BaseModel):
    role: Literal["owner", "admin", "moderator", "user"] | None = None


ACTIONS = Literal["block", "unblock", "unlock", "reset_mfa", "activate", "logout_all", "set_role"]


def apply_user_action(db, request, user: User, action: str, role: str | None, platform: bool, actor_id: str | None) -> str:
    if user.role == "owner" and not platform:
        raise AppError(403, "forbidden", "This account cannot be modified")
    if actor_id and user.id == actor_id and action in ("block", "set_role", "reset_mfa"):
        raise AppError(409, "self_action", "You cannot perform this action on your own account")
    details = {"by": "platform_admin" if platform else actor_id}
    if action == "block":
        user.status = "blocked"
        revoke_all_sessions(db, user.id, user.tenant_id, "blocked_by_admin")
        name = "account_blocked"
    elif action == "unblock":
        if user.status != "blocked":
            raise AppError(409, "not_blocked", "This account is not blocked")
        user.status = "active"
        name = "account_unblocked"
    elif action == "unlock":
        user.failed_attempts = 0
        user.locked_until = None
        name = "account_unlocked"
    elif action == "reset_mfa":
        user.mfa_enabled = False
        user.mfa_secret = None
        db.execute(delete(BackupCode).where(BackupCode.user_id == user.id))
        name = "mfa_reset"
    elif action == "activate":
        if user.status != "disabled":
            raise AppError(409, "not_disabled", "This account is not deactivated")
        user.status = "active"
        user.deactivated_at = None
        user.deletion_scheduled_at = None
        name = "account_reactivated"
    elif action == "logout_all":
        details["sessions_revoked"] = revoke_all_sessions(db, user.id, user.tenant_id, "logout_all_by_admin")
        name = "logout_all"
    else:
        allowed = ROLES if platform else ASSIGNABLE_ROLES
        if role is None or role not in allowed or user.is_anonymous:
            raise AppError(400, "invalid_role", "The requested role is not allowed for this account")
        user.role = role
        details["role"] = role
        name = "role_changed"
    write_audit(db, user.tenant_id, user.id, name, request, details)
    return name


def send_unlock_notice(tenant_id: str, user_id: str) -> None:
    from app.routers.mfa import primary_identity

    with SessionLocal() as db:
        tenant = db.get(Tenant, tenant_id)
        user = db.get(User, user_id)
        if tenant is None or user is None:
            return
        identity = primary_identity(db, user, "email")
        if identity is not None:
            locale = user.locale if user.locale in ("id", "en") else "id"
            notify_user_email(tenant, identity.value, "account_unlocked", locale, name=user.name or "")


def session_row(item: Session) -> dict:
    return {
        "id": item.id,
        "tenant_id": item.tenant_id,
        "user_id": item.user_id,
        "device_name": item.device_name,
        "ip": item.ip,
        "location": item.location,
        "auth_method": item.auth_method,
        "created_at": item.created_at,
        "last_active_at": item.last_active_at,
        "expires_at": item.expires_at,
        "revoked_at": item.revoked_at,
        "revoked_reason": item.revoked_reason,
    }


def query_audit(db, tenant_id, user_id, event_name, ip, since, until, page, per_page) -> tuple[list[dict], int]:
    stmt = select(AuditLog)
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    if user_id:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if event_name:
        stmt = stmt.where(AuditLog.event == event_name)
    if ip:
        stmt = stmt.where(AuditLog.ip == ip)
    if since:
        stmt = stmt.where(AuditLog.created_at >= since)
    if until:
        stmt = stmt.where(AuditLog.created_at <= until)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(AuditLog.created_at.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    return [audit_dict(row) for row in rows], total


def safe_options(options: dict | None) -> dict:
    data = json.loads(json.dumps(options or {}, default=str))
    oauth = data.get("oauth")
    if isinstance(oauth, dict):
        data["oauth"] = {key: {"client_id": value.get("client_id")} for key, value in oauth.items() if isinstance(value, dict)}
    providers = data.get("sso_providers")
    if isinstance(providers, dict):
        data["sso_providers"] = sorted(providers)
    return data


def tenant_out(tenant: Tenant) -> dict:
    return {
        "id": tenant.id,
        "name": tenant.name,
        "slug": tenant.slug,
        "client_id": tenant.client_id,
        "plan": tenant.plan,
        "status": tenant.status,
        "redirect_uris": tenant.redirect_uris,
        "enabled_methods": tenant.enabled_methods,
        "ui_otp_fallback": tenant.ui_otp_fallback,
        "options": safe_options(tenant.options),
        "limits": plan_limits(tenant),
        "created_at": tenant.created_at,
    }


def valid_uri(value: str) -> str:
    from urllib.parse import urlparse

    parsed = urlparse(value)
    if parsed.fragment or not parsed.netloc:
        raise ValueError("invalid redirect URI")
    if parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")):
        return value
    raise ValueError("redirect URIs must use HTTPS or localhost HTTP")


class TenantSettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    redirect_uris: list[str] | None = Field(default=None, max_length=20)
    enabled_methods: list[str] | None = None
    ui_otp_fallback: bool | None = None
    app_name: str | None = Field(default=None, min_length=1, max_length=60)
    default_locale: Literal["id", "en"] | None = None
    link_base_url: str | None = Field(default=None, max_length=300)
    terms_enforced: bool | None = None
    provider_order: dict[str, list[str]] | None = None

    @field_validator("redirect_uris")
    @classmethod
    def check_uris(cls, value):
        return None if value is None else [valid_uri(item) for item in value]

    @field_validator("enabled_methods")
    @classmethod
    def check_methods(cls, value):
        if value is None:
            return None
        unknown = [item for item in value if item not in default_methods()]
        if unknown:
            raise ValueError("unknown methods: " + ", ".join(unknown))
        return list(dict.fromkeys(value))

    @field_validator("link_base_url")
    @classmethod
    def check_link(cls, value):
        if value is None:
            return None
        if not value.startswith("https://"):
            raise ValueError("link_base_url must use HTTPS")
        return value

    @field_validator("provider_order")
    @classmethod
    def check_order(cls, value):
        if value is None:
            return None
        for kind, names in value.items():
            if kind not in DEFAULT_ORDERS or len(names) > 30:
                raise ValueError("invalid provider order")
            allowed = set(provider_router.registry.get(kind, {})) | set(ALIASES)
            if any(name not in allowed for name in names):
                raise ValueError("unknown provider in order")
        return value


class WaPoolIn(BaseModel):
    mode: Literal["shared", "dedicated"] = "shared"
    meta: list[str] = Field(default_factory=list, max_length=50)
    sidecar: list[str] = Field(default_factory=list, max_length=50)


class QuotaIn(BaseModel):
    otp_monthly: int | None = Field(default=None, ge=0)
    api_rate: str | None = Field(default=None, pattern=r"^\d+/\d+$")
    max_api_keys: int | None = Field(default=None, ge=0, le=1000)
    max_webhooks: int | None = Field(default=None, ge=0, le=1000)


class TenantPlatformIn(TenantSettingsIn):
    plan: Literal["free", "pro", "business", "unlimited"] | None = None
    status: Literal["active", "suspended"] | None = None
    wa_pool: WaPoolIn | None = None
    quota: QuotaIn | None = None


def apply_tenant_patch(tenant: Tenant, data: dict, platform: bool) -> None:
    for key in ("name",):
        if data.get(key) is not None:
            setattr(tenant, key, data[key])
    if data.get("redirect_uris") is not None:
        tenant.redirect_uris = data["redirect_uris"]
    if data.get("enabled_methods") is not None:
        tenant.enabled_methods = data["enabled_methods"]
    if "ui_otp_fallback" in data:
        tenant.ui_otp_fallback = data["ui_otp_fallback"]
    options = dict(tenant.options or {})
    for key in ("app_name", "default_locale", "link_base_url", "terms_enforced"):
        if key in data:
            if data[key] is None:
                options.pop(key, None)
            else:
                options[key] = data[key]
    if data.get("provider_order") is not None:
        options["provider_order"] = data["provider_order"]
    if platform:
        if data.get("plan") is not None:
            tenant.plan = data["plan"]
        if data.get("status") is not None:
            tenant.status = data["status"]
        if data.get("wa_pool") is not None:
            options["wa_pool"] = data["wa_pool"]
        if data.get("quota") is not None:
            merged = dict(options.get("quota") or {})
            merged.update({key: value for key, value in data["quota"].items() if value is not None})
            options["quota"] = merged
    tenant.options = options


class AdminLoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)


class TenantCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    plan: Literal["free", "pro", "business", "unlimited"] = "free"
    redirect_uris: list[str] = Field(default_factory=list, max_length=20)
    admin_email: EmailStr | None = None
    admin_password: str | None = Field(default=None, max_length=128)

    @field_validator("redirect_uris")
    @classmethod
    def check_uris(cls, value):
        return [valid_uri(item) for item in value]

    @model_validator(mode="after")
    def check_admin(self):
        if bool(self.admin_email) != bool(self.admin_password):
            raise ValueError("admin_email and admin_password must be provided together")
        if self.admin_password:
            issues = check_password_strength(self.admin_password)
            if issues:
                raise ValueError("admin_password " + ", ".join(issues))
        return self


class IpRuleIn(BaseModel):
    ip: str = Field(min_length=3, max_length=64)
    kind: Literal["allow", "block"]
    reason: str | None = Field(default=None, max_length=200)
    expires_in_minutes: int | None = Field(default=None, ge=1, le=525600)


class MaintenanceIn(BaseModel):
    enabled: bool
    message: str | None = Field(default=None, max_length=200)
    retry_after: int | None = Field(default=None, ge=1, le=86400)


class OrderIn(BaseModel):
    order: list[str] = Field(min_length=1, max_length=30)


class WaBlockIn(BaseModel):
    minutes: int | None = Field(default=1440, ge=1, le=43200)


@router.post("/login")
def admin_login(
    request: Request,
    body: AdminLoginIn,
    db: DbSession = Depends(get_db),
    _: None = Depends(ip_limiter("admin_login", "rate_admin_login")),
):
    if not settings.admin_email or not settings.admin_password:
        raise AppError(503, "admin_disabled", "The admin account is not configured")
    email_ok = hmac.compare_digest(body.email.strip().lower().encode("utf-8"), settings.admin_email.strip().lower().encode("utf-8"))
    password_ok = admin_password_ok(body.password)
    if not (email_ok and password_ok):
        admin_audit(db, request, "admin_login_failed")
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid email or password")
    token, ttl = create_admin_token()
    admin_audit(db, request, "admin_login")
    db.commit()
    return ok(request, {"access_token": token, "token_type": "Bearer", "expires_in": ttl})


@secured.post("/logout")
def admin_logout(request: Request, payload: dict = Depends(get_admin)):
    cache.set(f"bl:jti:{payload['jti']}", "1", ex=max(int(payload["exp"]) - int(time.time()), 1))
    return ok(request, {"logged_out": True})


@secured.get("/users")
def admin_users(
    request: Request,
    tenant_id: str | None = Query(None),
    q: str | None = Query(None, max_length=100),
    status: str | None = Query(None),
    role: str | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    db: DbSession = Depends(get_db),
):
    items, total = list_users(db, tenant_id, q, status, role, page, per_page)
    return ok(request, {"users": items}, meta={"page": page, "per_page": per_page, "total": total})


@secured.get("/users/{user_id}")
def admin_user_detail(user_id: str, request: Request, db: DbSession = Depends(get_db)):
    user = db.scalar(select(User).where(User.id == user_id, User.deleted_at.is_(None)))
    if user is None:
        raise AppError(404, "user_not_found", "User not found")
    identities = db.scalars(select(UserIdentity).where(UserIdentity.user_id == user.id)).all()
    active = db.scalar(
        select(func.count(Session.id)).where(
            Session.user_id == user.id, Session.revoked_at.is_(None), Session.expires_at > utcnow()
        )
    )
    return ok(
        request,
        {
            "user": users_out(db, [user])[0],
            "identities": [
                {
                    "id": item.id,
                    "type": item.type,
                    "value": item.value,
                    "verified_at": item.verified_at,
                    "verified_via": item.verified_via,
                    "is_primary": item.is_primary,
                }
                for item in identities
                if not item.type.endswith("_released")
            ],
            "active_sessions": active,
        },
    )


@secured.post("/users/{user_id}/{action}")
def admin_user_action(
    user_id: str,
    action: ACTIONS,
    request: Request,
    background: BackgroundTasks,
    body: ActionIn | None = None,
    db: DbSession = Depends(get_db),
):
    user = db.scalar(select(User).where(User.id == user_id, User.deleted_at.is_(None)))
    if user is None:
        raise AppError(404, "user_not_found", "User not found")
    name = apply_user_action(db, request, user, action, body.role if body else None, True, None)
    db.commit()
    if name == "account_unlocked":
        background.add_task(send_unlock_notice, user.tenant_id, user.id)
    return ok(request, {"user": users_out(db, [user])[0]})


@secured.delete("/users/{user_id}")
def admin_user_delete(
    user_id: str, request: Request, background: BackgroundTasks, db: DbSession = Depends(get_db)
):
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise AppError(404, "user_not_found", "User not found")
    tenant_id = user.tenant_id
    refs = purge_complete(db, user)
    admin_audit(db, request, "user_deleted_by_admin", tenant_id, None, {"user_id": user_id})
    db.commit()
    for ref in refs:
        background.add_task(remove_file, ref)
    return ok(request, {"deleted": True})


@secured.get("/sessions")
def admin_sessions(
    request: Request,
    tenant_id: str | None = Query(None),
    user_id: str | None = Query(None),
    active_only: bool = Query(True),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    db: DbSession = Depends(get_db),
):
    stmt = select(Session)
    if tenant_id:
        stmt = stmt.where(Session.tenant_id == tenant_id)
    if user_id:
        stmt = stmt.where(Session.user_id == user_id)
    if active_only:
        stmt = stmt.where(Session.revoked_at.is_(None), Session.expires_at > utcnow())
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Session.last_active_at.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    return ok(
        request, {"sessions": [session_row(item) for item in rows]}, meta={"page": page, "per_page": per_page, "total": total}
    )


@secured.delete("/sessions/{session_id}")
def admin_revoke_session(session_id: str, request: Request, db: DbSession = Depends(get_db)):
    sess = db.get(Session, session_id)
    if sess is None:
        raise AppError(404, "session_not_found", "Session not found")
    revoke_session(db, sess, "revoked_by_admin")
    admin_audit(db, request, "session_revoked", sess.tenant_id, sess.user_id, {"session_id": sess.id})
    db.commit()
    return ok(request, {"revoked": True})


@secured.get("/tenants")
def admin_tenants(
    request: Request,
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    db: DbSession = Depends(get_db),
):
    total = db.scalar(select(func.count(Tenant.id))) or 0
    rows = db.scalars(select(Tenant).order_by(Tenant.created_at.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    counts = dict(
        db.execute(
            select(User.tenant_id, func.count(User.id))
            .where(User.deleted_at.is_(None), User.tenant_id.in_([row.id for row in rows]))
            .group_by(User.tenant_id)
        ).all()
    ) if rows else {}
    items = [{**tenant_out(row), "user_count": counts.get(row.id, 0)} for row in rows]
    return ok(request, {"tenants": items}, meta={"page": page, "per_page": per_page, "total": total})


@secured.post("/tenants")
def admin_tenant_create(request: Request, body: TenantCreateIn, db: DbSession = Depends(get_db)):
    if db.scalar(select(Tenant.id).where(Tenant.slug == body.slug)) is not None:
        raise AppError(409, "slug_taken", "This slug is already used")
    secret = generate_token("cts_", 32)
    tenant = Tenant(
        name=body.name,
        slug=body.slug,
        client_id="caca_" + uuid.uuid4().hex[:24],
        client_secret_hash=sha256_hex(secret),
        plan=body.plan,
        redirect_uris=body.redirect_uris,
    )
    db.add(tenant)
    db.flush()
    admin_user = None
    if body.admin_email:
        admin_user = User(tenant_id=tenant.id, name="Admin", password_hash=hash_password(body.admin_password), role="admin")
        db.add(admin_user)
        db.flush()
        db.add(
            UserIdentity(
                tenant_id=tenant.id,
                user_id=admin_user.id,
                type="email",
                value=str(body.admin_email).strip().lower(),
                verified_at=utcnow(),
                verified_via="provider",
                is_primary=True,
            )
        )
    admin_audit(db, request, "tenant_created", tenant.id, None, {"slug": body.slug})
    db.commit()
    return ok(
        request,
        {"tenant": tenant_out(tenant), "client_secret": secret, "admin_user_id": admin_user.id if admin_user else None},
        status_code=201,
    )


def load_tenant(db: DbSession, tenant_id: str) -> Tenant:
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise AppError(404, "tenant_not_found", "Tenant not found")
    return tenant


@secured.get("/tenants/{tenant_id}")
def admin_tenant_detail(tenant_id: str, request: Request, db: DbSession = Depends(get_db)):
    tenant = load_tenant(db, tenant_id)
    users = db.scalar(select(func.count(User.id)).where(User.tenant_id == tenant.id, User.deleted_at.is_(None)))
    keys = db.scalar(select(func.count(ApiKey.id)).where(ApiKey.tenant_id == tenant.id, ApiKey.revoked_at.is_(None)))
    hooks = db.scalar(select(func.count(Webhook.id)).where(Webhook.tenant_id == tenant.id))
    return ok(request, {"tenant": tenant_out(tenant), "stats": {"users": users, "api_keys": keys, "webhooks": hooks}})


@secured.patch("/tenants/{tenant_id}")
def admin_tenant_patch(tenant_id: str, request: Request, body: TenantPlatformIn, db: DbSession = Depends(get_db)):
    tenant = load_tenant(db, tenant_id)
    data = body.model_dump(exclude_unset=True)
    apply_tenant_patch(tenant, data, True)
    admin_audit(db, request, "tenant_updated", tenant.id, None, {"fields": sorted(data)})
    db.commit()
    return ok(request, {"tenant": tenant_out(tenant)})


@secured.post("/tenants/{tenant_id}/rotate-secret")
def admin_tenant_rotate(tenant_id: str, request: Request, db: DbSession = Depends(get_db)):
    tenant = load_tenant(db, tenant_id)
    secret = generate_token("cts_", 32)
    tenant.client_secret_hash = sha256_hex(secret)
    admin_audit(db, request, "tenant_secret_rotated", tenant.id)
    db.commit()
    return ok(request, {"client_id": tenant.client_id, "client_secret": secret})


@secured.get("/ip-rules")
def ip_rule_list(request: Request, db: DbSession = Depends(get_db)):
    rows = db.scalars(select(IpRule).order_by(IpRule.created_at.desc()).limit(500)).all()
    return ok(
        request,
        {
            "rules": [
                {
                    "id": row.id,
                    "ip": row.ip,
                    "kind": row.kind,
                    "reason": row.reason,
                    "auto": row.auto,
                    "expires_at": row.expires_at,
                    "created_at": row.created_at,
                }
                for row in rows
            ]
        },
    )


@secured.post("/ip-rules")
def ip_rule_create(request: Request, body: IpRuleIn, db: DbSession = Depends(get_db)):
    try:
        network = ipaddress.ip_network(body.ip.strip(), strict=False)
    except ValueError:
        raise AppError(400, "invalid_ip", "The IP address or CIDR range is not valid")
    if body.kind == "block":
        try:
            if ipaddress.ip_address(client_ip(request)) in network:
                raise AppError(409, "self_block", "This rule would block your own IP address")
        except ValueError:
            pass
    row = IpRule(
        ip=str(network),
        kind=body.kind,
        reason=body.reason,
        expires_at=utcnow() + timedelta(minutes=body.expires_in_minutes) if body.expires_in_minutes else None,
    )
    db.add(row)
    admin_audit(db, request, "ip_rule_created", None, None, {"kind": body.kind, "ip_fp": fingerprint(str(network))})
    db.commit()
    invalidate_ip_rules()
    return ok(request, {"id": row.id, "ip": row.ip, "kind": row.kind}, status_code=201)


@secured.delete("/ip-rules/{rule_id}")
def ip_rule_delete(rule_id: str, request: Request, db: DbSession = Depends(get_db)):
    row = db.get(IpRule, rule_id)
    if row is None:
        raise AppError(404, "rule_not_found", "Rule not found")
    db.delete(row)
    admin_audit(db, request, "ip_rule_deleted", None, None, {"ip_fp": fingerprint(row.ip)})
    db.commit()
    invalidate_ip_rules()
    return ok(request, {"deleted": True})


@secured.get("/audit")
def admin_audit_list(
    request: Request,
    tenant_id: str | None = Query(None),
    user_id: str | None = Query(None),
    event_name: str | None = Query(None, alias="event"),
    ip: str | None = Query(None),
    since: datetime | None = Query(None),
    until: datetime | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    db: DbSession = Depends(get_db),
):
    items, total = query_audit(db, tenant_id, user_id, event_name, ip, since, until, page, per_page)
    return ok(request, {"events": items}, meta={"page": page, "per_page": per_page, "total": total})


@secured.get("/audit/export")
def admin_audit_export(
    tenant_id: str | None = Query(None),
    since: datetime | None = Query(None),
    limit: int = Query(1000, ge=1, le=10000),
    format: Literal["json", "ndjson"] = Query("ndjson"),
    db: DbSession = Depends(get_db),
):
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    if since:
        stmt = stmt.where(AuditLog.created_at >= since)
    rows = [audit_dict(row) for row in db.scalars(stmt).all()]
    if format == "json":
        return Response(json.dumps(rows, default=str), media_type="application/json")
    return Response("\n".join(json.dumps(row, default=str) for row in rows), media_type="application/x-ndjson")


@secured.post("/siem/test")
def siem_test(request: Request):
    if not siem_enabled():
        raise AppError(409, "siem_not_configured", "No SIEM provider is configured")
    sample = {
        "id": uuid.uuid4().hex,
        "tenant_id": None,
        "user_id": None,
        "event": "siem_test",
        "ip": None,
        "request_id": getattr(request.state, "request_id", None),
        "details": {},
        "created_at": utcnow().isoformat(),
    }
    delivered = ship_siem([sample])
    return ok(request, {"delivered": delivered, "provider": settings.siem_provider})


@secured.get("/alerts")
def admin_alerts(request: Request, db: DbSession = Depends(get_db)):
    rows = db.scalars(
        select(AuditLog).where(AuditLog.event.in_(ALERT_EVENTS)).order_by(AuditLog.created_at.desc()).limit(100)
    ).all()
    return ok(request, {"alerts": [audit_dict(row) for row in rows]})


@secured.get("/metrics")
def admin_metrics(request: Request, tenant_id: str | None = Query(None), db: DbSession = Depends(get_db)):
    return ok(request, {"metrics": metrics_summary(db, tenant_id)})


@secured.get("/stats/series")
def admin_series(
    request: Request,
    tenant_id: str | None = Query(None),
    days: int = Query(30, ge=1, le=90),
    db: DbSession = Depends(get_db),
):
    return ok(request, {"series": daily_series(db, tenant_id, days)})


@secured.get("/maintenance")
def maintenance_status(request: Request):
    return ok(
        request,
        {
            "enabled": settings.maintenance_mode or cache.get("maintenance:enabled") == "1",
            "forced_by_env": settings.maintenance_mode,
            "message": cache.get("maintenance:message"),
            "retry_after": int(cache.get("maintenance:retry") or settings.maintenance_retry_after),
        },
    )


@secured.post("/maintenance")
def maintenance_set(request: Request, body: MaintenanceIn, db: DbSession = Depends(get_db)):
    cache.set("maintenance:enabled", "1" if body.enabled else "0")
    if body.message:
        cache.set("maintenance:message", body.message)
    else:
        cache.delete("maintenance:message")
    if body.retry_after:
        cache.set("maintenance:retry", str(body.retry_after))
    else:
        cache.delete("maintenance:retry")
    admin_audit(db, request, "maintenance_changed", None, None, {"enabled": body.enabled})
    db.commit()
    return ok(request, {"enabled": body.enabled, "forced_by_env": settings.maintenance_mode})


@secured.get("/providers")
def admin_providers(request: Request):
    orders = {kind: provider_router.order_for(kind, None) for kind in DEFAULT_ORDERS}
    return ok(request, {**provider_health(), "orders": orders})


@secured.put("/providers/{kind}/order")
def provider_order_set(kind: str, request: Request, body: OrderIn, db: DbSession = Depends(get_db)):
    if kind not in DEFAULT_ORDERS:
        raise AppError(404, "unknown_kind", "Unknown provider kind")
    allowed = set(provider_router.registry.get(kind, {})) | set(ALIASES)
    unknown = [name for name in body.order if name not in allowed]
    if unknown:
        raise AppError(400, "unknown_provider", "Unknown providers in the order", {"providers": unknown})
    cache.set(f"cfg:order:{kind}", json.dumps(body.order))
    admin_audit(db, request, "provider_order_changed", None, None, {"kind": kind})
    db.commit()
    return ok(request, {"kind": kind, "order": body.order})


@secured.delete("/providers/{kind}/order")
def provider_order_reset(kind: str, request: Request):
    if kind not in DEFAULT_ORDERS:
        raise AppError(404, "unknown_kind", "Unknown provider kind")
    cache.delete(f"cfg:order:{kind}")
    return ok(request, {"kind": kind, "order": provider_router.order_for(kind, None)})


@secured.post("/providers/{name}/circuit/reset")
def provider_circuit_reset(name: str, request: Request):
    cache.delete(f"cb:open:{name}", f"cb:fail:{name}")
    return ok(request, {"reset": True})


@secured.post("/wa/{provider}/{number_id}/{action}")
def wa_number_action(
    provider: Literal["sidecar", "meta"],
    number_id: str,
    action: Literal["block", "unblock"],
    request: Request,
    body: WaBlockIn | None = None,
    db: DbSession = Depends(get_db),
):
    key = f"wa:blocked:{provider}:{number_id}"
    if action == "block":
        cache.set(key, "1", ex=(body.minutes if body else 1440) * 60)
    else:
        cache.delete(key)
    admin_audit(db, request, f"wa_number_{action}ed", None, None, {"provider": provider, "number": number_id})
    db.commit()
    return ok(request, {"provider": provider, "number": number_id, "action": action})


def table_names() -> list[str]:
    return sorted(inspect(engine).get_table_names())


def count_rows(db: DbSession, name: str) -> int:
    return db.scalar(text(f'SELECT COUNT(*) FROM "{name}"')) or 0


def table_size(db: DbSession, name: str) -> int | None:
    if engine.dialect.name != "postgresql":
        return None
    return db.scalar(text("SELECT pg_total_relation_size(CAST(:name AS regclass))"), {"name": f'"{name}"'})


def database_size(db: DbSession) -> int | None:
    if engine.dialect.name == "postgresql":
        return db.scalar(text("SELECT pg_database_size(current_database())"))
    if engine.dialect.name == "sqlite":
        return db.scalar(text("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()"))
    return None


def engine_version(db: DbSession) -> str:
    if engine.dialect.name == "postgresql":
        return str(db.scalar(text("SHOW server_version")))
    if engine.dialect.name == "sqlite":
        return str(db.scalar(text("SELECT sqlite_version()")))
    return str(db.scalar(text("SELECT version()")))


@secured.get("/schema/info")
def schema_info(request: Request, db: DbSession = Depends(get_db)):
    names = table_names()
    return ok(
        request,
        {
            "dialect": engine.dialect.name,
            "driver": engine.dialect.driver,
            "engine_version": engine_version(db),
            "table_count": len(names),
            "database_size_bytes": database_size(db),
        },
    )


@secured.get("/schema/tables")
def schema_tables(request: Request, db: DbSession = Depends(get_db)):
    return ok(
        request,
        {"tables": [{"name": name, "rows": count_rows(db, name), "size_bytes": table_size(db, name)} for name in table_names()]},
    )


@secured.get("/schema/tables/{name}")
def schema_table(name: str, request: Request, db: DbSession = Depends(get_db)):
    if name not in table_names():
        raise AppError(404, "table_not_found", "Table not found")
    inspector = inspect(engine)
    primary = set(inspector.get_pk_constraint(name).get("constrained_columns") or [])
    columns = [
        {
            "name": item["name"],
            "type": str(item["type"]),
            "nullable": item["nullable"],
            "default": None if item.get("default") is None else str(item["default"]),
            "primary_key": item["name"] in primary,
        }
        for item in inspector.get_columns(name)
    ]
    indexes = [
        {"name": item.get("name"), "columns": item.get("column_names"), "unique": bool(item.get("unique"))}
        for item in inspector.get_indexes(name)
    ]
    foreign_keys = [
        {
            "columns": item["constrained_columns"],
            "references": item["referred_table"],
            "referred_columns": item["referred_columns"],
        }
        for item in inspector.get_foreign_keys(name)
    ]
    return ok(
        request,
        {
            "name": name,
            "columns": columns,
            "indexes": indexes,
            "foreign_keys": foreign_keys,
            "rows": count_rows(db, name),
            "size_bytes": table_size(db, name),
        },
    )


@secured.get("/monitor/db")
def monitor_db(request: Request, db: DbSession = Depends(get_db)):
    start = time.perf_counter()
    db.execute(text("SELECT 1"))
    query_ms = round((time.perf_counter() - start) * 1000, 2)
    pool = {}
    for key in ("size", "checkedin", "checkedout", "overflow"):
        getter = getattr(engine.pool, key, None)
        if callable(getter):
            try:
                pool[key] = getter()
            except Exception:
                pool[key] = None
    usage = []
    if engine.dialect.name == "postgresql":
        rows = db.execute(
            text(
                "SELECT relname, indexrelname, idx_scan FROM pg_stat_user_indexes ORDER BY idx_scan ASC LIMIT 50"
            )
        ).all()
        usage = [{"table": row[0], "index": row[1], "scans": row[2]} for row in rows]
    return ok(
        request,
        {
            "reachable": True,
            "query_ms": query_ms,
            "pool": pool,
            "database_size_bytes": database_size(db),
            "slow_queries": list(SLOW_QUERIES)[-20:],
            "slow_query_threshold_ms": settings.slow_query_ms,
            "index_usage": usage,
            "redis": cache.health(),
        },
    )


router.include_router(secured)