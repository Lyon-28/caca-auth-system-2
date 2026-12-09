import hashlib
import hmac
import json
import logging
import re
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.logs import write_audit
from app.models import BackupCode, Tenant, User, UserIdentity, utcnow
from app.providers import AllProvidersFailed
from app.routers.otp import (
    check_code,
    count_quota,
    deliver_otp,
    discard_code,
    enforce_send_limits,
    issue_code,
    not_ui_fallback,
    pick_locale,
    start_cooldown,
)
from app.schemas import AppError, build_user_out, ok
from app.security import (
    AuthContext,
    available_mfa_methods,
    decrypt_secret,
    encrypt_secret,
    enforce_rate_limit,
    fingerprint,
    get_auth,
    get_tenant,
    ip_limiter,
    issue_session,
    new_totp_secret,
    require_verified,
    sha256_hex,
    totp_uri,
    verify_password,
    verify_totp,
)
from app.templates import app_name

logger = logging.getLogger("caca.mfa")

ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

router = APIRouter(prefix="/mfa", tags=["mfa"], dependencies=[Depends(ip_limiter("general", "rate_general"))])
login_router = APIRouter(prefix="/auth/mfa", tags=["mfa"])


class ReauthIn(BaseModel):
    password: str | None = Field(default=None, max_length=256)
    code: str | None = Field(default=None, max_length=32)


class CodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class MfaSendIn(BaseModel):
    mfa_token: str = Field(min_length=10, max_length=256)
    method: Literal["email", "whatsapp", "sms"]


class MfaVerifyIn(BaseModel):
    mfa_token: str = Field(min_length=10, max_length=256)
    method: Literal["totp", "backup_code", "email", "whatsapp", "sms"]
    code: str = Field(min_length=6, max_length=32)


def backup_hash(user_id: str, raw: str) -> str:
    message = f"backup:{user_id}:{raw}"
    return hmac.new(settings.otp_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_backup_codes(db: DbSession, user: User) -> list[str]:
    db.execute(delete(BackupCode).where(BackupCode.user_id == user.id))
    codes = []
    for _ in range(settings.mfa_backup_codes):
        raw = "".join(secrets.choice(ALPHABET) for _ in range(10))
        db.add(BackupCode(tenant_id=user.tenant_id, user_id=user.id, code_hash=backup_hash(user.id, raw)))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def consume_backup_code(db: DbSession, user: User, code: str) -> bool:
    raw = re.sub(r"[^a-z0-9]", "", code.lower())
    if len(raw) != 10:
        return False
    result = db.execute(
        update(BackupCode)
        .where(
            BackupCode.user_id == user.id,
            BackupCode.code_hash == backup_hash(user.id, raw),
            BackupCode.used_at.is_(None),
        )
        .values(used_at=utcnow())
    )
    return result.rowcount == 1


def check_totp_or_backup(db: DbSession, user: User, code: str) -> bool:
    secret = decrypt_secret(user.mfa_secret) if user.mfa_secret else None
    if secret and re.fullmatch(r"\d{6}", code) and verify_totp(user.id, secret, code):
        return True
    return consume_backup_code(db, user, code)


def primary_identity(db: DbSession, user: User, id_type: str) -> UserIdentity | None:
    return db.scalar(
        select(UserIdentity)
        .where(
            UserIdentity.user_id == user.id,
            UserIdentity.type == id_type,
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
        )
        .order_by(UserIdentity.is_primary.desc(), UserIdentity.created_at.asc())
        .limit(1)
    )


def reauthenticate(db: DbSession, tenant: Tenant, user: User, password: str | None, code: str | None) -> None:
    enforce_rate_limit("reauth", user.id, settings.rate_sensitive)
    if password:
        if user.password_hash and verify_password(password, user.password_hash):
            return
        raise AppError(403, "reauth_failed", "The credentials you provided are incorrect")
    if code:
        if check_totp_or_backup(db, user, code):
            return
        target = cache.get(f"reauth:target:{user.id}")
        if target and re.fullmatch(r"\d{6}", code):
            check_code(tenant.id, f"reauth:{user.id}", target, code)
            cache.delete(f"reauth:target:{user.id}")
            return
        raise AppError(403, "reauth_failed", "The credentials you provided are incorrect")
    raise AppError(
        403,
        "reauth_required",
        "A password or verification code is required for this action",
        {"password": bool(user.password_hash), "totp": bool(user.mfa_secret)},
    )


def unused_backup_count(db: DbSession, user: User) -> int:
    return db.scalar(
        select(func.count(BackupCode.id)).where(BackupCode.user_id == user.id, BackupCode.used_at.is_(None))
    ) or 0


def invalid_challenge() -> AppError:
    return AppError(401, "mfa_token_invalid", "The verification session is invalid or has expired")


def load_challenge(token: str, tenant: Tenant) -> tuple[str, dict]:
    digest = sha256_hex(token)
    raw = cache.get(f"mfa:ch:{digest}")
    if raw is None:
        raise invalid_challenge()
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        raise invalid_challenge()
    return digest, record


def load_challenge_user(db: DbSession, tenant: Tenant, record: dict) -> User:
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None:
        raise invalid_challenge()
    if user.status == "blocked":
        raise AppError(403, "account_blocked", "This account has been blocked")
    if user.status != "active":
        raise AppError(403, "account_disabled", "This account has been deactivated")
    return user


@router.get("")
def mfa_status(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    return ok(
        request,
        {
            "enabled": ctx.user.mfa_enabled,
            "totp_configured": bool(ctx.user.mfa_secret),
            "backup_codes_remaining": unused_backup_count(db, ctx.user),
            "methods": available_mfa_methods(db, ctx.user) if ctx.user.mfa_enabled else [],
        },
    )


@router.post("/totp/setup")
def totp_setup(request: Request, ctx: AuthContext = Depends(require_verified), db: DbSession = Depends(get_db)):
    if ctx.user.mfa_secret:
        raise AppError(409, "totp_already_enabled", "An authenticator app is already configured")
    secret = new_totp_secret()
    cache.set(f"mfa:pending:{ctx.user.id}", encrypt_secret(secret), ex=600)
    email = primary_identity(db, ctx.user, "email")
    account = email.value if email is not None else ctx.user.id
    return ok(
        request,
        {"secret": secret, "otpauth_uri": totp_uri(secret, account, app_name(ctx.tenant)), "expires_in": 600},
    )


@router.post("/totp/enable")
def totp_enable(
    request: Request, body: CodeIn, ctx: AuthContext = Depends(require_verified), db: DbSession = Depends(get_db)
):
    enforce_rate_limit("totp_enable", ctx.user.id, settings.rate_sensitive)
    pending = cache.get(f"mfa:pending:{ctx.user.id}")
    secret = decrypt_secret(pending) if pending else None
    if secret is None:
        raise AppError(409, "totp_not_started", "Start the authenticator setup first")
    if not verify_totp(ctx.user.id, secret, body.code):
        raise AppError(400, "totp_invalid", "The code is invalid or has expired")
    ctx.user.mfa_secret = encrypt_secret(secret)
    ctx.user.mfa_enabled = True
    backup_codes = None
    if unused_backup_count(db, ctx.user) == 0:
        backup_codes = generate_backup_codes(db, ctx.user)
    cache.delete(f"mfa:pending:{ctx.user.id}")
    write_audit(db, ctx.tenant.id, ctx.user.id, "mfa_enabled", request, {"type": "totp"})
    db.commit()
    return ok(request, {"enabled": True, "backup_codes": backup_codes})


@router.post("/otp/enable")
def otp_enable(request: Request, ctx: AuthContext = Depends(require_verified), db: DbSession = Depends(get_db)):
    if ctx.user.mfa_enabled:
        raise AppError(409, "mfa_already_enabled", "Two-factor authentication is already enabled")
    methods = available_mfa_methods(db, ctx.user)
    if not any(item in methods for item in ("email", "whatsapp", "sms")):
        raise AppError(409, "no_verified_contact", "A verified email or phone number is required")
    ctx.user.mfa_enabled = True
    backup_codes = generate_backup_codes(db, ctx.user)
    write_audit(db, ctx.tenant.id, ctx.user.id, "mfa_enabled", request, {"type": "otp"})
    db.commit()
    return ok(request, {"enabled": True, "backup_codes": backup_codes})


@router.post("/disable")
def mfa_disable(
    request: Request, body: ReauthIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    if not ctx.user.mfa_enabled:
        raise AppError(409, "mfa_not_enabled", "Two-factor authentication is not enabled")
    reauthenticate(db, ctx.tenant, ctx.user, body.password, body.code)
    ctx.user.mfa_enabled = False
    ctx.user.mfa_secret = None
    db.execute(delete(BackupCode).where(BackupCode.user_id == ctx.user.id))
    write_audit(db, ctx.tenant.id, ctx.user.id, "mfa_disabled", request, {})
    db.commit()
    return ok(request, {"enabled": False})


@router.post("/backup-codes/regenerate")
def backup_codes_regenerate(
    request: Request, body: ReauthIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    if not ctx.user.mfa_enabled:
        raise AppError(409, "mfa_not_enabled", "Two-factor authentication is not enabled")
    reauthenticate(db, ctx.tenant, ctx.user, body.password, body.code)
    codes = generate_backup_codes(db, ctx.user)
    write_audit(db, ctx.tenant.id, ctx.user.id, "backup_codes_regenerated", request, {})
    db.commit()
    return ok(request, {"backup_codes": codes})


@router.post("/reauth/send")
def reauth_send(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    identity = primary_identity(db, ctx.user, "email")
    channel = "email"
    if identity is None:
        identity = primary_identity(db, ctx.user, "phone")
        channel = "whatsapp"
    if identity is None:
        raise AppError(409, "no_verified_contact", "A verified email or phone number is required")
    target = identity.value
    enforce_send_limits(request, ctx.tenant, target)
    purpose = f"reauth:{ctx.user.id}"
    code = issue_code(ctx.tenant.id, purpose, target)
    locale = ctx.user.locale if ctx.user.locale in ("id", "en") else pick_locale(request, ctx.tenant)
    try:
        deliver_otp(ctx.tenant, channel, target, code, locale, None)
    except AllProvidersFailed:
        discard_code(ctx.tenant.id, purpose, target)
        start_cooldown(ctx.tenant.id, target)
        raise AppError(503, "delivery_failed", "Unable to send the code right now, please try again")
    start_cooldown(ctx.tenant.id, target)
    count_quota(ctx.tenant.id, channel)
    cache.set(f"reauth:target:{ctx.user.id}", target, ex=settings.otp_ttl_seconds)
    write_audit(db, ctx.tenant.id, ctx.user.id, "reauth_code_sent", request, {"identity": fingerprint(target)})
    db.commit()
    return ok(request, {"sent": True, "expires_in": settings.otp_ttl_seconds})


@login_router.post("/send")
def mfa_send(
    request: Request,
    body: MfaSendIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("mfa_send", "rate_login_ip")),
):
    digest, record = load_challenge(body.mfa_token, tenant)
    user = load_challenge_user(db, tenant, record)
    if body.method not in available_mfa_methods(db, user):
        raise AppError(400, "mfa_method_unavailable", "This verification method is not available")
    identity = primary_identity(db, user, "email" if body.method == "email" else "phone")
    if identity is None:
        raise AppError(400, "mfa_method_unavailable", "This verification method is not available")
    target = identity.value
    enforce_send_limits(request, tenant, target)
    purpose = f"mfa:{user.id}"
    code = issue_code(tenant.id, purpose, target)
    locale = user.locale if user.locale in ("id", "en") else pick_locale(request, tenant)
    fp = fingerprint(target)
    try:
        deliver_otp(tenant, body.method, target, code, locale, None)
    except AllProvidersFailed as exc:
        discard_code(tenant.id, purpose, target)
        start_cooldown(tenant.id, target)
        write_audit(
            db, tenant.id, user.id, "otp_delivery_failed", request, {"identity": fp, "purpose": "mfa", "attempts": len(exc.attempts)}
        )
        db.commit()
        raise AppError(503, "delivery_failed", "Unable to send the code right now, please try again")
    start_cooldown(tenant.id, target)
    count_quota(tenant.id, body.method)
    write_audit(db, tenant.id, user.id, "mfa_code_sent", request, {"identity": fp, "channel": body.method})
    db.commit()
    return ok(request, {"sent": True, "channel": body.method, "expires_in": settings.otp_ttl_seconds})


@login_router.post("/verify")
def mfa_verify(
    request: Request,
    body: MfaVerifyIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("mfa_verify", "rate_login_ip")),
):
    digest, record = load_challenge(body.mfa_token, tenant)
    attempts = cache.incr(f"mfa:att:{digest}", ex=settings.mfa_challenge_ttl_seconds)
    if attempts > settings.mfa_max_attempts:
        cache.delete(f"mfa:ch:{digest}", f"mfa:att:{digest}")
        raise AppError(429, "too_many_attempts", "Too many failed attempts, please sign in again")
    user = load_challenge_user(db, tenant, record)
    if body.method not in available_mfa_methods(db, user):
        raise AppError(400, "mfa_method_unavailable", "This verification method is not available")
    passed = False
    try:
        if body.method == "totp":
            secret = decrypt_secret(user.mfa_secret) if user.mfa_secret else None
            passed = bool(secret) and verify_totp(user.id, secret, body.code)
        elif body.method == "backup_code":
            passed = consume_backup_code(db, user, body.code)
        else:
            identity = primary_identity(db, user, "email" if body.method == "email" else "phone")
            if identity is not None and re.fullmatch(r"\d{6}", body.code):
                check_code(tenant.id, f"mfa:{user.id}", identity.value, body.code)
                passed = True
    except AppError:
        write_audit(db, tenant.id, user.id, "mfa_failed", request, {"method": body.method})
        db.commit()
        raise
    if not passed:
        write_audit(db, tenant.id, user.id, "mfa_failed", request, {"method": body.method})
        db.commit()
        raise AppError(401, "mfa_invalid", "The verification code is invalid or has expired")
    if cache.incr(f"mfa:done:{digest}", ex=settings.mfa_challenge_ttl_seconds) != 1:
        raise invalid_challenge()
    cache.delete(f"mfa:ch:{digest}", f"mfa:att:{digest}")
    user.failed_attempts = 0
    user.locked_until = None
    tokens = issue_session(db, request, user, tenant, record["method"], mfa_verified=True)
    write_audit(
        db,
        tenant.id,
        user.id,
        "login_success",
        request,
        {"method": record["method"], "mfa": body.method, "session_id": tokens["session_id"]},
    )
    db.commit()
    return ok(request, {"user": build_user_out(db, user), **tokens})