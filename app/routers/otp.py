import hashlib
import hmac
import json
import logging
import re
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, EmailStr, Field, TypeAdapter, ValidationError, field_validator
from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.logs import log_event, write_audit
from app.models import Tenant, User, UserIdentity, utcnow
from app.providers import (
    AllProvidersFailed,
    Message,
    captcha_enabled,
    env,
    send_message,
    verify_captcha,
)
from app.schemas import AppError, build_user_out, check_password_strength, normalize_email, ok
from app.security import (
    AuthContext,
    client_ip,
    enforce_rate_limit,
    fingerprint,
    generate_token,
    get_auth,
    get_tenant,
    hash_password,
    ip_limiter,
    issue_session,
    require_method,
    revoke_all_sessions,
    sha256_hex,
)
from app.templates import render

logger = logging.getLogger("caca.otp")

router = APIRouter(tags=["verification"])

METHODS = {"whatsapp": "whatsapp_otp", "sms": "sms_otp", "email": "email_otp"}
WA_TOKENS = {"meta", "sidecar", "neonize", "gateway", "fonnte", "wablas"}
EMAIL_ADAPTER = TypeAdapter(EmailStr)


def not_ui_fallback():
    return or_(UserIdentity.verified_via.is_(None), UserIdentity.verified_via != "ui_fallback")


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw or "")
    if digits.startswith("00"):
        digits = digits[2:]
    if digits.startswith("0"):
        digits = "62" + digits[1:]
    elif digits.startswith("8"):
        digits = "62" + digits
    if not 8 <= len(digits) <= 15:
        raise AppError(400, "invalid_phone", "Phone number is not valid")
    return digits


def normalize_target(channel: str, target: str) -> tuple[str, str]:
    if channel == "email":
        try:
            return "email", normalize_email(str(EMAIL_ADAPTER.validate_python(target.strip())))
        except ValidationError:
            raise AppError(400, "invalid_email", "Email address is not valid")
    return "phone", normalize_phone(target)


def pick_locale(request: Request, tenant: Tenant) -> str:
    header = request.headers.get("accept-language", "")[:2].lower()
    if header in ("id", "en"):
        return header
    default = (tenant.options or {}).get("default_locale", "id")
    return default if default in ("id", "en") else "id"


def build_link(tenant: Tenant, action: str, token: str) -> str:
    custom = (tenant.options or {}).get("link_base_url")
    if custom:
        page = custom
    else:
        base = settings.app_base_url or f"http://localhost:{settings.port}"
        page = f"{base.rstrip('/')}/static/dashboard.html"
    separator = "&" if "?" in page else "?"
    return f"{page}{separator}action={action}&token={token}"


def ui_fallback_allowed(tenant: Tenant) -> bool:
    if tenant.ui_otp_fallback is not None:
        return bool(tenant.ui_otp_fallback)
    return settings.ui_fallback_default()


def captcha_passes(request: Request) -> bool:
    if not captcha_enabled():
        return True
    return verify_captcha(request.headers.get("x-captcha-token", ""), client_ip(request))


def code_hash(tenant_id: str, purpose: str, target: str, code: str) -> str:
    message = f"{tenant_id}:{purpose}:{fingerprint(target)}:{code}"
    return hmac.new(settings.otp_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def code_key(tenant_id: str, purpose: str, target: str) -> str:
    return f"otp:code:{tenant_id}:{purpose}:{fingerprint(target)}"


def attempts_key(tenant_id: str, purpose: str, target: str) -> str:
    return f"otp:att:{tenant_id}:{purpose}:{fingerprint(target)}"


def issue_code(tenant_id: str, purpose: str, target: str) -> str:
    code = f"{secrets.randbelow(10**6):06d}"
    record = {"h": code_hash(tenant_id, purpose, target, code), "via": "provider"}
    cache.set(code_key(tenant_id, purpose, target), json.dumps(record), ex=settings.otp_ttl_seconds)
    cache.delete(attempts_key(tenant_id, purpose, target))
    return code


def discard_code(tenant_id: str, purpose: str, target: str) -> None:
    cache.delete(code_key(tenant_id, purpose, target), attempts_key(tenant_id, purpose, target))


def mark_code_via(tenant_id: str, purpose: str, target: str, via: str) -> None:
    key = code_key(tenant_id, purpose, target)
    raw = cache.get(key)
    if raw is None:
        return
    record = json.loads(raw)
    record["via"] = via
    remaining = cache.ttl(key)
    cache.set(key, json.dumps(record), ex=remaining if remaining > 0 else settings.otp_ttl_seconds)


def invalid_code() -> AppError:
    return AppError(400, "otp_invalid", "The code is invalid or has expired")


def verify_failures_key(tenant_id: str, target: str) -> str:
    return f"otp:vf:{tenant_id}:{fingerprint(target)}"


def assert_not_locked(tenant_id: str, target: str) -> None:
    key = verify_failures_key(tenant_id, target)
    failures = cache.get(key)
    if failures is not None and int(failures) >= settings.verify_failures_daily_limit:
        retry_after = max(cache.ttl(key), 1)
        raise AppError(
            423,
            "otp_locked",
            "Too many failed verifications, please try again later",
            {"retry_after": retry_after},
            {"Retry-After": str(retry_after)},
        )


def register_failure(tenant_id: str, target: str) -> None:
    cache.incr(verify_failures_key(tenant_id, target), ex=86400)


def check_code(tenant_id: str, purpose: str, target: str, code: str) -> str:
    assert_not_locked(tenant_id, target)
    key = code_key(tenant_id, purpose, target)
    att_key = attempts_key(tenant_id, purpose, target)
    raw = cache.get(key)
    if raw is None:
        register_failure(tenant_id, target)
        raise invalid_code()
    attempts = cache.incr(att_key, ex=settings.otp_ttl_seconds)
    if attempts > settings.otp_max_attempts_per_code:
        cache.delete(key, att_key)
        register_failure(tenant_id, target)
        raise invalid_code()
    record = json.loads(raw)
    expected = record["h"]
    if not hmac.compare_digest(expected, code_hash(tenant_id, purpose, target, code)):
        register_failure(tenant_id, target)
        raise invalid_code()
    if cache.incr(f"otp:claim:{expected}", ex=settings.otp_ttl_seconds) != 1:
        raise invalid_code()
    cache.delete(key, att_key)
    return record.get("via", "provider")


def cooldown_key(tenant_id: str, target: str) -> str:
    return f"otp:cool:{tenant_id}:{fingerprint(target)}"


def start_cooldown(tenant_id: str, target: str) -> None:
    cache.set(cooldown_key(tenant_id, target), "1", ex=settings.otp_resend_seconds)


def enforce_send_limits(request: Request, tenant: Tenant, target: str) -> None:
    assert_not_locked(tenant.id, target)
    key = cooldown_key(tenant.id, target)
    if cache.exists(key):
        remaining = max(cache.ttl(key), 1)
        raise AppError(
            429,
            "otp_cooldown",
            "Please wait before requesting another code",
            {"retry_after": remaining},
            {"Retry-After": str(remaining)},
        )
    fp = fingerprint(target)
    enforce_rate_limit("otp_day", f"{tenant.id}:{fp}", f"{settings.otp_daily_limit_per_phone}/86400")
    enforce_rate_limit("otp_ip_day", f"{tenant.id}:{client_ip(request)}", f"{settings.otp_daily_limit_per_ip}/86400")


def count_quota(tenant_id: str, channel: str) -> None:
    month = utcnow().strftime("%Y%m")
    cache.incr(f"quota:otp:{tenant_id}:{month}", ex=3456000)
    cache.incr(f"quota:otp:{tenant_id}:{month}:{channel}", ex=3456000)


def put_token(kind: str, raw: str, payload: dict, ttl: int) -> None:
    cache.set(f"tok:{kind}:{sha256_hex(raw)}", json.dumps(payload), ex=ttl)


def peek_token(kind: str, raw: str) -> dict | None:
    data = cache.get(f"tok:{kind}:{sha256_hex(raw)}")
    return json.loads(data) if data else None


def take_token(kind: str, raw: str) -> dict:
    digest = sha256_hex(raw)
    key = f"tok:{kind}:{digest}"
    data = cache.get(key)
    if data is None:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    if cache.incr(f"tok:used:{kind}:{digest}", ex=172800) != 1:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    cache.delete(key)
    return json.loads(data)


def claim_verified(db: DbSession, identity: UserIdentity, via: str) -> None:
    rivals = db.scalars(
        select(UserIdentity).where(
            UserIdentity.tenant_id == identity.tenant_id,
            UserIdentity.type == identity.type,
            UserIdentity.value == identity.value,
            UserIdentity.id != identity.id,
            UserIdentity.verified_at.is_not(None),
        )
    ).all()
    for rival in rivals:
        if rival.verified_via == "ui_fallback":
            rival.verified_at = None
            rival.verified_via = None
        else:
            raise AppError(409, "identity_taken", "This identity is already verified by another account")
    if rivals:
        db.flush()
    identity.verified_at = utcnow()
    identity.verified_via = via


def find_email_user(db: DbSession, tenant_id: str, email: str):
    rows = db.execute(
        select(UserIdentity, User)
        .join(User, User.id == UserIdentity.user_id)
        .where(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.type == "email",
            UserIdentity.value == email,
            User.tenant_id == tenant_id,
            User.deleted_at.is_(None),
        )
        .order_by(UserIdentity.created_at.desc())
    ).all()
    verified = [row for row in rows if row[0].verified_at is not None]
    if verified:
        return verified[0]
    return rows[0] if rows else None


def email_hint_for(db: DbSession, tenant_id: str, phone: str) -> str | None:
    owner = db.scalar(
        select(UserIdentity.user_id).where(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.type == "phone",
            UserIdentity.value == phone,
            UserIdentity.verified_at.is_not(None),
        )
    )
    if owner is None:
        return None
    return db.scalar(
        select(UserIdentity.value)
        .where(
            UserIdentity.user_id == owner,
            UserIdentity.type == "email",
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
        )
        .limit(1)
    )


def resolve_user(db: DbSession, tenant: Tenant, id_type: str, value: str) -> tuple[User, bool]:
    for _ in range(2):
        row = db.execute(
            select(UserIdentity, User)
            .join(User, User.id == UserIdentity.user_id)
            .where(
                UserIdentity.tenant_id == tenant.id,
                UserIdentity.type == id_type,
                UserIdentity.value == value,
                UserIdentity.verified_at.is_not(None),
                not_ui_fallback(),
                User.tenant_id == tenant.id,
            )
        ).first()
        if row is not None:
            return row[1], False
        db.execute(
            update(UserIdentity)
            .where(
                UserIdentity.tenant_id == tenant.id,
                UserIdentity.type == id_type,
                UserIdentity.value == value,
                UserIdentity.verified_via == "ui_fallback",
            )
            .values(verified_at=None, verified_via=None)
        )
        user = User(tenant_id=tenant.id, role="user")
        db.add(user)
        db.flush()
        db.add(
            UserIdentity(
                tenant_id=tenant.id,
                user_id=user.id,
                type=id_type,
                value=value,
                verified_at=utcnow(),
                verified_via="provider",
                is_primary=True,
            )
        )
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            continue
        return user, True
    raise AppError(409, "identity_taken", "Unable to complete sign in, please try again")


def finish_login(request: Request, db: DbSession, tenant: Tenant, user: User, method: str, created: bool, details: dict):
    if user.deleted_at is not None or user.status == "disabled":
        raise AppError(403, "account_disabled", "This account has been deactivated")
    if user.status == "blocked":
        raise AppError(403, "account_blocked", "This account has been blocked")
    was_locked = user.locked_until is not None and user.locked_until > utcnow()
    user.failed_attempts = 0
    user.locked_until = None
    tokens = issue_session(db, request, user, tenant, method)
    if was_locked:
        write_audit(db, tenant.id, user.id, "account_unlocked", request, {"via": method})
    write_audit(
        db,
        tenant.id,
        user.id,
        "user_registered" if created else "login_success",
        request,
        {"method": method, "session_id": tokens["session_id"], **details},
    )
    db.commit()
    return ok(
        request,
        {"user": build_user_out(db, user), "is_new_user": created, **tokens},
        status_code=201 if created else 200,
    )


def deliver_otp(tenant: Tenant, channel: str, target: str, code: str, locale: str, email_hint: str | None = None):
    options = dict(tenant.options or {})
    configured = options.get("otp_provider_order") or settings.otp_provider_order
    if isinstance(configured, str):
        configured = configured.split(",")
    tokens = [str(item).strip() for item in configured if str(item).strip()]
    if channel == "email":
        plan = ["email"]
    elif channel == "sms":
        plan = [item for item in tokens if item in ("sms", "email")] or ["sms", "email"]
    else:
        plan = [item for item in tokens if item in WA_TOKENS or item in ("sms", "email")]
    wa_group = [item for item in plan if item in WA_TOKENS]
    attempts = []
    wa_done = False
    for token in plan:
        if token in WA_TOKENS:
            if wa_done:
                continue
            wa_done = True
            rendered = render(tenant, "otp", locale, short=True, code=code)
            wa_options = {**options, "provider_order": {**(options.get("provider_order") or {}), "whatsapp": wa_group}}
            message = Message(
                kind="whatsapp",
                to=target,
                text=rendered["text"],
                code=code,
                purpose="otp",
                locale=locale,
                tenant_options=wa_options,
            )
        elif token == "sms":
            rendered = render(tenant, "otp", locale, short=True, code=code)
            message = Message(
                kind="sms",
                to=target,
                text=rendered["text"],
                code=code,
                purpose="otp",
                locale=locale,
                tenant_options=options,
            )
        else:
            address = target if channel == "email" else email_hint
            if not address:
                continue
            rendered = render(tenant, "email_otp", locale, code=code)
            message = Message(
                kind="email",
                to=address,
                subject=rendered["subject"],
                text=rendered["text"],
                html=rendered["html"],
                code=code,
                purpose="otp",
                locale=locale,
                tenant_options=options,
            )
        try:
            return send_message(message)
        except AllProvidersFailed as exc:
            attempts.extend(exc.attempts)
    raise AllProvidersFailed("otp", attempts)


def notify_user_email(tenant: Tenant, to: str, template: str, locale: str, **variables) -> bool:
    rendered = render(tenant, template, locale, **variables)
    message = Message(
        kind="email",
        to=to,
        subject=rendered["subject"],
        text=rendered["text"],
        html=rendered["html"],
        purpose=template,
        locale=locale,
        tenant_options=dict(tenant.options or {}),
    )
    try:
        send_message(message)
    except AllProvidersFailed:
        return False
    return True


def start_email_verification(db: DbSession, request: Request, tenant: Tenant, user: User, identity: UserIdentity) -> dict:
    email = identity.value
    locale = user.locale if user.locale in ("id", "en") else pick_locale(request, tenant)
    code = issue_code(tenant.id, "email_verify", email)
    token = generate_token("ev_", 32)
    put_token(
        "verify",
        token,
        {"tenant_id": tenant.id, "user_id": user.id, "identity_id": identity.id},
        settings.email_verify_ttl_seconds,
    )
    rendered = render(
        tenant, "email_verification", locale, name=user.name or "", code=code, link=build_link(tenant, "verify", token)
    )
    allow_ui = ui_fallback_allowed(tenant)
    message = Message(
        kind="email",
        to=email,
        subject=rendered["subject"],
        text=rendered["text"],
        html=rendered["html"],
        code=code,
        purpose="register_verify",
        locale=locale,
        tenant_options=dict(tenant.options or {}),
        allow_ui_alert=allow_ui,
    )
    start_cooldown(tenant.id, email)
    fp = fingerprint(email)
    try:
        delivery = send_message(message)
    except AllProvidersFailed as exc:
        discard_code(tenant.id, "email_verify", email)
        write_audit(
            db, tenant.id, user.id, "verification_delivery_failed", request, {"identity": fp, "attempts": len(exc.attempts)}
        )
        return {"delivery": "failed", "retry_after": settings.otp_resend_seconds, "captcha_required": False}
    if not delivery.ui_alert:
        write_audit(db, tenant.id, user.id, "verification_sent", request, {"identity": fp})
        return {"delivery": "email", "expires_in": settings.otp_ttl_seconds}
    if not captcha_passes(request):
        discard_code(tenant.id, "email_verify", email)
        return {
            "delivery": "failed",
            "retry_after": settings.otp_resend_seconds,
            "captcha_required": True,
        }
    try:
        enforce_rate_limit("ui_fallback_ip", client_ip(request), settings.rate_ui_fallback_ip)
        enforce_rate_limit("ui_fallback_target", f"{tenant.id}:{fp}", "3/86400")
    except AppError as exc:
        discard_code(tenant.id, "email_verify", email)
        return {"delivery": "failed", "retry_after": exc.details.get("retry_after"), "captcha_required": False}
    mark_code_via(tenant.id, "email_verify", email, "ui_fallback")
    write_audit(db, tenant.id, user.id, "otp_delivered_via_ui", request, {"identity": fp, "purpose": "register_verify"})
    cache.incr(f"metrics:ui_fallback:{utcnow().strftime('%Y%m%d')}", ex=8 * 86400)
    cache.incr(f"alerts:ui_fallback:{tenant.id}", ex=86400)
    log_event(logger, logging.WARNING, "otp delivered via ui alert", tenant_id=tenant.id, identity=fp)
    return {"delivery": "ui_alert", "otp": code, "expires_in": settings.otp_ttl_seconds}


def start_registration_verification(
    db: DbSession, request: Request, tenant: Tenant, user: User, identity: UserIdentity
) -> dict:
    try:
        enforce_send_limits(request, tenant, identity.value)
    except AppError as exc:
        return {"delivery": "failed", "retry_after": exc.details.get("retry_after"), "captcha_required": False}
    return start_email_verification(db, request, tenant, user, identity)


class OtpRequestIn(BaseModel):
    channel: Literal["whatsapp", "sms", "email"]
    target: str = Field(min_length=3, max_length=320)


class OtpVerifyIn(OtpRequestIn):
    code: str = Field(pattern=r"^\d{6}$")


class MagicRequestIn(BaseModel):
    email: EmailStr

    @field_validator("email", mode="after")
    @classmethod
    def lower_email(cls, value: str) -> str:
        return normalize_email(value)


class TokenIn(BaseModel):
    token: str = Field(min_length=10, max_length=256)


class EmailCodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class ResetIn(TokenIn):
    password: str = Field(max_length=128)

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        issues = check_password_strength(value)
        if issues:
            raise ValueError("password " + ", ".join(issues))
        return value


@router.post("/otp/request")
def otp_request(
    request: Request,
    body: OtpRequestIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("otp", "rate_general")),
):
    require_method(tenant, METHODS[body.channel])
    id_type, target = normalize_target(body.channel, body.target)
    enforce_send_limits(request, tenant, target)
    locale = pick_locale(request, tenant)
    hint = email_hint_for(db, tenant.id, target) if id_type == "phone" else None
    code = issue_code(tenant.id, "login", target)
    fp = fingerprint(target)
    try:
        deliver_otp(tenant, body.channel, target, code, locale, hint)
    except AllProvidersFailed as exc:
        discard_code(tenant.id, "login", target)
        start_cooldown(tenant.id, target)
        write_audit(
            db,
            tenant.id,
            None,
            "otp_delivery_failed",
            request,
            {"identity": fp, "channel": body.channel, "attempts": len(exc.attempts)},
        )
        db.commit()
        raise AppError(503, "delivery_failed", "Unable to send the code right now, please try again")
    start_cooldown(tenant.id, target)
    count_quota(tenant.id, body.channel)
    write_audit(db, tenant.id, None, "otp_requested", request, {"identity": fp, "channel": body.channel})
    db.commit()
    return ok(
        request,
        {
            "sent": True,
            "channel": body.channel,
            "expires_in": settings.otp_ttl_seconds,
            "resend_in": settings.otp_resend_seconds,
        },
    )


@router.post("/otp/verify")
def otp_verify(
    request: Request,
    body: OtpVerifyIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("otp_verify", "rate_general")),
):
    require_method(tenant, METHODS[body.channel])
    id_type, target = normalize_target(body.channel, body.target)
    check_code(tenant.id, "login", target, body.code)
    user, created = resolve_user(db, tenant, id_type, target)
    return finish_login(request, db, tenant, user, METHODS[body.channel], created, {"identity": fingerprint(target)})


@router.post("/magic-link/request")
def magic_link_request(
    request: Request,
    body: MagicRequestIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("magic", "rate_general")),
):
    require_method(tenant, "magic_link")
    enforce_send_limits(request, tenant, body.email)
    token = generate_token("ml_", 32)
    put_token("magic", token, {"tenant_id": tenant.id, "email": body.email}, settings.magic_link_ttl_seconds)
    start_cooldown(tenant.id, body.email)
    sent = notify_user_email(
        tenant, body.email, "magic_link", pick_locale(request, tenant), link=build_link(tenant, "magic", token)
    )
    fp = fingerprint(body.email)
    if not sent:
        cache.delete(f"tok:magic:{sha256_hex(token)}")
        write_audit(db, tenant.id, None, "magic_link_delivery_failed", request, {"identity": fp})
        db.commit()
        raise AppError(503, "delivery_failed", "Unable to send the link right now, please try again")
    count_quota(tenant.id, "email")
    write_audit(db, tenant.id, None, "magic_link_requested", request, {"identity": fp})
    db.commit()
    return ok(request, {"sent": True, "expires_in": settings.magic_link_ttl_seconds})


@router.post("/magic-link/verify")
def magic_link_verify(
    request: Request,
    body: TokenIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("magic_verify", "rate_general")),
):
    require_method(tenant, "magic_link")
    record = peek_token("magic", body.token)
    if record is None or record["tenant_id"] != tenant.id:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    take_token("magic", body.token)
    user, created = resolve_user(db, tenant, "email", record["email"])
    return finish_login(request, db, tenant, user, "magic_link", created, {"identity": fingerprint(record["email"])})


@router.post("/verify-email/resend")
def verify_email_resend(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    identity = db.scalar(
        select(UserIdentity).where(
            UserIdentity.user_id == ctx.user.id,
            UserIdentity.tenant_id == ctx.tenant.id,
            UserIdentity.type == "email",
            UserIdentity.is_primary.is_(True),
            UserIdentity.verified_at.is_(None),
        )
    )
    if identity is None:
        raise AppError(409, "nothing_to_verify", "There is no pending email verification")
    enforce_send_limits(request, ctx.tenant, identity.value)
    result = start_email_verification(db, request, ctx.tenant, ctx.user, identity)
    db.commit()
    if result["delivery"] == "ui_alert":
        return ok(
            request,
            {"delivery": "ui_alert", "otp": result["otp"], "expires_in": result["expires_in"]},
            meta={"fallback": "ui_alert"},
        )
    if result["delivery"] == "failed":
        raise AppError(
            503,
            "delivery_failed",
            "Unable to send the verification right now, please try again",
            {"captcha_required": result.get("captcha_required", False)},
        )
    return ok(request, {"delivery": "email", "expires_in": result["expires_in"], "resend_in": settings.otp_resend_seconds})


@router.post("/verify-email/code")
def verify_email_code(
    request: Request, body: EmailCodeIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    identity = db.scalar(
        select(UserIdentity).where(
            UserIdentity.user_id == ctx.user.id,
            UserIdentity.tenant_id == ctx.tenant.id,
            UserIdentity.type == "email",
            UserIdentity.is_primary.is_(True),
            UserIdentity.verified_at.is_(None),
        )
    )
    if identity is None:
        raise AppError(409, "nothing_to_verify", "There is no pending email verification")
    via = check_code(ctx.tenant.id, "email_verify", identity.value, body.code)
    final_via = "ui_fallback" if via == "ui_fallback" else "provider"
    claim_verified(db, identity, final_via)
    write_audit(
        db, ctx.tenant.id, ctx.user.id, "email_verified", request, {"identity": fingerprint(identity.value), "via": final_via}
    )
    db.commit()
    if final_via == "provider":
        notify_user_email(ctx.tenant, identity.value, "welcome", ctx.user.locale, name=ctx.user.name or "")
    return ok(request, {"email_verified": True, "full_access": final_via == "provider"})


@router.post("/verify-email/confirm")
def verify_email_confirm(
    request: Request,
    body: TokenIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("verify_link", "rate_general")),
):
    record = peek_token("verify", body.token)
    if record is None or record["tenant_id"] != tenant.id:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    identity = db.scalar(
        select(UserIdentity).where(UserIdentity.id == record["identity_id"], UserIdentity.tenant_id == tenant.id)
    )
    if identity is None:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    take_token("verify", body.token)
    if identity.verified_at is None:
        claim_verified(db, identity, "provider")
        discard_code(tenant.id, "email_verify", identity.value)
        write_audit(
            db, tenant.id, identity.user_id, "email_verified", request, {"identity": fingerprint(identity.value), "via": "provider"}
        )
        db.commit()
        user = db.get(User, identity.user_id)
        locale = user.locale if user is not None and user.locale in ("id", "en") else pick_locale(request, tenant)
        notify_user_email(tenant, identity.value, "welcome", locale, name=(user.name if user else "") or "")
    return ok(request, {"email_verified": True})


@router.post("/password/forgot")
def password_forgot(
    request: Request,
    body: MagicRequestIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("forgot", "rate_general")),
):
    fp = fingerprint(body.email)
    enforce_rate_limit("forgot_target", f"{tenant.id}:{fp}", "5/3600")
    found = find_email_user(db, tenant.id, body.email)
    if found is not None and found[1].status == "active":
        identity, user = found
        token = generate_token("pr_", 32)
        previous = cache.get(f"tok:resetcur:{user.id}")
        if previous:
            cache.delete(f"tok:reset:{previous}")
        put_token(
            "reset",
            token,
            {"tenant_id": tenant.id, "user_id": user.id, "identity_id": identity.id},
            settings.password_reset_ttl_seconds,
        )
        cache.set(f"tok:resetcur:{user.id}", sha256_hex(token), ex=settings.password_reset_ttl_seconds)
        locale = user.locale if user.locale in ("id", "en") else pick_locale(request, tenant)
        delivered = notify_user_email(
            tenant, body.email, "password_reset", locale, name=user.name or "", link=build_link(tenant, "reset", token)
        )
        write_audit(db, tenant.id, user.id, "password_reset_requested", request, {"identity": fp, "delivered": delivered})
        db.commit()
    return ok(request, {"sent": True})


@router.post("/password/reset/validate")
def password_reset_validate(
    request: Request,
    body: TokenIn,
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("reset_validate", "rate_general")),
):
    record = peek_token("reset", body.token)
    if record is None or record["tenant_id"] != tenant.id:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    return ok(request, {"valid": True})


@router.post("/password/reset")
def password_reset(
    request: Request,
    body: ResetIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("reset", "rate_general")),
):
    record = peek_token("reset", body.token)
    if record is None or record["tenant_id"] != tenant.id:
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    take_token("reset", body.token)
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None or user.status != "active":
        raise AppError(400, "token_invalid", "The link is invalid or has expired")
    identity = db.scalar(
        select(UserIdentity).where(UserIdentity.id == record["identity_id"], UserIdentity.user_id == user.id)
    )
    user.password_hash = hash_password(body.password)
    user.failed_attempts = 0
    user.locked_until = None
    if identity is not None and identity.verified_at is None:
        try:
            claim_verified(db, identity, "provider")
        except AppError:
            pass
    revoked = revoke_all_sessions(db, user.id, tenant.id, "password_reset")
    cache.delete(f"tok:resetcur:{user.id}")
    write_audit(
        db, tenant.id, user.id, "password_reset", request, {"sessions_revoked": revoked}
    )
    db.commit()
    if identity is not None:
        notify_user_email(
            tenant,
            identity.value,
            "password_changed",
            user.locale if user.locale in ("id", "en") else pick_locale(request, tenant),
            name=user.name or "",
        )
    return ok(request, {"password_reset": True})