from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.logs import write_audit
from app.models import RefreshToken, Session, Tenant, User, UserIdentity, utcnow
from app.routers import otp
from app.schemas import AppError, LoginIn, RefreshIn, RegisterIn, build_user_out, ok
from app.security import (
    DUMMY_HASH,
    AuthContext,
    blacklist_jti,
    client_ip,
    create_access_token,
    create_refresh_token,
    enforce_rate_limit,
    fingerprint,
    get_auth,
    get_tenant,
    hash_password,
    ip_limiter,
    issue_session,
    record_failed_login,
    release_expired_lock,
    require_method,
    revoke_all_sessions,
    revoke_session,
    sha256_hex,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def lock_error(locked_until) -> AppError:
    retry_after = max(int((locked_until - utcnow()).total_seconds()), 1)
    return AppError(
        423,
        "account_locked",
        "Account is temporarily locked",
        {"locked_until": locked_until.isoformat(), "retry_after": retry_after},
        {"Retry-After": str(retry_after)},
    )


def invalid_credentials(attempts: int) -> AppError:
    details = {}
    if attempts >= settings.lockout_warn_at:
        details = {
            "attempts_left": max(settings.lockout_max_attempts - attempts, 0),
            "warning": "Account will be locked after too many failed attempts",
        }
    return AppError(401, "invalid_credentials", "Invalid email or password", details)


def simulate_failure(tenant_id: str, fp: str) -> None:
    key = f"fake_fail:{tenant_id}:{fp}"
    attempts = cache.incr(key, ex=settings.lockout_minutes * 60)
    if attempts >= settings.lockout_max_attempts:
        remaining = cache.ttl(key)
        if remaining < 1:
            remaining = settings.lockout_minutes * 60
        raise lock_error(utcnow() + timedelta(seconds=remaining))
    raise invalid_credentials(attempts)


def find_password_candidates(db: DbSession, tenant_id: str, email: str):
    rows = db.execute(
        select(UserIdentity, User)
        .join(User, User.id == UserIdentity.user_id)
        .where(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.type == "email",
            UserIdentity.value == email,
            User.tenant_id == tenant_id,
            User.deleted_at.is_(None),
            User.password_hash.is_not(None),
        )
        .order_by(UserIdentity.created_at.desc())
    ).all()
    verified = [row for row in rows if row[0].verified_at is not None]
    if verified:
        return verified[:1]
    return rows[:5]


@router.post("/register")
def register(
    request: Request,
    body: RegisterIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("register", "rate_register_ip")),
):
    require_method(tenant, "password")
    taken = db.scalar(
        select(UserIdentity.id).where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.type == "email",
            UserIdentity.value == body.email,
            UserIdentity.verified_at.is_not(None),
        )
    )
    if taken is not None:
        raise AppError(409, "identity_taken", "This email is already registered")
    user = User(
        tenant_id=tenant.id,
        name=body.name,
        password_hash=hash_password(body.password),
        role="user",
    )
    db.add(user)
    db.flush()
    identity = UserIdentity(tenant_id=tenant.id, user_id=user.id, type="email", value=body.email, is_primary=True)
    db.add(identity)
    db.flush()
    tokens = issue_session(db, request, user, tenant, "password")
    write_audit(
        db,
        tenant.id,
        user.id,
        "user_registered",
        request,
        {"identity": fingerprint(body.email), "session_id": tokens["session_id"]},
    )
    db.commit()
    verification = otp.start_registration_verification(db, request, tenant, user, identity)
    db.commit()
    meta = {"fallback": "ui_alert"} if verification["delivery"] == "ui_alert" else None
    return ok(
        request,
        {"user": build_user_out(db, user), **tokens, "verification": verification},
        meta=meta,
        status_code=201,
    )


@router.post("/login")
def login(
    request: Request,
    body: LoginIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("login", "rate_login_ip")),
):
    require_method(tenant, "password")
    fp = fingerprint(body.email)
    enforce_rate_limit("login_id", f"{tenant.id}:{fp}", settings.rate_login_identifier)
    now = utcnow()
    rows = find_password_candidates(db, tenant.id, body.email)
    if not rows:
        verify_password(body.password, DUMMY_HASH)
        simulate_failure(tenant.id, fp)
    matched = None
    locked_until = None
    worst_attempts = 0
    for identity, user in rows:
        release_expired_lock(user, now)
        if user.locked_until is not None:
            locked_until = user.locked_until
            continue
        if verify_password(body.password, user.password_hash):
            matched = (identity, user)
            break
        attempts, locked = record_failed_login(user, now)
        worst_attempts = max(worst_attempts, attempts)
        write_audit(
            db,
            tenant.id,
            user.id,
            "login_failed",
            request,
            {"method": "password", "identity": fp, "attempts": attempts},
        )
        if locked:
            locked_until = user.locked_until
            write_audit(db, tenant.id, user.id, "account_locked", request, {"identity": fp})
    if matched is None:
        db.commit()
        if locked_until is not None:
            raise lock_error(locked_until)
        raise invalid_credentials(worst_attempts)
    identity, user = matched
    if user.status == "blocked":
        raise AppError(403, "account_blocked", "This account has been blocked")
    if user.status == "disabled":
        raise AppError(403, "account_disabled", "This account has been deactivated")
    user.failed_attempts = 0
    user.locked_until = None
    tokens = issue_session(db, request, user, tenant, "password")
    write_audit(
        db,
        tenant.id,
        user.id,
        "login_success",
        request,
        {
            "method": "password",
            "session_id": tokens["session_id"],
            "identity_verified": identity.verified_at is not None,
        },
    )
    db.commit()
    return ok(request, {"user": build_user_out(db, user), **tokens})


@router.post("/refresh")
def refresh(
    request: Request,
    body: RefreshIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("refresh", "rate_refresh_ip")),
):
    now = utcnow()
    token = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == sha256_hex(body.refresh_token), RefreshToken.tenant_id == tenant.id)
        .with_for_update()
    )
    if token is None:
        raise AppError(401, "invalid_refresh_token", "Refresh token is invalid")
    sess = db.get(Session, token.session_id)
    if sess is None or sess.revoked_at is not None:
        raise AppError(401, "session_revoked", "Session is no longer active")
    if token.used_at is not None or token.revoked_at is not None:
        revoke_session(db, sess, "refresh_reuse")
        write_audit(
            db,
            tenant.id,
            token.user_id,
            "refresh_reuse_detected",
            request,
            {"session_id": sess.id},
        )
        db.commit()
        raise AppError(401, "token_reuse", "Refresh token reuse detected, session revoked")
    if token.expires_at <= now or sess.expires_at <= now:
        revoke_session(db, sess, "expired")
        db.commit()
        raise AppError(401, "refresh_expired", "Refresh token has expired")
    user = db.scalar(select(User).where(User.id == token.user_id, User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None:
        raise AppError(401, "invalid_refresh_token", "Refresh token is invalid")
    if user.status != "active":
        revoke_session(db, sess, "account_" + user.status)
        db.commit()
        raise AppError(403, "account_" + user.status, "This account cannot refresh sessions")
    token.used_at = now
    refresh_token, refresh_expires = create_refresh_token(db, sess, user, now)
    access_token, expires_in, _jti = create_access_token(user, tenant, sess.id)
    sess.last_active_at = now
    sess.ip = client_ip(request)
    db.commit()
    return ok(
        request,
        {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_expires_at": refresh_expires,
            "session_id": sess.id,
        },
    )


@router.post("/logout")
def logout(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    sess = db.get(Session, ctx.session_id)
    if sess is not None and sess.user_id == ctx.user.id and sess.tenant_id == ctx.tenant.id:
        revoke_session(db, sess, "logout")
    blacklist_jti(ctx.payload)
    write_audit(db, ctx.tenant.id, ctx.user.id, "logout", request, {"session_id": ctx.session_id})
    db.commit()
    return ok(request, {"logged_out": True})


@router.post("/logout-all")
def logout_all(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    count = revoke_all_sessions(db, ctx.user.id, ctx.tenant.id, "logout_all")
    blacklist_jti(ctx.payload)
    write_audit(db, ctx.tenant.id, ctx.user.id, "logout_all", request, {"sessions_revoked": count})
    db.commit()
    return ok(request, {"logged_out": True, "sessions_revoked": count})


router.include_router(otp.router)