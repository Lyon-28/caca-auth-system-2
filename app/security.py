import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import struct
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import quote

import bcrypt
import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.models import (
    BackupCode,
    RefreshToken,
    Session,
    Tenant,
    TermsAcceptance,
    TermsVersion,
    User,
    UserIdentity,
    utcnow,
)
from app.schemas import AppError

OS_PATTERNS = [
    ("Windows", "Windows"),
    ("Android", "Android"),
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Mac OS X", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
]

BROWSER_PATTERNS = [
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
]

MFA_EXEMPT_METHODS = {"passkey"}
TERMS_EXEMPT_PATHS = {"/auth/logout", "/auth/logout-all"}
TERMS_EXEMPT_GET_PATHS = {"/users/me", "/users/me/sessions"}

bearer_scheme = HTTPBearer(auto_error=False)

FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(("mfa-secret:" + settings.otp_secret).encode("utf-8")).digest()))


def client_ip(request: Request) -> str:
    raw = None
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            parts = [part.strip() for part in forwarded.split(",") if part.strip()]
            if parts:
                hops = max(settings.trusted_proxy_hops, 1)
                raw = parts[-hops] if len(parts) >= hops else parts[0]
    if not raw and request.client:
        raw = request.client.host
    try:
        return str(ipaddress.ip_address(raw))
    except (ValueError, TypeError):
        return "unknown"


def device_name(user_agent: str) -> str:
    if not user_agent:
        return "Unknown device"
    os_name = next((name for pattern, name in OS_PATTERNS if pattern in user_agent), None)
    browser = next((name for pattern, name in BROWSER_PATTERNS if pattern in user_agent), None)
    if os_name and browser:
        return f"{browser} on {os_name}"
    if browser:
        return browser
    if os_name:
        return os_name
    return user_agent[:60]


def prehash(password: str) -> bytes:
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(prehash(password), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(prehash(password), hashed.encode("utf-8"))
    except ValueError:
        return False


DUMMY_HASH = hash_password("Dummy-Password-1!")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fingerprint(value: str) -> str:
    return hmac.new(settings.otp_secret.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def generate_token(prefix: str, nbytes: int = 48) -> str:
    return prefix + secrets.token_urlsafe(nbytes)


def encrypt_secret(value: str) -> str:
    return FERNET.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(value: str) -> str | None:
    try:
        return FERNET.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_at(secret: str, counter: int) -> str:
    padded = secret + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def verify_totp(user_id: str, secret: str, code: str, window: int = 1) -> bool:
    if len(code) != 6 or not code.isdigit():
        return False
    current = int(time.time() // 30)
    for offset in range(-window, window + 1):
        counter = current + offset
        if hmac.compare_digest(totp_at(secret, counter), code):
            return cache.incr(f"totp:used:{user_id}:{counter}", ex=120) == 1
    return False


def totp_uri(secret: str, account: str, issuer: str) -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def parse_rate(rate: str) -> tuple[int, int]:
    count, window = rate.split("/")
    return int(count), int(window)


def enforce_rate_limit(scope: str, subject: str, rate: str) -> None:
    limit, window = parse_rate(rate)
    key = f"rl:{scope}:{subject}"
    count = cache.incr(key, ex=window)
    if count > limit:
        retry_after = cache.ttl(key)
        if retry_after < 1:
            cache.expire(key, window)
            retry_after = window
        raise AppError(
            429,
            "rate_limited",
            "Too many requests, please try again later",
            {"retry_after": retry_after},
            {"Retry-After": str(retry_after)},
        )


def ip_limiter(scope: str, rate_name: str):
    def dependency(request: Request) -> None:
        enforce_rate_limit(scope, client_ip(request), getattr(settings, rate_name))

    return dependency


def get_tenant(request: Request, db: DbSession = Depends(get_db)) -> Tenant:
    if settings.mode == "single":
        tenant = db.scalar(select(Tenant).where(Tenant.slug == settings.default_tenant_slug))
        if tenant is None:
            raise AppError(500, "tenant_missing", "Default tenant is not configured")
    else:
        supplied = request.headers.get("x-client-id") or request.query_params.get("client_id")
        if not supplied:
            raise AppError(400, "client_id_required", "client_id is required")
        tenant = db.scalar(select(Tenant).where(Tenant.client_id == supplied))
        if tenant is None:
            raise AppError(401, "invalid_client", "Unknown client_id")
    if tenant.status != "active":
        raise AppError(403, "tenant_inactive", "This tenant is not active")
    return tenant


def require_method(tenant: Tenant, method: str) -> None:
    if method not in (tenant.enabled_methods or []):
        raise AppError(403, "method_disabled", "This sign-in method is disabled for this tenant")


def scope_for(user: User) -> str:
    if user.is_anonymous or user.role == "anonymous":
        return "read:profile"
    return "read:profile write:data"


def create_access_token(user: User, tenant: Tenant, session_id: str) -> tuple[str, int, str]:
    now = int(time.time())
    ttl = settings.access_token_ttl_minutes * 60
    jti = uuid.uuid4().hex
    payload = {
        "iss": settings.jwt_issuer,
        "sub": user.id,
        "tid": tenant.id,
        "aud": tenant.client_id,
        "sid": session_id,
        "jti": jti,
        "typ": "access",
        "role": user.role,
        "scope": scope_for(user),
        "iat": now,
        "exp": now + ttl,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, ttl, jti


def unauthorized(code: str, message: str) -> AppError:
    return AppError(401, code, message, headers={"WWW-Authenticate": "Bearer"})


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={
                "verify_aud": False,
                "require": ["exp", "iat", "iss", "sub", "tid", "aud", "jti", "sid"],
            },
        )
    except jwt.ExpiredSignatureError:
        raise unauthorized("token_expired", "Access token has expired")
    except jwt.InvalidTokenError:
        raise unauthorized("invalid_token", "Access token is invalid")
    if payload.get("typ") != "access":
        raise unauthorized("invalid_token", "Access token is invalid")
    return payload


def blacklist_jti(payload: dict) -> None:
    ttl = max(int(payload["exp"]) - int(time.time()), 1)
    cache.set(f"bl:jti:{payload['jti']}", "1", ex=ttl)


def create_refresh_token(db: DbSession, sess: Session, user: User, now: datetime) -> tuple[str, datetime]:
    raw = generate_token("rt_")
    expires = min(now + timedelta(days=settings.refresh_token_ttl_days), sess.expires_at)
    db.add(
        RefreshToken(
            tenant_id=sess.tenant_id,
            session_id=sess.id,
            user_id=user.id,
            token_hash=sha256_hex(raw),
            expires_at=expires,
        )
    )
    return raw, expires


def available_mfa_methods(db: DbSession, user: User) -> list[str]:
    methods = []
    if user.mfa_secret:
        methods.append("totp")
    has_backup = db.scalar(
        select(BackupCode.id).where(BackupCode.user_id == user.id, BackupCode.used_at.is_(None)).limit(1)
    )
    if has_backup is not None:
        methods.append("backup_code")
    types = set(
        db.scalars(
            select(UserIdentity.type).where(
                UserIdentity.user_id == user.id,
                UserIdentity.verified_at.is_not(None),
                or_(UserIdentity.verified_via.is_(None), UserIdentity.verified_via != "ui_fallback"),
            )
        ).all()
    )
    if "email" in types:
        methods.append("email")
    if "phone" in types:
        methods.extend(["whatsapp", "sms"])
    return methods


def create_mfa_challenge(user: User, tenant: Tenant, method: str, request: Request) -> str:
    token = generate_token("mfa_", 32)
    record = {"tenant_id": tenant.id, "user_id": user.id, "method": method, "ip": client_ip(request)}
    cache.set(f"mfa:ch:{sha256_hex(token)}", json.dumps(record), ex=settings.mfa_challenge_ttl_seconds)
    return token


def issue_session(
    db: DbSession, request: Request, user: User, tenant: Tenant, method: str, mfa_verified: bool = False
) -> dict:
    if user.mfa_enabled and not mfa_verified and method not in MFA_EXEMPT_METHODS:
        methods = available_mfa_methods(db, user)
        if not methods:
            raise AppError(403, "mfa_unavailable", "No second factor method is available, contact support")
        token = create_mfa_challenge(user, tenant, method, request)
        raise AppError(
            401,
            "mfa_required",
            "Second factor verification is required",
            {"mfa_token": token, "methods": methods, "expires_in": settings.mfa_challenge_ttl_seconds},
        )
    now = utcnow()
    user_agent = request.headers.get("user-agent", "")[:512]
    ip = client_ip(request)
    sess = Session(
        tenant_id=tenant.id,
        user_id=user.id,
        ip=ip,
        user_agent=user_agent,
        device_name=device_name(user_agent),
        auth_method=method,
        last_active_at=now,
        expires_at=now + timedelta(days=settings.session_max_days),
    )
    db.add(sess)
    db.flush()
    refresh_token, refresh_expires = create_refresh_token(db, sess, user, now)
    access_token, expires_in, _ = create_access_token(user, tenant, sess.id)
    user.last_login_at = now
    user.last_login_ip = ip
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_expires_at": refresh_expires,
        "session_id": sess.id,
    }


def revoke_session(db: DbSession, sess: Session, reason: str) -> None:
    now = utcnow()
    if sess.revoked_at is None:
        sess.revoked_at = now
        sess.revoked_reason = reason
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.session_id == sess.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    cache.set(f"bl:sid:{sess.id}", "1", ex=settings.access_token_ttl_minutes * 60 + 60)


def revoke_all_sessions(db: DbSession, user_id: str, tenant_id: str, reason: str) -> int:
    sessions = db.scalars(
        select(Session).where(
            Session.user_id == user_id,
            Session.tenant_id == tenant_id,
            Session.revoked_at.is_(None),
        )
    ).all()
    for sess in sessions:
        revoke_session(db, sess, reason)

    db.flush()
    return len(sessions)


def release_expired_lock(user: User, now: datetime) -> None:
    if user.locked_until is not None and user.locked_until <= now:
        user.locked_until = None
        user.failed_attempts = 0


def record_failed_login(user: User, now: datetime) -> tuple[int, bool]:
    user.failed_attempts = (user.failed_attempts or 0) + 1
    if user.failed_attempts >= settings.lockout_max_attempts:
        user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
        return user.failed_attempts, True
    return user.failed_attempts, False


def current_terms(db: DbSession, tenant_id: str) -> dict | None:
    key = f"terms:cur:{tenant_id}"
    cached = cache.get(key)
    if cached is not None:
        return json.loads(cached) or None
    row = db.scalar(select(TermsVersion).where(TermsVersion.tenant_id == tenant_id, TermsVersion.is_current.is_(True)))
    data = {"id": row.id, "version": row.version} if row is not None else {}
    cache.set(key, json.dumps(data), ex=settings.terms_cache_seconds)
    return data or None


def has_accepted_terms(db: DbSession, user_id: str, terms_id: str) -> bool:
    key = f"terms:ok:{user_id}:{terms_id}"
    if cache.get(key):
        return True
    found = db.scalar(
        select(TermsAcceptance.id).where(TermsAcceptance.user_id == user_id, TermsAcceptance.terms_id == terms_id)
    )
    if found is None:
        return False
    cache.set(key, "1", ex=3600)
    return True


@dataclass
class AuthContext:
    user: User
    tenant: Tenant
    payload: dict
    session_id: str


def get_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: DbSession = Depends(get_db),
) -> AuthContext:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized("missing_token", "Authorization header with a Bearer token is required")
    payload = decode_access_token(credentials.credentials)
    tenant = db.get(Tenant, payload["tid"])
    if tenant is None or tenant.client_id != payload["aud"]:
        raise unauthorized("invalid_token", "Access token is invalid")
    supplied = request.headers.get("x-client-id") or request.query_params.get("client_id")
    if supplied and supplied != tenant.client_id:
        raise unauthorized("invalid_token", "Access token does not belong to this tenant")
    if tenant.status != "active":
        raise AppError(403, "tenant_inactive", "This tenant is not active")
    user = db.scalar(select(User).where(User.id == payload["sub"], User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None:
        raise unauthorized("invalid_token", "Access token is invalid")
    if user.status == "blocked":
        raise AppError(403, "account_blocked", "This account has been blocked")
    if user.status == "disabled":
        raise AppError(403, "account_disabled", "This account has been deactivated")
    if cache.get(f"bl:jti:{payload['jti']}") or cache.get(f"bl:sid:{payload['sid']}"):
        raise unauthorized("token_revoked", "Access token has been revoked")
    enforce_rate_limit("user", user.id, settings.rate_user)
    request.state.user_id = user.id
    request.state.tenant_id = tenant.id
    path = request.url.path
    exempt = (
        path.startswith("/terms")
        or path in TERMS_EXEMPT_PATHS
        or (path in TERMS_EXEMPT_GET_PATHS and request.method == "GET")
    )
    if not exempt and (tenant.options or {}).get("terms_enforced", True):
        terms = current_terms(db, tenant.id)
        if terms is not None and not has_accepted_terms(db, user.id, terms["id"]):
            raise AppError(
                403,
                "terms_required",
                "You must accept the latest terms and conditions to continue",
                {"terms_id": terms["id"], "version": terms["version"]},
            )
    return AuthContext(user=user, tenant=tenant, payload=payload, session_id=payload["sid"])


def require_roles(*roles: str):
    def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if ctx.user.role != "owner" and ctx.user.role not in roles:
            raise AppError(403, "forbidden", "You do not have permission to perform this action")
        return ctx

    return dependency


def require_verified(ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)) -> AuthContext:
    verified = db.scalar(
        select(UserIdentity.id)
        .where(
            UserIdentity.user_id == ctx.user.id,
            UserIdentity.verified_at.is_not(None),
            or_(UserIdentity.verified_via.is_(None), UserIdentity.verified_via != "ui_fallback"),
        )
        .limit(1)
    )
    if verified is None:
        raise AppError(403, "verification_required", "A verified identity is required for this action")
    return ctx
