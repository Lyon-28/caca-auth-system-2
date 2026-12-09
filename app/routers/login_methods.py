import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import Literal
from urllib.parse import urlencode, urlparse

import jwt
from fastapi import APIRouter, Body, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import settings
from app.db import cache, get_db
from app.logs import log_event, write_audit
from app.models import PasskeyCredential, Tenant, User, UserIdentity, utcnow
from app.providers import (
    UA_HEADERS,
    ProviderError,
    detect_device,
    env,
    http,
    json_body,
    locate_ip,
    location_label,
)
from app.routers.identities import identity_out
from app.routers.mfa import load_challenge, load_challenge_user, primary_identity
from app.routers.otp import (
    captcha_passes,
    check_code,
    claim_verified,
    discard_code,
    finish_login,
    issue_code,
    not_ui_fallback,
)
from app.schemas import AppError, build_user_out, normalize_email, ok
from app.security import (
    AuthContext,
    bearer_scheme,
    client_ip,
    decrypt_secret,
    enforce_rate_limit,
    fingerprint,
    generate_token,
    get_auth,
    get_tenant,
    ip_limiter,
    issue_session,
    require_method,
    sha256_hex,
    unauthorized,
)
from app.templates import app_name, render

logger = logging.getLogger("caca.login_methods")

PROVIDERS = {
    "google": {
        "issuer": ["https://accounts.google.com", "accounts.google.com"],
        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_endpoint": "https://oauth2.googleapis.com/token",
        "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
        "scopes": "openid email profile",
    },
    "github": {
        "authorization_endpoint": "https://github.com/login/oauth/authorize",
        "token_endpoint": "https://github.com/login/oauth/access_token",
        "scopes": "read:user user:email",
    },
}

ID_TOKEN_ALGORITHMS = {"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}
MAX_PER_TYPE_PASSKEYS = 10


class OAuthStartIn(BaseModel):
    redirect_uri: str = Field(min_length=8, max_length=512)
    link: bool = False


class OAuthCallbackIn(BaseModel):
    code: str = Field(min_length=1, max_length=2048)
    state: str = Field(min_length=10, max_length=256)


class PasskeyRegisterIn(BaseModel):
    challenge_id: str = Field(min_length=10, max_length=128)
    credential: dict
    name: str | None = Field(default=None, max_length=80)


class PasskeyLoginOptionsIn(BaseModel):
    email: EmailStr | None = None


class PasskeyLoginIn(BaseModel):
    challenge_id: str = Field(min_length=10, max_length=128)
    credential: dict


class QrPollIn(BaseModel):
    qr_id: str = Field(min_length=10, max_length=128)
    poll_token: str = Field(min_length=10, max_length=128)


class QrActionIn(BaseModel):
    qr_id: str = Field(min_length=10, max_length=128)


class TokenBody(BaseModel):
    token: str = Field(min_length=10, max_length=128)


class TelegramBotVerifyIn(TokenBody):
    code: str = Field(pattern=r"^\d{6}$")


class TelegramMfaSendIn(BaseModel):
    mfa_token: str = Field(min_length=10, max_length=256)


class TelegramMfaVerifyIn(TelegramMfaSendIn):
    code: str = Field(pattern=r"^\d{6}$")


def public_base() -> str:
    return (settings.app_base_url or f"http://localhost:{settings.port}").rstrip("/")


def optional_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: DbSession = Depends(get_db),
):
    if credentials is None:
        return None
    return get_auth(request, credentials, db)


def allowed_redirect(tenant: Tenant, uri: str) -> bool:
    uris = list(tenant.redirect_uris or [])
    if settings.mode == "single":
        uris.append(f"{public_base()}/static/dashboard.html")
        uris.extend(item.strip() for item in env("OAUTH_ALLOWED_REDIRECTS").split(",") if item.strip())
    return uri in uris


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def new_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def put_state(record: dict) -> str:
    state = generate_token("st_", 24)
    cache.set(f"oauth:state:{sha256_hex(state)}", json.dumps(record), ex=600)
    return state


def take_state(state: str, tenant: Tenant) -> dict:
    digest = sha256_hex(state)
    key = f"oauth:state:{digest}"
    raw = cache.get(key)
    if raw is None or cache.incr(f"oauth:used:{digest}", ex=900) != 1:
        raise AppError(400, "state_invalid", "The sign-in session is invalid or has expired")
    cache.delete(key)
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        raise AppError(400, "state_invalid", "The sign-in session is invalid or has expired")
    return record


def save_keep_ttl(key: str, record: dict) -> None:
    ttl = cache.ttl(key)
    if ttl < 1:
        raise AppError(410, "session_expired", "This session has expired")
    cache.set(key, json.dumps(record), ex=ttl)


def provider_config(tenant: Tenant, name: str) -> dict:
    custom = ((tenant.options or {}).get("oauth") or {}).get(name) or {}
    client_id = custom.get("client_id") or env(f"{name.upper()}_CLIENT_ID")
    secret = ""
    if custom.get("client_secret_enc"):
        secret = decrypt_secret(custom["client_secret_enc"]) or ""
    secret = secret or env(f"{name.upper()}_CLIENT_SECRET")
    if not client_id or not secret:
        raise AppError(503, "provider_not_configured", "This sign-in provider is not configured")
    return {**PROVIDERS[name], "client_id": client_id, "client_secret": secret}


def authorize_url(cfg: dict, redirect_uri: str, state: str, challenge: str, nonce: str | None, extra: dict | None = None) -> str:
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": cfg["scopes"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if nonce:
        params["nonce"] = nonce
    params.update(extra or {})
    separator = "&" if "?" in cfg["authorization_endpoint"] else "?"
    return f"{cfg['authorization_endpoint']}{separator}{urlencode(params)}"


def exchange_code(cfg: dict, code: str, redirect_uri: str, verifier: str) -> dict:
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": cfg["client_id"],
        "client_secret": cfg["client_secret"],
        "code_verifier": verifier,
    }
    try:
        response = http("POST", cfg["token_endpoint"], data=data, headers={"Accept": "application/json"})
    except ProviderError as exc:
        raise AppError(400, "oauth_exchange_failed", "The provider rejected the sign-in code") from exc
    body = json_body(response)
    if body.get("error"):
        raise AppError(400, "oauth_exchange_failed", "The provider rejected the sign-in code")
    return body


def fetch_jwks(uri: str, refresh: bool = False) -> dict:
    key = "oidc:jwks:" + sha256_hex(uri)
    if not refresh:
        cached = cache.get(key)
        if cached:
            return json.loads(cached)
    try:
        body = json_body(http("GET", uri, headers=UA_HEADERS))
    except ProviderError as exc:
        raise AppError(502, "provider_error", "Unable to reach the identity provider") from exc
    cache.set(key, json.dumps(body), ex=3600)
    return body


def verify_id_token(cfg: dict, id_token: str, nonce: str | None) -> dict:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise AppError(401, "id_token_invalid", "The identity token is invalid") from exc
    algorithm = header.get("alg")
    if algorithm not in ID_TOKEN_ALGORITHMS:
        raise AppError(401, "id_token_invalid", "The identity token is invalid")
    kid = header.get("kid")

    def find(keys: list):
        if kid is None and len(keys) == 1:
            return keys[0]
        return next((item for item in keys if item.get("kid") == kid), None)

    jwk = find(fetch_jwks(cfg["jwks_uri"]).get("keys", []))
    if jwk is None:
        jwk = find(fetch_jwks(cfg["jwks_uri"], refresh=True).get("keys", []))
    if jwk is None:
        raise AppError(401, "id_token_invalid", "The identity token is invalid")
    try:
        claims = jwt.decode(
            id_token,
            jwt.PyJWK(jwk).key,
            algorithms=[algorithm],
            audience=cfg["client_id"],
            issuer=cfg["issuer"],
            leeway=30,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except (jwt.InvalidTokenError, ValueError) as exc:
        raise AppError(401, "id_token_invalid", "The identity token is invalid") from exc
    if nonce is not None and not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise AppError(401, "id_token_invalid", "The identity token is invalid")
    return claims


def oidc_profile(claims: dict) -> dict:
    verified = claims.get("email_verified")
    if isinstance(verified, str):
        verified = verified.lower() == "true"
    name = claims.get("name") or " ".join(
        str(part) for part in (claims.get("given_name"), claims.get("family_name")) if part
    )
    email = claims.get("email")
    return {
        "sub": str(claims["sub"]),
        "email": normalize_email(email) if isinstance(email, str) and email else None,
        "email_verified": bool(verified),
        "name": name or None,
    }


def github_profile(access_token: str) -> dict:
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": UA_HEADERS["User-Agent"],
    }
    try:
        user = json_body(http("GET", "https://api.github.com/user", headers=headers))
        emails_response = http("GET", "https://api.github.com/user/emails", headers=headers)
    except ProviderError as exc:
        raise AppError(502, "provider_error", "Unable to reach the identity provider") from exc
    try:
        emails = emails_response.json()
    except ValueError:
        emails = []
    if not isinstance(emails, list):
        emails = []
    verified = [item for item in emails if isinstance(item, dict) and item.get("verified") and item.get("email")]
    chosen = next((item for item in verified if item.get("primary")), verified[0] if verified else None)
    if user.get("id") is None:
        raise AppError(502, "provider_error", "The identity provider returned an invalid profile")
    return {
        "sub": str(user["id"]),
        "email": normalize_email(chosen["email"]) if chosen else None,
        "email_verified": chosen is not None,
        "name": user.get("name") or user.get("login"),
    }


def add_verified_email(db: DbSession, tenant: Tenant, user: User, email: str, via: str):
    email = normalize_email(email)
    taken = db.scalar(
        select(UserIdentity.id).where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.type == "email",
            UserIdentity.value == email,
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
            UserIdentity.user_id != user.id,
        )
    )
    if taken is not None:
        return None
    row = db.scalar(
        select(UserIdentity).where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.user_id == user.id,
            UserIdentity.type == "email",
            UserIdentity.value == email,
        )
    )
    if row is None:
        has_primary = db.scalar(
            select(UserIdentity.id).where(
                UserIdentity.user_id == user.id, UserIdentity.type == "email", UserIdentity.is_primary.is_(True)
            )
        )
        row = UserIdentity(
            tenant_id=tenant.id, user_id=user.id, type="email", value=email, is_primary=has_primary is None
        )
        db.add(row)
        db.flush()
    if row.verified_at is None:
        try:
            claim_verified(db, row, via)
        except AppError:
            return None
    return row


def safe_claim(db: DbSession, identity: UserIdentity, via: str) -> None:
    try:
        claim_verified(db, identity, via)
    except IntegrityError:
        db.rollback()
        raise AppError(409, "identity_taken", "This identity is already registered")


def attach_identity(
    db: DbSession,
    request: Request,
    tenant: Tenant,
    user: User,
    id_type: str,
    value: str,
    via: str,
    email: str | None = None,
) -> UserIdentity:
    mine = db.scalar(
        select(UserIdentity).where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.user_id == user.id,
            UserIdentity.type == id_type,
            UserIdentity.value == value,
        )
    )
    if mine is not None and mine.verified_at is not None:
        return mine
    owner = db.scalar(
        select(UserIdentity).where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.type == id_type,
            UserIdentity.value == value,
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
            UserIdentity.user_id != user.id,
        )
    )
    existing_count = db.scalar(
        select(func.count(UserIdentity.id)).where(
            UserIdentity.user_id == user.id,
            UserIdentity.type == id_type,
            UserIdentity.verified_at.is_not(None),
        )
    )
    if mine is None:
        mine = UserIdentity(
            tenant_id=tenant.id, user_id=user.id, type=id_type, value=value, is_primary=(existing_count or 0) == 0
        )
        db.add(mine)
        db.flush()
    if owner is not None:
        token = generate_token("mg_", 32)
        record = {
            "tenant_id": tenant.id,
            "target_user_id": user.id,
            "source_user_id": owner.user_id,
            "identity_id": mine.id,
        }
        cache.set(f"merge:{sha256_hex(token)}", json.dumps(record), ex=900)
        db.commit()
        raise AppError(
            409,
            "identity_in_use",
            "This identity belongs to another account",
            {"merge_available": True, "merge_token": token, "expires_in": 900},
        )
    safe_claim(db, mine, via)
    if email:
        add_verified_email(db, tenant, user, email, via)
    if user.is_anonymous:
        user.is_anonymous = False
        if user.role == "anonymous":
            user.role = "user"
    write_audit(
        db, tenant.id, user.id, "identity_added", request, {"type": id_type, "identity": fingerprint(value)}
    )
    db.commit()
    return mine


def social_login(
    request: Request,
    db: DbSession,
    tenant: Tenant,
    id_type: str,
    value: str,
    profile: dict,
    method: str,
    trust_email: bool,
):
    owner = db.execute(
        select(UserIdentity, User)
        .join(User, User.id == UserIdentity.user_id)
        .where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.type == id_type,
            UserIdentity.value == value,
            UserIdentity.verified_at.is_not(None),
            User.tenant_id == tenant.id,
            User.deleted_at.is_(None),
        )
    ).first()
    created = False
    email = profile.get("email")
    verified_email = bool(email and profile.get("email_verified"))
    if owner is not None:
        user = owner[1]
    else:
        user = None
        if verified_email and trust_email:
            user = db.scalar(
                select(User)
                .join(UserIdentity, UserIdentity.user_id == User.id)
                .where(
                    UserIdentity.tenant_id == tenant.id,
                    UserIdentity.type == "email",
                    UserIdentity.value == email,
                    UserIdentity.verified_at.is_not(None),
                    not_ui_fallback(),
                    User.tenant_id == tenant.id,
                    User.deleted_at.is_(None),
                )
                .limit(1)
            )
        if user is None:
            user = User(tenant_id=tenant.id, name=(profile.get("name") or "")[:100] or None, role="user")
            db.add(user)
            db.flush()
            created = True
        identity = UserIdentity(
            tenant_id=tenant.id,
            user_id=user.id,
            type=id_type,
            value=value,
            is_primary=created,
        )
        db.add(identity)
        db.flush()
        safe_claim(db, identity, "oauth")
        if verified_email:
            add_verified_email(db, tenant, user, email, "oauth")
        if not created:
            write_audit(
                db, tenant.id, user.id, "identity_added", request, {"type": id_type, "identity": fingerprint(value)}
            )
            db.commit()
    return finish_login(request, db, tenant, user, method, created, {"identity": fingerprint(value)})


def finish_link(
    request: Request,
    db: DbSession,
    tenant: Tenant,
    ctx: AuthContext | None,
    expected_user_id: str | None,
    id_type: str,
    value: str,
    profile: dict,
):
    if ctx is None or ctx.user.id != expected_user_id or ctx.tenant.id != tenant.id:
        raise unauthorized("missing_token", "Sign in first to link this account")
    email = profile.get("email") if profile.get("email_verified") else None
    identity = attach_identity(db, request, tenant, ctx.user, id_type, value, "oauth", email)
    return ok(request, {"linked": True, "identity": identity_out(identity)})


def ensure_active(user: User) -> None:
    if user.deleted_at is not None or user.status == "disabled":
        raise AppError(403, "account_disabled", "This account has been deactivated")
    if user.status == "blocked":
        raise AppError(403, "account_blocked", "This account has been blocked")


oauth_router = APIRouter(prefix="/auth/oauth", tags=["social"])


@oauth_router.post("/{provider}/start")
def oauth_start(
    provider: Literal["google", "github"],
    request: Request,
    body: OAuthStartIn,
    tenant: Tenant = Depends(get_tenant),
    ctx: AuthContext | None = Depends(optional_auth),
    _: None = Depends(ip_limiter("oauth", "rate_general")),
):
    require_method(tenant, provider)
    if body.link and (ctx is None or ctx.tenant.id != tenant.id):
        raise unauthorized("missing_token", "Sign in first to link this account")
    if not allowed_redirect(tenant, body.redirect_uri):
        raise AppError(400, "redirect_uri_not_allowed", "This redirect URI is not registered")
    cfg = provider_config(tenant, provider)
    verifier, challenge = new_pkce()
    nonce = generate_token("n_", 16)
    state = put_state(
        {
            "tenant_id": tenant.id,
            "provider": provider,
            "redirect_uri": body.redirect_uri,
            "verifier": verifier,
            "nonce": nonce,
            "link_user_id": ctx.user.id if body.link and ctx else None,
        }
    )
    extra = {"prompt": "select_account"} if provider == "google" else None
    url = authorize_url(cfg, body.redirect_uri, state, challenge, nonce if provider == "google" else None, extra)
    return ok(request, {"authorize_url": url, "state": state, "expires_in": 600})


@oauth_router.post("/{provider}/callback")
def oauth_callback(
    provider: Literal["google", "github"],
    request: Request,
    body: OAuthCallbackIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    ctx: AuthContext | None = Depends(optional_auth),
    _: None = Depends(ip_limiter("oauth_cb", "rate_general")),
):
    require_method(tenant, provider)
    record = take_state(body.state, tenant)
    if record["provider"] != provider:
        raise AppError(400, "state_invalid", "The sign-in session is invalid or has expired")
    cfg = provider_config(tenant, provider)
    tokens = exchange_code(cfg, body.code, record["redirect_uri"], record["verifier"])
    if provider == "google":
        id_token = tokens.get("id_token")
        if not id_token:
            raise AppError(502, "provider_error", "The identity provider returned no identity token")
        profile = oidc_profile(verify_id_token(cfg, id_token, record["nonce"]))
    else:
        access_token = tokens.get("access_token")
        if not access_token:
            raise AppError(502, "provider_error", "The identity provider returned no access token")
        profile = github_profile(access_token)
    value = profile["sub"]
    if record.get("link_user_id"):
        return finish_link(request, db, tenant, ctx, record["link_user_id"], provider, value, profile)
    return social_login(request, db, tenant, provider, value, profile, provider, True)


anonymous_router = APIRouter(prefix="/auth", tags=["anonymous"])


@anonymous_router.post("/anonymous")
def anonymous_login(
    request: Request,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("anon", "rate_register_ip")),
):
    require_method(tenant, "anonymous")
    if not captcha_passes(request):
        raise AppError(400, "captcha_failed", "Captcha verification failed")
    enforce_rate_limit("anon_day", f"{tenant.id}:{client_ip(request)}", "10/86400")
    user = User(tenant_id=tenant.id, role="anonymous", is_anonymous=True)
    db.add(user)
    db.flush()
    tokens = issue_session(db, request, user, tenant, "anonymous")
    write_audit(db, tenant.id, user.id, "anonymous_created", request, {"session_id": tokens["session_id"]})
    db.commit()
    return ok(request, {"user": build_user_out(db, user), **tokens}, status_code=201)


passkey_router = APIRouter(prefix="/auth/passkey", tags=["passkey"])


def rp_id() -> str:
    configured = env("WEBAUTHN_RP_ID")
    if configured:
        return configured
    return urlparse(public_base()).hostname or "localhost"


def rp_origins() -> list[str]:
    raw = env("WEBAUTHN_ORIGINS")
    if raw:
        return [item.strip() for item in raw.split(",") if item.strip()]
    parsed = urlparse(public_base())
    return [f"{parsed.scheme}://{parsed.netloc}"]


def put_challenge(kind: str, challenge: bytes, tenant: Tenant, user_id: str | None) -> str:
    challenge_id = generate_token("pc_", 24)
    record = {
        "kind": kind,
        "challenge": bytes_to_base64url(challenge),
        "tenant_id": tenant.id,
        "user_id": user_id,
    }
    cache.set(f"pk:chal:{sha256_hex(challenge_id)}", json.dumps(record), ex=300)
    return challenge_id


def take_challenge(challenge_id: str, kind: str, tenant: Tenant) -> dict:
    digest = sha256_hex(challenge_id)
    key = f"pk:chal:{digest}"
    raw = cache.get(key)
    if raw is None or cache.incr(f"pk:used:{digest}", ex=600) != 1:
        raise AppError(400, "passkey_invalid", "The passkey request is invalid or has expired")
    cache.delete(key)
    record = json.loads(raw)
    if record["kind"] != kind or record["tenant_id"] != tenant.id:
        raise AppError(400, "passkey_invalid", "The passkey request is invalid or has expired")
    return record


def passkey_out(row: PasskeyCredential) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "transports": row.transports or [],
        "created_at": row.created_at,
        "last_used_at": row.last_used_at,
    }


def descriptors(rows) -> list[PublicKeyCredentialDescriptor]:
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(row.credential_id)) for row in rows]


@passkey_router.get("")
def passkey_list(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    rows = db.scalars(
        select(PasskeyCredential)
        .where(PasskeyCredential.user_id == ctx.user.id)
        .order_by(PasskeyCredential.created_at)
    ).all()
    return ok(request, {"passkeys": [passkey_out(row) for row in rows]})


@passkey_router.post("/register/options")
def passkey_register_options(
    request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    require_method(ctx.tenant, "passkey")
    rows = db.scalars(select(PasskeyCredential).where(PasskeyCredential.user_id == ctx.user.id)).all()
    if len(rows) >= MAX_PER_TYPE_PASSKEYS:
        raise AppError(400, "passkey_limit", "You have reached the maximum number of passkeys")
    email = primary_identity(db, ctx.user, "email")
    label = email.value if email is not None else ctx.user.id
    options = generate_registration_options(
        rp_id=rp_id(),
        rp_name=app_name(ctx.tenant),
        user_id=ctx.user.id.encode("utf-8"),
        user_name=label,
        user_display_name=ctx.user.name or label,
        exclude_credentials=descriptors(rows),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    challenge_id = put_challenge("register", options.challenge, ctx.tenant, ctx.user.id)
    return ok(request, {"challenge_id": challenge_id, "options": json.loads(options_to_json(options))})


@passkey_router.post("/register/verify")
def passkey_register_verify(
    request: Request,
    body: PasskeyRegisterIn,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    require_method(ctx.tenant, "passkey")
    record = take_challenge(body.challenge_id, "register", ctx.tenant)
    if record["user_id"] != ctx.user.id:
        raise AppError(400, "passkey_invalid", "The passkey request is invalid or has expired")
    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(record["challenge"]),
            expected_rp_id=rp_id(),
            expected_origin=rp_origins(),
            require_user_verification=False,
        )
    except Exception as exc:
        raise AppError(400, "passkey_invalid", "The passkey could not be verified") from exc
    credential_id = bytes_to_base64url(verified.credential_id)
    duplicate = db.scalar(select(PasskeyCredential.id).where(PasskeyCredential.credential_id == credential_id))
    if duplicate is not None:
        raise AppError(409, "passkey_exists", "This passkey is already registered")
    response_data = body.credential.get("response")
    transports = response_data.get("transports") if isinstance(response_data, dict) else None
    row = PasskeyCredential(
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        credential_id=credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        name=(body.name or "").strip() or "Passkey",
        transports=[str(item) for item in transports][:6] if isinstance(transports, list) else [],
    )
    db.add(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "passkey_registered", request, {})
    db.commit()
    return ok(request, {"passkey": passkey_out(row)}, status_code=201)


@passkey_router.post("/login/options")
def passkey_login_options(
    request: Request,
    body: PasskeyLoginOptionsIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("passkey_opt", "rate_login_ip")),
):
    require_method(tenant, "passkey")
    allow = []
    user_id = None
    if body.email:
        email = normalize_email(body.email)
        found = db.scalar(
            select(UserIdentity.user_id).where(
                UserIdentity.tenant_id == tenant.id,
                UserIdentity.type == "email",
                UserIdentity.value == email,
                UserIdentity.verified_at.is_not(None),
            )
        )
        if found is not None:
            rows = db.scalars(select(PasskeyCredential).where(PasskeyCredential.user_id == found)).all()
            allow = descriptors(rows)
            user_id = found if rows else None
    options = generate_authentication_options(
        rp_id=rp_id(),
        allow_credentials=allow or None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    challenge_id = put_challenge("login", options.challenge, tenant, user_id)
    return ok(request, {"challenge_id": challenge_id, "options": json.loads(options_to_json(options))})


@passkey_router.post("/login/verify")
def passkey_login_verify(
    request: Request,
    body: PasskeyLoginIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("passkey_ver", "rate_login_ip")),
):
    require_method(tenant, "passkey")
    record = take_challenge(body.challenge_id, "login", tenant)
    credential_id = body.credential.get("id")
    row = None
    if isinstance(credential_id, str):
        row = db.scalar(
            select(PasskeyCredential).where(
                PasskeyCredential.credential_id == credential_id, PasskeyCredential.tenant_id == tenant.id
            )
        )
    if row is None or (record.get("user_id") and record["user_id"] != row.user_id):
        raise AppError(401, "passkey_invalid", "The passkey could not be verified")
    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(record["challenge"]),
            expected_rp_id=rp_id(),
            expected_origin=rp_origins(),
            credential_public_key=row.public_key,
            credential_current_sign_count=row.sign_count,
            require_user_verification=False,
        )
    except Exception as exc:
        raise AppError(401, "passkey_invalid", "The passkey could not be verified") from exc
    user = db.scalar(select(User).where(User.id == row.user_id, User.tenant_id == tenant.id))
    if user is None:
        raise AppError(401, "passkey_invalid", "The passkey could not be verified")
    row.sign_count = verified.new_sign_count
    row.last_used_at = utcnow()
    return finish_login(request, db, tenant, user, "passkey", False, {"passkey_id": row.id})


@passkey_router.delete("/{passkey_id}")
def passkey_delete(
    passkey_id: str, request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    row = db.scalar(
        select(PasskeyCredential).where(PasskeyCredential.id == passkey_id, PasskeyCredential.user_id == ctx.user.id)
    )
    if row is None:
        raise AppError(404, "passkey_not_found", "Passkey not found")
    total = db.scalar(select(func.count(PasskeyCredential.id)).where(PasskeyCredential.user_id == ctx.user.id)) or 0
    verified = db.scalar(
        select(func.count(UserIdentity.id)).where(
            UserIdentity.user_id == ctx.user.id, UserIdentity.verified_at.is_not(None), not_ui_fallback()
        )
    ) or 0
    if total <= 1 and not ctx.user.password_hash and verified == 0:
        raise AppError(409, "last_login_method", "You cannot remove your only way to sign in")
    db.delete(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "passkey_removed", request, {})
    db.commit()
    return ok(request, {"removed": True})


qr_router = APIRouter(prefix="/auth/qr", tags=["qr"])
QR_TTL = 120


def qr_load(qr_id: str, tenant: Tenant) -> tuple[str, dict]:
    digest = sha256_hex(qr_id)
    raw = cache.get(f"qr:{digest}")
    if raw is None:
        raise AppError(410, "qr_expired", "This QR code has expired")
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        raise AppError(410, "qr_expired", "This QR code has expired")
    return digest, record


@qr_router.post("/create")
def qr_create(
    request: Request,
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("qr_create", "rate_login_ip")),
):
    require_method(tenant, "qr")
    qr_id = generate_token("qr_", 24)
    poll_token = generate_token("qp_", 24)
    ip = client_ip(request)
    device = detect_device(request.headers.get("user-agent", ""))
    record = {
        "tenant_id": tenant.id,
        "poll_hash": sha256_hex(poll_token),
        "status": "pending",
        "user_id": None,
        "device": device.get("device_name"),
        "location": location_label(locate_ip(ip)),
    }
    cache.set(f"qr:{sha256_hex(qr_id)}", json.dumps(record), ex=QR_TTL)
    return ok(
        request,
        {
            "qr_id": qr_id,
            "poll_token": poll_token,
            "qr_payload": f"caca-qr:{qr_id}",
            "expires_in": QR_TTL,
            "poll_interval": 2,
        },
    )


@qr_router.post("/poll")
def qr_poll(
    request: Request,
    body: QrPollIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("qr_poll", "rate_general")),
):
    require_method(tenant, "qr")
    digest = sha256_hex(body.qr_id)
    raw = cache.get(f"qr:{digest}")
    if raw is None:
        return ok(request, {"status": "expired"})
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id or not hmac.compare_digest(record["poll_hash"], sha256_hex(body.poll_token)):
        return ok(request, {"status": "expired"})
    status = record["status"]
    if status in ("pending", "scanned"):
        return ok(request, {"status": status})
    if status == "rejected":
        cache.delete(f"qr:{digest}")
        return ok(request, {"status": "rejected"})
    if cache.incr(f"qr:done:{digest}", ex=QR_TTL) != 1:
        return ok(request, {"status": "expired"})
    cache.delete(f"qr:{digest}")
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None:
        return ok(request, {"status": "expired"})
    ensure_active(user)
    tokens = issue_session(db, request, user, tenant, "qr", mfa_verified=True)
    write_audit(
        db, tenant.id, user.id, "login_success", request, {"method": "qr", "session_id": tokens["session_id"]}
    )
    db.commit()
    return ok(request, {"status": "approved", "user": build_user_out(db, user), **tokens})


def qr_guard(ctx: AuthContext) -> None:
    if ctx.user.is_anonymous:
        raise AppError(403, "forbidden", "Anonymous sessions cannot approve a sign-in")


@qr_router.post("/scan")
def qr_scan(
    request: Request,
    body: QrActionIn,
    ctx: AuthContext = Depends(get_auth),
    _: None = Depends(ip_limiter("qr_scan", "rate_general")),
):
    qr_guard(ctx)
    digest, record = qr_load(body.qr_id, ctx.tenant)
    if record["status"] != "pending":
        raise AppError(409, "qr_not_pending", "This QR code has already been used")
    record["status"] = "scanned"
    record["user_id"] = ctx.user.id
    save_keep_ttl(f"qr:{digest}", record)
    return ok(request, {"device": record["device"], "location": record["location"], "expires_in": cache.ttl(f"qr:{digest}")})


@qr_router.post("/approve")
def qr_approve(
    request: Request,
    body: QrActionIn,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    qr_guard(ctx)
    digest, record = qr_load(body.qr_id, ctx.tenant)
    if record["status"] != "scanned" or record["user_id"] != ctx.user.id:
        raise AppError(409, "qr_not_scanned", "Scan this QR code before approving")
    record["status"] = "approved"
    save_keep_ttl(f"qr:{digest}", record)
    write_audit(db, ctx.tenant.id, ctx.user.id, "qr_login_approved", request, {"device": record["device"]})
    db.commit()
    return ok(request, {"approved": True})


@qr_router.post("/reject")
def qr_reject(request: Request, body: QrActionIn, ctx: AuthContext = Depends(get_auth)):
    qr_guard(ctx)
    digest, record = qr_load(body.qr_id, ctx.tenant)
    if record["status"] not in ("pending", "scanned") or record["user_id"] not in (None, ctx.user.id):
        raise AppError(409, "qr_not_pending", "This QR code can no longer be rejected")
    record["status"] = "rejected"
    save_keep_ttl(f"qr:{digest}", record)
    return ok(request, {"rejected": True})


telegram_router = APIRouter(prefix="/auth/telegram", tags=["telegram"])


def verify_telegram_widget(data: dict) -> dict:
    token = env("TELEGRAM_BOT_TOKEN")
    if not token:
        raise AppError(503, "provider_not_configured", "Telegram login is not configured")
    if not data or len(data) > 12:
        raise AppError(400, "telegram_invalid", "The Telegram login data is invalid")
    fields = {str(key): str(value) for key, value in data.items() if value is not None and len(str(value)) <= 512}
    received = fields.pop("hash", "")
    check = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    secret = hashlib.sha256(token.encode("utf-8")).digest()
    expected = hmac.new(secret, check.encode("utf-8"), hashlib.sha256).hexdigest()
    if not received or not hmac.compare_digest(expected, received):
        raise AppError(401, "telegram_invalid", "The Telegram login data is invalid")
    try:
        auth_date = int(fields.get("auth_date", "0"))
    except ValueError:
        auth_date = 0
    if abs(time.time() - auth_date) > 600 or not fields.get("id", "").isdigit():
        raise AppError(401, "telegram_invalid", "The Telegram login data is invalid or has expired")
    if cache.incr(f"tg:used:{received}", ex=900) != 1:
        raise AppError(401, "telegram_invalid", "The Telegram login data is invalid or has expired")
    return fields


def telegram_profile(fields: dict) -> dict:
    name = " ".join(part for part in (fields.get("first_name"), fields.get("last_name")) if part)
    return {"sub": fields["id"], "email": None, "email_verified": False, "name": name or fields.get("username")}


@telegram_router.post("/login")
def telegram_login(
    request: Request,
    payload: dict = Body(...),
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tg_login", "rate_login_ip")),
):
    require_method(tenant, "telegram")
    fields = verify_telegram_widget(payload)
    return social_login(request, db, tenant, "telegram", fields["id"], telegram_profile(fields), "telegram", False)


@telegram_router.post("/link")
def telegram_link(
    request: Request,
    payload: dict = Body(...),
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    require_method(ctx.tenant, "telegram")
    fields = verify_telegram_widget(payload)
    identity = attach_identity(db, request, ctx.tenant, ctx.user, "telegram", fields["id"], "provider")
    return ok(request, {"linked": True, "identity": identity_out(identity)})


telegram_bot_router = APIRouter(prefix="/auth/telegram-bot", tags=["telegram"])
TGB_TTL = 600


def tg_send(chat_id: str, text: str) -> bool:
    token = env("TELEGRAM_BOT_TOKEN")
    if not token:
        return False
    try:
        http("POST", f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": text})
    except ProviderError:
        return False
    return True


def tgb_start(tenant: Tenant, mode: str, user_id: str | None) -> dict:
    username = env("TELEGRAM_BOT_USERNAME").lstrip("@")
    if not username or not env("TELEGRAM_BOT_TOKEN"):
        raise AppError(503, "provider_not_configured", "The Telegram bot is not configured")
    token = generate_token("tgb_", 24)
    record = {"tenant_id": tenant.id, "mode": mode, "user_id": user_id, "status": "waiting"}
    cache.set(f"tgb:{sha256_hex(token)}", json.dumps(record), ex=TGB_TTL)
    return {"token": token, "deep_link": f"https://t.me/{username}?start={token}", "expires_in": TGB_TTL}


def tgb_load(token: str, tenant: Tenant) -> tuple[str, dict]:
    digest = sha256_hex(token)
    raw = cache.get(f"tgb:{digest}")
    if raw is None:
        raise AppError(410, "token_expired", "This Telegram session has expired")
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        raise AppError(410, "token_expired", "This Telegram session has expired")
    return digest, record


@telegram_bot_router.post("/start")
def telegram_bot_start(
    request: Request,
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tgb_start", "rate_login_ip")),
):
    require_method(tenant, "telegram_bot")
    return ok(request, tgb_start(tenant, "login", None))


@telegram_bot_router.post("/link/start")
def telegram_bot_link_start(request: Request, ctx: AuthContext = Depends(get_auth)):
    require_method(ctx.tenant, "telegram_bot")
    return ok(request, tgb_start(ctx.tenant, "link", ctx.user.id))


@telegram_bot_router.post("/status")
def telegram_bot_status(
    request: Request,
    body: TokenBody,
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tgb_status", "rate_general")),
):
    digest = sha256_hex(body.token)
    raw = cache.get(f"tgb:{digest}")
    if raw is None:
        return ok(request, {"status": "expired"})
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        return ok(request, {"status": "expired"})
    return ok(request, {"status": record["status"]})


@telegram_bot_router.post("/verify")
def telegram_bot_verify(
    request: Request,
    body: TelegramBotVerifyIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tgb_verify", "rate_login_ip")),
):
    require_method(tenant, "telegram_bot")
    digest, record = tgb_load(body.token, tenant)
    if record["mode"] != "login" or record["status"] != "otp_sent":
        raise AppError(409, "otp_not_sent", "No code has been sent for this session")
    target = f"tg:{record['chat_id']}"
    check_code(tenant.id, "tgbot", target, body.code)
    if cache.incr(f"tgb:done:{digest}", ex=TGB_TTL) != 1:
        raise AppError(410, "token_expired", "This Telegram session has expired")
    cache.delete(f"tgb:{digest}")
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None:
        raise AppError(410, "token_expired", "This Telegram session has expired")
    return finish_login(request, db, tenant, user, "telegram_bot", False, {"identity": fingerprint(target)})


@telegram_bot_router.post("/webhook")
def telegram_bot_webhook(
    request: Request,
    payload: dict = Body(...),
    db: DbSession = Depends(get_db),
):
    secret = env("TELEGRAM_WEBHOOK_SECRET")
    supplied = request.headers.get("x-telegram-bot-api-secret-token", "")
    if not secret or not hmac.compare_digest(secret, supplied):
        raise AppError(403, "forbidden", "Invalid webhook secret")
    message = payload.get("message") or {}
    text = str(message.get("text") or "").strip()
    chat = message.get("chat") or {}
    sender = message.get("from") or {}
    if chat.get("type") != "private" or sender.get("id") is None or not text.startswith("/start"):
        return ok(request, {"ok": True})
    chat_id = str(sender["id"])
    parts = text.split(maxsplit=1)
    if len(parts) < 2:
        tg_send(chat_id, "Buka bot ini lewat tombol login atau tautkan Telegram di aplikasi.")
        return ok(request, {"ok": True})
    digest = sha256_hex(parts[1].strip())
    key = f"tgb:{digest}"
    raw = cache.get(key)
    if raw is None:
        tg_send(chat_id, "Sesi ini sudah kedaluwarsa. Ulangi dari aplikasi.")
        return ok(request, {"ok": True})
    record = json.loads(raw)
    tenant = db.get(Tenant, record["tenant_id"])
    if tenant is None or tenant.status != "active" or record["status"] != "waiting":
        tg_send(chat_id, "Sesi ini tidak dapat dipakai lagi. Ulangi dari aplikasi.")
        return ok(request, {"ok": True})
    owner = db.execute(
        select(UserIdentity, User)
        .join(User, User.id == UserIdentity.user_id)
        .where(
            UserIdentity.tenant_id == tenant.id,
            UserIdentity.type == "telegram",
            UserIdentity.value == chat_id,
            UserIdentity.verified_at.is_not(None),
            User.tenant_id == tenant.id,
            User.deleted_at.is_(None),
        )
    ).first()
    if record["mode"] == "link":
        user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
        if user is None or user.deleted_at is not None:
            record["status"] = "invalid"
            tg_send(chat_id, "Sesi ini tidak valid.")
        elif owner is not None and owner[1].id != user.id:
            record["status"] = "conflict"
            tg_send(chat_id, "Akun Telegram ini sudah terhubung ke akun lain.")
        else:
            attach_identity(db, request, tenant, user, "telegram", chat_id, "provider")
            record["status"] = "linked"
            tg_send(chat_id, "Telegram berhasil ditautkan ke akun Anda.")
        save_keep_ttl(key, record)
        return ok(request, {"ok": True})
    if owner is None or owner[1].status != "active":
        record["status"] = "unbound"
        save_keep_ttl(key, record)
        tg_send(chat_id, "Akun Telegram ini belum terhubung. Tautkan dari pengaturan akun terlebih dahulu.")
        return ok(request, {"ok": True})
    try:
        enforce_rate_limit("tgbot_otp", f"{tenant.id}:{chat_id}", "5/86400")
    except AppError:
        tg_send(chat_id, "Terlalu banyak permintaan kode. Coba lagi besok.")
        return ok(request, {"ok": True})
    user = owner[1]
    target = f"tg:{chat_id}"
    code = issue_code(tenant.id, "tgbot", target)
    locale = user.locale if user.locale in ("id", "en") else "id"
    rendered = render(tenant, "otp", locale, short=True, code=code)
    if not tg_send(chat_id, rendered["text"]):
        discard_code(tenant.id, "tgbot", target)
        return ok(request, {"ok": True})
    record["status"] = "otp_sent"
    record["user_id"] = user.id
    record["chat_id"] = chat_id
    save_keep_ttl(key, record)
    write_audit(db, tenant.id, user.id, "telegram_otp_sent", request, {"identity": fingerprint(target)})
    db.commit()
    return ok(request, {"ok": True})


telegram_mfa_router = APIRouter(prefix="/auth/mfa/telegram", tags=["mfa"])


def telegram_identity(db: DbSession, user: User) -> UserIdentity:
    identity = db.scalar(
        select(UserIdentity)
        .where(
            UserIdentity.user_id == user.id,
            UserIdentity.type == "telegram",
            UserIdentity.verified_at.is_not(None),
        )
        .limit(1)
    )
    if identity is None:
        raise AppError(400, "mfa_method_unavailable", "This verification method is not available")
    return identity


@telegram_mfa_router.post("/send")
def telegram_mfa_send(
    request: Request,
    body: TelegramMfaSendIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tg_mfa_send", "rate_login_ip")),
):
    digest, record = load_challenge(body.mfa_token, tenant)
    user = load_challenge_user(db, tenant, record)
    identity = telegram_identity(db, user)
    enforce_rate_limit("tg_mfa", f"{tenant.id}:{identity.value}", "5/3600")
    target = f"tg:{identity.value}"
    code = issue_code(tenant.id, f"mfa:{user.id}", target)
    locale = user.locale if user.locale in ("id", "en") else "id"
    rendered = render(tenant, "otp", locale, short=True, code=code)
    if not tg_send(identity.value, rendered["text"]):
        discard_code(tenant.id, f"mfa:{user.id}", target)
        raise AppError(503, "delivery_failed", "Unable to send the code right now, please try again")
    write_audit(db, tenant.id, user.id, "mfa_code_sent", request, {"identity": fingerprint(target), "channel": "telegram"})
    db.commit()
    return ok(request, {"sent": True, "channel": "telegram", "expires_in": settings.otp_ttl_seconds})


@telegram_mfa_router.post("/verify")
def telegram_mfa_verify(
    request: Request,
    body: TelegramMfaVerifyIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("tg_mfa_verify", "rate_login_ip")),
):
    digest, record = load_challenge(body.mfa_token, tenant)
    attempts = cache.incr(f"mfa:att:{digest}", ex=settings.mfa_challenge_ttl_seconds)
    if attempts > settings.mfa_max_attempts:
        cache.delete(f"mfa:ch:{digest}", f"mfa:att:{digest}")
        raise AppError(429, "too_many_attempts", "Too many failed attempts, please sign in again")
    user = load_challenge_user(db, tenant, record)
    identity = telegram_identity(db, user)
    try:
        check_code(tenant.id, f"mfa:{user.id}", f"tg:{identity.value}", body.code)
    except AppError:
        write_audit(db, tenant.id, user.id, "mfa_failed", request, {"method": "telegram"})
        db.commit()
        raise
    if cache.incr(f"mfa:done:{digest}", ex=settings.mfa_challenge_ttl_seconds) != 1:
        raise AppError(401, "mfa_token_invalid", "The verification session is invalid or has expired")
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
        {"method": record["method"], "mfa": "telegram", "session_id": tokens["session_id"]},
    )
    db.commit()
    return ok(request, {"user": build_user_out(db, user), **tokens})


router = APIRouter()
router.include_router(oauth_router)
router.include_router(anonymous_router)
router.include_router(passkey_router)
router.include_router(qr_router)
router.include_router(telegram_router)
router.include_router(telegram_bot_router)
router.include_router(telegram_mfa_router)