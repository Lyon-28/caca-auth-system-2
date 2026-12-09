import base64
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import time
import uuid
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app.db import cache, get_db
from app.logs import write_audit
from app.models import OidcClient, SigningKey, Tenant, User, UserIdentity, utcnow
from app.providers import UA_HEADERS, ProviderError, http, json_body
from app.routers.login_methods import (
    OAuthCallbackIn,
    OAuthStartIn,
    allowed_redirect,
    authorize_url,
    b64url,
    exchange_code,
    finish_link,
    new_pkce,
    oidc_profile,
    optional_auth,
    public_base,
    put_state,
    social_login,
    take_state,
    verify_id_token,
)
from app.routers.otp import build_link
from app.schemas import AppError, ok
from app.security import (
    AuthContext,
    decrypt_secret,
    encrypt_secret,
    fingerprint,
    generate_token,
    get_auth,
    get_tenant,
    ip_limiter,
    require_method,
    require_roles,
    sha256_hex,
    unauthorized,
)

SUPPORTED_SCOPES = ["openid", "profile", "email"]
TOKEN_TTL = 3600
CODE_TTL = 120
REQUEST_TTL = 600
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
KEY_CACHE: dict = {}

rp_router = APIRouter(prefix="/auth/sso", tags=["sso"])
admin_router = APIRouter(prefix="/sso", tags=["sso"], dependencies=[Depends(ip_limiter("general", "rate_general"))])
idp_router = APIRouter(prefix="/sso", tags=["sso-idp"])


class SsoProviderIn(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,31}$")
    label: str = Field(min_length=1, max_length=80)
    issuer: str = Field(min_length=8, max_length=300)
    client_id: str = Field(min_length=1, max_length=300)
    client_secret: str = Field(min_length=1, max_length=500)
    scopes: str = Field(default="openid email profile", max_length=200)
    trust_email: bool = False


class ClientIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    redirect_uris: list[str] = Field(min_length=1, max_length=10)
    scopes: list[str] = Field(default_factory=lambda: list(SUPPORTED_SCOPES))
    public: bool = False
    trusted: bool = False


def assert_public_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise AppError(400, "invalid_url", "The provider URL must use HTTPS")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        for info in infos:
            if not ipaddress.ip_address(info[4][0]).is_global:
                raise AppError(400, "invalid_url", "The provider URL is not publicly reachable")
    except (OSError, ValueError) as exc:
        raise AppError(400, "invalid_url", "The provider URL could not be resolved") from exc


def discover(issuer: str) -> dict:
    key = "oidc:disc:" + sha256_hex(issuer)
    cached = cache.get(key)
    if cached:
        return json.loads(cached)
    assert_public_url(issuer)
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        doc = json_body(http("GET", url, headers=UA_HEADERS))
    except ProviderError as exc:
        raise AppError(502, "provider_error", "Unable to reach the identity provider") from exc
    for field in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not isinstance(doc.get(field), str):
            raise AppError(502, "provider_error", "The identity provider returned an invalid configuration")
    if doc["issuer"].rstrip("/") != issuer.rstrip("/"):
        raise AppError(502, "provider_error", "The identity provider issuer does not match")
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        assert_public_url(doc[field])
    cache.set(key, json.dumps(doc), ex=3600)
    return doc


def provider_entry(tenant: Tenant, name: str) -> dict:
    entry = ((tenant.options or {}).get("sso_providers") or {}).get(name)
    if not entry:
        raise AppError(404, "sso_provider_not_found", "This SSO provider does not exist")
    return entry


def sso_config(tenant: Tenant, name: str) -> dict:
    entry = provider_entry(tenant, name)
    doc = discover(entry["issuer"])
    secret = decrypt_secret(entry["client_secret_enc"]) or ""
    return {
        "issuer": doc["issuer"],
        "authorization_endpoint": doc["authorization_endpoint"],
        "token_endpoint": doc["token_endpoint"],
        "jwks_uri": doc["jwks_uri"],
        "client_id": entry["client_id"],
        "client_secret": secret,
        "scopes": entry.get("scopes") or "openid email profile",
        "trust_email": bool(entry.get("trust_email")),
    }


@rp_router.get("/providers")
def sso_public_providers(request: Request, tenant: Tenant = Depends(get_tenant)):
    require_method(tenant, "sso")
    entries = (tenant.options or {}).get("sso_providers") or {}
    return ok(request, {"providers": [{"name": key, "label": value.get("label", key)} for key, value in entries.items()]})


@rp_router.post("/{name}/start")
def sso_start(
    name: str,
    request: Request,
    body: OAuthStartIn,
    tenant: Tenant = Depends(get_tenant),
    ctx: AuthContext | None = Depends(optional_auth),
    _: None = Depends(ip_limiter("sso_start", "rate_general")),
):
    require_method(tenant, "sso")
    if not NAME_PATTERN.fullmatch(name):
        raise AppError(404, "sso_provider_not_found", "This SSO provider does not exist")
    if body.link and (ctx is None or ctx.tenant.id != tenant.id):
        raise unauthorized("missing_token", "Sign in first to link this account")
    if not allowed_redirect(tenant, body.redirect_uri):
        raise AppError(400, "redirect_uri_not_allowed", "This redirect URI is not registered")
    cfg = sso_config(tenant, name)
    verifier, challenge = new_pkce()
    nonce = generate_token("n_", 16)
    state = put_state(
        {
            "tenant_id": tenant.id,
            "provider": f"sso:{name}",
            "redirect_uri": body.redirect_uri,
            "verifier": verifier,
            "nonce": nonce,
            "link_user_id": ctx.user.id if body.link and ctx else None,
        }
    )
    return ok(
        request,
        {"authorize_url": authorize_url(cfg, body.redirect_uri, state, challenge, nonce), "state": state, "expires_in": 600},
    )


@rp_router.post("/{name}/callback")
def sso_callback(
    name: str,
    request: Request,
    body: OAuthCallbackIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    ctx: AuthContext | None = Depends(optional_auth),
    _: None = Depends(ip_limiter("sso_cb", "rate_general")),
):
    require_method(tenant, "sso")
    if not NAME_PATTERN.fullmatch(name):
        raise AppError(404, "sso_provider_not_found", "This SSO provider does not exist")
    record = take_state(body.state, tenant)
    if record["provider"] != f"sso:{name}":
        raise AppError(400, "state_invalid", "The sign-in session is invalid or has expired")
    cfg = sso_config(tenant, name)
    tokens = exchange_code(cfg, body.code, record["redirect_uri"], record["verifier"])
    id_token = tokens.get("id_token")
    if not id_token:
        raise AppError(502, "provider_error", "The identity provider returned no identity token")
    profile = oidc_profile(verify_id_token(cfg, id_token, record["nonce"]))
    value = f"{name}:{profile['sub']}"[:320]
    if record.get("link_user_id"):
        return finish_link(request, db, tenant, ctx, record["link_user_id"], "sso", value, profile)
    return social_login(request, db, tenant, "sso", value, profile, "sso", cfg["trust_email"])


@admin_router.get("/providers")
def sso_admin_list(request: Request, ctx: AuthContext = Depends(require_roles("admin"))):
    entries = (ctx.tenant.options or {}).get("sso_providers") or {}
    items = [
        {
            "name": key,
            "label": value.get("label"),
            "issuer": value.get("issuer"),
            "client_id": value.get("client_id"),
            "scopes": value.get("scopes"),
            "trust_email": bool(value.get("trust_email")),
        }
        for key, value in entries.items()
    ]
    return ok(request, {"providers": items})


@admin_router.post("/providers")
def sso_admin_create(
    request: Request,
    body: SsoProviderIn,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    scopes = body.scopes.split()
    if "openid" not in scopes:
        scopes.insert(0, "openid")
    issuer = body.issuer.rstrip("/")
    discover(issuer)
    options = dict(ctx.tenant.options or {})
    providers = dict(options.get("sso_providers") or {})
    providers[body.name] = {
        "label": body.label,
        "issuer": issuer,
        "client_id": body.client_id,
        "client_secret_enc": encrypt_secret(body.client_secret),
        "scopes": " ".join(scopes),
        "trust_email": body.trust_email,
    }
    options["sso_providers"] = providers
    ctx.tenant.options = options
    write_audit(db, ctx.tenant.id, ctx.user.id, "sso_provider_saved", request, {"name": body.name})
    db.commit()
    return ok(request, {"name": body.name, "issuer": issuer}, status_code=201)


@admin_router.delete("/providers/{name}")
def sso_admin_delete(
    name: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    options = dict(ctx.tenant.options or {})
    providers = dict(options.get("sso_providers") or {})
    if name not in providers:
        raise AppError(404, "sso_provider_not_found", "This SSO provider does not exist")
    del providers[name]
    options["sso_providers"] = providers
    ctx.tenant.options = options
    write_audit(db, ctx.tenant.id, ctx.user.id, "sso_provider_removed", request, {"name": name})
    db.commit()
    return ok(request, {"removed": True})


def valid_redirect_uri(uri: str) -> bool:
    parsed = urlparse(uri)
    if parsed.fragment or not parsed.netloc:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")


def client_out(row: OidcClient) -> dict:
    return {
        "client_id": row.client_id,
        "name": row.name,
        "redirect_uris": row.redirect_uris,
        "scopes": row.scopes,
        "public": row.secret_hash is None,
        "trusted": row.trusted,
        "status": row.status,
        "created_at": row.created_at,
    }


@admin_router.get("/clients")
def client_list(
    request: Request, ctx: AuthContext = Depends(require_roles("admin")), db: DbSession = Depends(get_db)
):
    rows = db.scalars(
        select(OidcClient).where(OidcClient.tenant_id == ctx.tenant.id).order_by(OidcClient.created_at)
    ).all()
    return ok(request, {"clients": [client_out(row) for row in rows]})


@admin_router.post("/clients")
def client_create(
    request: Request,
    body: ClientIn,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    if not all(valid_redirect_uri(item) for item in body.redirect_uris):
        raise AppError(400, "invalid_redirect_uri", "Redirect URIs must use HTTPS or localhost HTTP without fragments")
    scopes = [item for item in dict.fromkeys(body.scopes) if item in SUPPORTED_SCOPES]
    if "openid" not in scopes:
        scopes.insert(0, "openid")
    secret = None if body.public else generate_token("cs_", 32)
    row = OidcClient(
        tenant_id=ctx.tenant.id,
        client_id="cc_" + uuid.uuid4().hex,
        secret_hash=sha256_hex(secret) if secret else None,
        name=body.name.strip(),
        redirect_uris=list(dict.fromkeys(body.redirect_uris)),
        scopes=scopes,
        trusted=body.trusted,
    )
    db.add(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "oidc_client_created", request, {"client_id": row.client_id})
    db.commit()
    return ok(request, {"client": client_out(row), "client_secret": secret}, status_code=201)


def own_client(db: DbSession, ctx: AuthContext, client_id: str) -> OidcClient:
    row = db.scalar(select(OidcClient).where(OidcClient.client_id == client_id, OidcClient.tenant_id == ctx.tenant.id))
    if row is None:
        raise AppError(404, "client_not_found", "Client not found")
    return row


@admin_router.post("/clients/{client_id}/rotate-secret")
def client_rotate(
    client_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    row = own_client(db, ctx, client_id)
    if row.secret_hash is None:
        raise AppError(409, "public_client", "A public client has no secret")
    secret = generate_token("cs_", 32)
    row.secret_hash = sha256_hex(secret)
    write_audit(db, ctx.tenant.id, ctx.user.id, "oidc_client_rotated", request, {"client_id": client_id})
    db.commit()
    return ok(request, {"client_id": client_id, "client_secret": secret})


@admin_router.delete("/clients/{client_id}")
def client_delete(
    client_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    row = own_client(db, ctx, client_id)
    db.delete(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "oidc_client_deleted", request, {"client_id": client_id})
    db.commit()
    return ok(request, {"removed": True})


def int_bytes(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def load_key(row: SigningKey):
    cached = KEY_CACHE.get(row.id)
    if cached is not None:
        return cached
    pem = decrypt_secret(row.private_pem)
    if pem is None:
        raise AppError(500, "signing_key_error", "The signing key could not be loaded")
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    KEY_CACHE[row.id] = key
    return key


def signing_key(db: DbSession):
    row = db.scalar(select(SigningKey).where(SigningKey.active.is_(True)).order_by(SigningKey.created_at.desc()))
    if row is None:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")
        row = SigningKey(id=uuid.uuid4().hex[:16], private_pem=encrypt_secret(pem), active=True)
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            row = db.scalar(select(SigningKey).where(SigningKey.active.is_(True)))
    return row.id, load_key(row)


def tenant_by_slug(db: DbSession, slug: str) -> Tenant:
    tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
    if tenant is None or tenant.status != "active":
        raise AppError(404, "not_found", "Unknown tenant")
    return tenant


def issuer_for(tenant: Tenant) -> str:
    return f"{public_base()}/sso/{tenant.slug}"


def oauth_error(status: int, error: str, description: str, headers: dict | None = None) -> JSONResponse:
    merged = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    merged.update(headers or {})
    return JSONResponse(status_code=status, content={"error": error, "error_description": description}, headers=merged)


def append_query(url: str, params: dict) -> str:
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True) + [(k, v) for k, v in params.items() if v not in (None, "")]
    return urlunparse(parsed._replace(query=urlencode(query)))


def user_claims(db: DbSession, user: User, scopes: set) -> dict:
    claims = {"sub": user.id}
    if "profile" in scopes:
        claims["name"] = user.name
        claims["picture"] = user.avatar_url
        claims["locale"] = user.locale
        claims["zoneinfo"] = user.timezone
        claims["updated_at"] = int(user.updated_at.timestamp()) if user.updated_at else None
    if "email" in scopes:
        identity = db.scalar(
            select(UserIdentity)
            .where(UserIdentity.user_id == user.id, UserIdentity.type == "email")
            .order_by(UserIdentity.is_primary.desc(), UserIdentity.created_at.asc())
            .limit(1)
        )
        if identity is not None:
            claims["email"] = identity.value
            claims["email_verified"] = identity.verified_at is not None and identity.verified_via != "ui_fallback"
    return {key: value for key, value in claims.items() if value is not None}


@idp_router.get("/request/{token}")
def sso_request_details(
    token: str, request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    record = load_request(token, ctx.tenant.id)
    client = db.scalar(select(OidcClient).where(OidcClient.client_id == record["client_id"]))
    if client is None or client.status != "active":
        raise AppError(400, "sso_request_invalid", "This sign-in request is invalid or has expired")
    return ok(
        request,
        {
            "client_name": client.name,
            "scopes": record["scope"].split(),
            "redirect_host": urlparse(record["redirect_uri"]).netloc,
            "auto_approve": client.trusted,
        },
    )


def load_request(token: str, tenant_id: str) -> dict:
    raw = cache.get(f"sso:req:{sha256_hex(token)}")
    if raw is None:
        raise AppError(400, "sso_request_invalid", "This sign-in request is invalid or has expired")
    record = json.loads(raw)
    if record["tenant_id"] != tenant_id:
        raise AppError(400, "sso_request_invalid", "This sign-in request is invalid or has expired")
    return record


def consume_request(token: str, tenant_id: str) -> dict:
    record = load_request(token, tenant_id)
    digest = sha256_hex(token)
    if cache.incr(f"sso:reqused:{digest}", ex=REQUEST_TTL) != 1:
        raise AppError(400, "sso_request_invalid", "This sign-in request is invalid or has expired")
    cache.delete(f"sso:req:{digest}")
    return record


@idp_router.post("/request/{token}/approve")
def sso_request_approve(
    token: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    if ctx.user.is_anonymous:
        raise AppError(403, "forbidden", "Anonymous sessions cannot authorize applications")
    record = consume_request(token, ctx.tenant.id)
    code = generate_token("ac_", 32)
    cache.set(
        f"sso:code:{sha256_hex(code)}",
        json.dumps(
            {
                "tenant_id": ctx.tenant.id,
                "client_id": record["client_id"],
                "user_id": ctx.user.id,
                "redirect_uri": record["redirect_uri"],
                "scope": record["scope"],
                "nonce": record["nonce"],
                "challenge": record["challenge"],
                "auth_time": int(time.time()),
            }
        ),
        ex=CODE_TTL,
    )
    write_audit(
        db, ctx.tenant.id, ctx.user.id, "sso_authorized", request, {"client_id": record["client_id"]}
    )
    db.commit()
    return ok(request, {"redirect_to": append_query(record["redirect_uri"], {"code": code, "state": record["state"]})})


@idp_router.post("/request/{token}/deny")
def sso_request_deny(token: str, request: Request, ctx: AuthContext = Depends(get_auth)):
    record = consume_request(token, ctx.tenant.id)
    return ok(
        request,
        {"redirect_to": append_query(record["redirect_uri"], {"error": "access_denied", "state": record["state"]})},
    )


@idp_router.get("/{slug}/.well-known/openid-configuration")
def sso_discovery(slug: str, request: Request, db: DbSession = Depends(get_db)):
    tenant = tenant_by_slug(db, slug)
    issuer = issuer_for(tenant)
    return JSONResponse(
        {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "userinfo_endpoint": f"{issuer}/userinfo",
            "jwks_uri": f"{issuer}/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": SUPPORTED_SCOPES,
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": ["sub", "name", "picture", "locale", "zoneinfo", "updated_at", "email", "email_verified"],
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


@idp_router.get("/{slug}/jwks.json")
def sso_jwks(slug: str, db: DbSession = Depends(get_db)):
    tenant_by_slug(db, slug)
    signing_key(db)
    keys = []
    for row in db.scalars(select(SigningKey)).all():
        numbers = load_key(row).public_key().public_numbers()
        keys.append(
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": row.id,
                "n": b64url(int_bytes(numbers.n)),
                "e": b64url(int_bytes(numbers.e)),
            }
        )
    return JSONResponse({"keys": keys}, headers={"Cache-Control": "public, max-age=300"})


@idp_router.get("/{slug}/authorize")
def sso_authorize(
    slug: str,
    request: Request,
    db: DbSession = Depends(get_db),
    response_type: str = Query(""),
    client_id: str = Query(""),
    redirect_uri: str = Query(""),
    scope: str = Query("openid"),
    state: str = Query(""),
    nonce: str = Query(""),
    code_challenge: str = Query(""),
    code_challenge_method: str = Query(""),
    _: None = Depends(ip_limiter("sso_authorize", "rate_general")),
):
    tenant = tenant_by_slug(db, slug)
    client = db.scalar(
        select(OidcClient).where(OidcClient.client_id == client_id, OidcClient.tenant_id == tenant.id)
    )
    if client is None or client.status != "active":
        raise AppError(400, "invalid_client", "Unknown client")
    if redirect_uri not in (client.redirect_uris or []):
        raise AppError(400, "invalid_redirect_uri", "The redirect URI is not registered for this client")

    def fail(error: str) -> RedirectResponse:
        return RedirectResponse(append_query(redirect_uri, {"error": error, "state": state}), status_code=302)

    if response_type != "code":
        return fail("unsupported_response_type")
    requested = scope.split()
    if "openid" not in requested or any(item not in (client.scopes or []) for item in requested):
        return fail("invalid_scope")
    if code_challenge:
        if code_challenge_method != "S256":
            return fail("invalid_request")
    elif client.secret_hash is None:
        return fail("invalid_request")
    token = generate_token("sr_", 24)
    cache.set(
        f"sso:req:{sha256_hex(token)}",
        json.dumps(
            {
                "tenant_id": tenant.id,
                "client_id": client.client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(dict.fromkeys(requested)),
                "state": state,
                "nonce": nonce,
                "challenge": code_challenge,
            }
        ),
        ex=REQUEST_TTL,
    )
    return RedirectResponse(build_link(tenant, "sso", token), status_code=302)


def client_credentials(request: Request, client_id: str, client_secret: str) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
            identifier, _, secret = decoded.partition(":")
            return unquote(identifier), unquote(secret)
        except (ValueError, UnicodeDecodeError):
            return "", ""
    return client_id, client_secret


@idp_router.post("/{slug}/token")
def sso_token(
    slug: str,
    request: Request,
    db: DbSession = Depends(get_db),
    grant_type: str = Form(""),
    code: str = Form(""),
    redirect_uri: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
    code_verifier: str = Form(""),
    _: None = Depends(ip_limiter("sso_token", "rate_general")),
):
    tenant = tenant_by_slug(db, slug)
    identifier, secret = client_credentials(request, client_id, client_secret)
    client = db.scalar(
        select(OidcClient).where(OidcClient.client_id == identifier, OidcClient.tenant_id == tenant.id)
    )
    unauthorized_client = oauth_error(401, "invalid_client", "Client authentication failed", {"WWW-Authenticate": "Basic"})
    if client is None or client.status != "active":
        return unauthorized_client
    if client.secret_hash is not None and not (
        secret and hmac.compare_digest(client.secret_hash, sha256_hex(secret))
    ):
        return unauthorized_client
    if grant_type != "authorization_code":
        return oauth_error(400, "unsupported_grant_type", "Only authorization_code is supported")
    digest = sha256_hex(code)
    raw = cache.get(f"sso:code:{digest}")
    if raw is None or cache.incr(f"sso:codeused:{digest}", ex=CODE_TTL * 5) != 1:
        return oauth_error(400, "invalid_grant", "The authorization code is invalid or has expired")
    cache.delete(f"sso:code:{digest}")
    record = json.loads(raw)
    if (
        record["client_id"] != client.client_id
        or record["tenant_id"] != tenant.id
        or record["redirect_uri"] != redirect_uri
    ):
        return oauth_error(400, "invalid_grant", "The authorization code does not match this request")
    if record["challenge"]:
        computed = b64url(hashlib.sha256(code_verifier.encode("utf-8")).digest())
        if not code_verifier or not hmac.compare_digest(computed, record["challenge"]):
            return oauth_error(400, "invalid_grant", "The code verifier is invalid")
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None or user.status != "active":
        return oauth_error(400, "invalid_grant", "The user is not available")
    scopes = set(record["scope"].split())
    now = int(time.time())
    claims = {
        "iss": issuer_for(tenant),
        "aud": client.client_id,
        "iat": now,
        "exp": now + TOKEN_TTL,
        "auth_time": record["auth_time"],
        **user_claims(db, user, scopes),
    }
    if record["nonce"]:
        claims["nonce"] = record["nonce"]
    kid, key = signing_key(db)
    id_token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})
    access_token = generate_token("at_", 32)
    cache.set(
        f"sso:at:{sha256_hex(access_token)}",
        json.dumps(
            {"tenant_id": tenant.id, "user_id": user.id, "client_id": client.client_id, "scope": record["scope"]}
        ),
        ex=TOKEN_TTL,
    )
    write_audit(
        db, tenant.id, user.id, "sso_token_issued", request, {"client_id": client.client_id, "identity": fingerprint(user.id)}
    )
    db.commit()
    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL,
            "id_token": id_token,
            "scope": record["scope"],
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@idp_router.api_route("/{slug}/userinfo", methods=["GET", "POST"])
def sso_userinfo(
    slug: str,
    request: Request,
    db: DbSession = Depends(get_db),
    _: None = Depends(ip_limiter("sso_userinfo", "rate_general")),
):
    tenant = tenant_by_slug(db, slug)
    header = request.headers.get("authorization", "")
    challenge = {"WWW-Authenticate": 'Bearer error="invalid_token"'}
    if not header.lower().startswith("bearer "):
        return oauth_error(401, "invalid_token", "A bearer token is required", challenge)
    raw = cache.get(f"sso:at:{sha256_hex(header[7:].strip())}")
    if raw is None:
        return oauth_error(401, "invalid_token", "The access token is invalid or has expired", challenge)
    record = json.loads(raw)
    if record["tenant_id"] != tenant.id:
        return oauth_error(401, "invalid_token", "The access token is invalid or has expired", challenge)
    user = db.scalar(select(User).where(User.id == record["user_id"], User.tenant_id == tenant.id))
    if user is None or user.deleted_at is not None or user.status != "active":
        return oauth_error(401, "invalid_token", "The access token is invalid or has expired", challenge)
    return JSONResponse(user_claims(db, user, set(record["scope"].split())), headers={"Cache-Control": "no-store"})


router = APIRouter()
router.include_router(rp_router)
router.include_router(admin_router)
router.include_router(idp_router)