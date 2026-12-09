import json
import re
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.access import (
    API_SCOPES,
    WEBHOOK_EVENTS,
    ApiKeyContext,
    api_key_auth,
    assert_public_https,
    create_key_pair,
    invalidate_webhooks,
    key_out,
    otp_usage,
    plan_limits,
    require_permission,
    require_verified_permission,
)
from app.config import settings
from app.db import cache, get_db
from app.logs import counter_series, metrics_summary, write_audit
from app.models import ApiKey, Session, Tenant, UsageRecord, User, Webhook, WebhookDelivery, new_id, utcnow
from app.routers.admin import (
    ACTIONS,
    ActionIn,
    TenantSettingsIn,
    apply_tenant_patch,
    apply_user_action,
    list_users,
    query_audit,
    send_unlock_notice,
    session_row,
    tenant_out,
    users_out,
)
from app.schemas import AppError, ok
from app.security import (
    AuthContext,
    blacklist_jti,
    decode_access_token,
    encrypt_secret,
    generate_token,
    ip_limiter,
    revoke_all_sessions,
)
from app.templates import TEMPLATES

router = APIRouter(
    prefix="/tenant",
    tags=["tenant"],
    dependencies=[Depends(ip_limiter("general", "rate_general"))],
)
server_router = APIRouter(prefix="/server", tags=["server"])

BLOCK_ACTIONS = {"block", "unblock", "unlock"}
CHANNELS = ("whatsapp", "sms", "email")


class KeyCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(default_factory=lambda: ["users:read", "auth:verify"], max_length=10)
    expires_in_days: int | None = Field(default=None, ge=1, le=730)
    rate_limit: str | None = Field(default=None, pattern=r"^\d+/\d+$")


class RotateIn(BaseModel):
    grace_hours: int | None = Field(default=None, ge=1, le=168)


class WebhookIn(BaseModel):
    url: str = Field(min_length=10, max_length=512)
    events: list[str] = Field(default_factory=lambda: ["*"], min_length=1, max_length=20)


class WebhookPatchIn(BaseModel):
    url: str | None = Field(default=None, min_length=10, max_length=512)
    events: list[str] | None = Field(default=None, min_length=1, max_length=20)
    active: bool | None = None


class TemplateIn(BaseModel):
    locale: Literal["id", "en"]
    subject: str | None = Field(default=None, max_length=200)
    text: str | None = Field(default=None, max_length=5000)
    short: str | None = Field(default=None, max_length=500)
    html: str | None = Field(default=None, max_length=20000)


class VerifyTokenIn(BaseModel):
    token: str = Field(min_length=10, max_length=4096)


def check_events(events: list[str]) -> list[str]:
    unknown = [item for item in events if item != "*" and item not in WEBHOOK_EVENTS]
    if unknown:
        raise AppError(400, "unknown_event", "Unknown webhook events", {"events": unknown, "allowed": list(WEBHOOK_EVENTS)})
    return list(dict.fromkeys(events))


def check_url(url: str) -> None:
    try:
        assert_public_https(url)
    except ValueError as exc:
        raise AppError(400, "invalid_webhook_url", str(exc))


def webhook_out(row: Webhook) -> dict:
    return {"id": row.id, "url": row.url, "events": row.events, "active": row.active, "created_at": row.created_at}


def own_webhook(db: DbSession, ctx: AuthContext, webhook_id: str) -> Webhook:
    row = db.scalar(select(Webhook).where(Webhook.id == webhook_id, Webhook.tenant_id == ctx.tenant.id))
    if row is None:
        raise AppError(404, "webhook_not_found", "Webhook not found")
    return row


def group_rows(db: DbSession, tenant_id: str, group_id: str) -> list[ApiKey]:
    rows = db.scalars(select(ApiKey).where(ApiKey.tenant_id == tenant_id, ApiKey.group_id == group_id)).all()
    if not rows:
        raise AppError(404, "api_key_not_found", "API key not found")
    return list(rows)


def active_groups(db: DbSession, tenant_id: str) -> int:
    return (
        db.scalar(
            select(func.count(func.distinct(ApiKey.group_id))).where(
                ApiKey.tenant_id == tenant_id,
                ApiKey.kind == "sk",
                ApiKey.revoked_at.is_(None),
                (ApiKey.expires_at.is_(None)) | (ApiKey.expires_at > utcnow()),
            )
        )
        or 0
    )


def pair_out(group: str, items: list) -> dict:
    result = {"group_id": group}
    for row, raw in items:
        result["secret" if row.kind == "sk" else "public"] = {**key_out(row), "key": raw}
    return result


@router.get("")
def tenant_info(request: Request, ctx: AuthContext = Depends(require_permission("tenant:read"))):
    return ok(request, {"tenant": tenant_out(ctx.tenant)})


@router.patch("")
def tenant_update(
    request: Request,
    body: TenantSettingsIn,
    ctx: AuthContext = Depends(require_permission("tenant:manage")),
    db: DbSession = Depends(get_db),
):
    data = body.model_dump(exclude_unset=True)
    apply_tenant_patch(ctx.tenant, data, False)
    write_audit(db, ctx.tenant.id, ctx.user.id, "tenant_updated", request, {"fields": sorted(data)})
    db.commit()
    return ok(request, {"tenant": tenant_out(ctx.tenant)})


@router.get("/usage")
def tenant_usage(
    request: Request,
    ctx: AuthContext = Depends(require_permission("tenant:read")),
    db: DbSession = Depends(get_db),
):
    period = utcnow().strftime("%Y%m")
    limits = plan_limits(ctx.tenant)
    channels = {
        channel: int(cache.get(f"quota:otp:{ctx.tenant.id}:{period}:{channel}") or 0) for channel in CHANNELS
    }
    history = db.scalars(
        select(UsageRecord)
        .where(UsageRecord.tenant_id == ctx.tenant.id)
        .order_by(UsageRecord.period.desc(), UsageRecord.metric)
        .limit(60)
    ).all()
    requests_7d = []
    for item in counter_series("usage:req:" + ctx.tenant.id):
        requests_7d.append(item)
    return ok(
        request,
        {
            "period": period,
            "plan": ctx.tenant.plan,
            "limits": limits,
            "otp_used": otp_usage(ctx.tenant.id),
            "otp_by_channel": channels,
            "requests_7d": requests_7d,
            "history": [{"period": row.period, "metric": row.metric, "value": row.value} for row in history],
        },
    )


@router.get("/metrics")
def tenant_metrics(
    request: Request,
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: DbSession = Depends(get_db),
):
    return ok(request, {"metrics": metrics_summary(db, ctx.tenant.id)})


@router.get("/audit")
def tenant_audit(
    request: Request,
    user_id: str | None = Query(None),
    event_name: str | None = Query(None, alias="event"),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: DbSession = Depends(get_db),
):
    items, total = query_audit(db, ctx.tenant.id, user_id, event_name, None, None, None, page, per_page)
    return ok(request, {"events": items}, meta={"page": page, "per_page": per_page, "total": total})


@router.get("/users")
def tenant_users(
    request: Request,
    q: str | None = Query(None, max_length=100),
    status: str | None = Query(None),
    role: str | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: DbSession = Depends(get_db),
):
    items, total = list_users(db, ctx.tenant.id, q, status, role, page, per_page)
    return ok(request, {"users": items}, meta={"page": page, "per_page": per_page, "total": total})


def tenant_user(db: DbSession, ctx: AuthContext, user_id: str) -> User:
    user = db.scalar(
        select(User).where(User.id == user_id, User.tenant_id == ctx.tenant.id, User.deleted_at.is_(None))
    )
    if user is None:
        raise AppError(404, "user_not_found", "User not found")
    return user


@router.get("/users/{user_id}/sessions")
def tenant_user_sessions(
    user_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: DbSession = Depends(get_db),
):
    user = tenant_user(db, ctx, user_id)
    rows = db.scalars(
        select(Session)
        .where(Session.user_id == user.id, Session.revoked_at.is_(None), Session.expires_at > utcnow())
        .order_by(Session.last_active_at.desc())
    ).all()
    return ok(request, {"sessions": [session_row(item) for item in rows]})


@router.post("/users/{user_id}/{action}")
def tenant_user_action(
    user_id: str,
    action: ACTIONS,
    request: Request,
    background: BackgroundTasks,
    body: ActionIn | None = None,
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: DbSession = Depends(get_db),
):
    from app.access import has_permission

    needed = "users:block" if action in BLOCK_ACTIONS else "users:manage"
    if not has_permission(ctx.user.role, needed):
        raise AppError(403, "forbidden", "You do not have permission to perform this action")
    user = tenant_user(db, ctx, user_id)
    name = apply_user_action(db, request, user, action, body.role if body else None, ctx.user.role == "owner", ctx.user.id)
    db.commit()
    if name == "account_unlocked":
        background.add_task(send_unlock_notice, user.tenant_id, user.id)
    return ok(request, {"user": users_out(db, [user])[0]})


@router.get("/api-keys")
def api_key_list(
    request: Request,
    ctx: AuthContext = Depends(require_verified_permission("apikeys:manage")),
    db: DbSession = Depends(get_db),
):
    rows = db.scalars(select(ApiKey).where(ApiKey.tenant_id == ctx.tenant.id).order_by(ApiKey.created_at.desc())).all()
    groups: dict = {}
    for row in rows:
        entry = groups.setdefault(
            row.group_id, {"group_id": row.group_id, "name": row.name, "created_at": row.created_at, "keys": []}
        )
        entry["keys"].append(key_out(row))
    return ok(request, {"api_keys": list(groups.values())})


@router.post("/api-keys")
def api_key_create(
    request: Request,
    body: KeyCreateIn,
    ctx: AuthContext = Depends(require_verified_permission("apikeys:manage")),
    db: DbSession = Depends(get_db),
):
    unknown = [item for item in body.scopes if item not in API_SCOPES]
    if unknown:
        raise AppError(400, "unknown_scope", "Unknown API key scopes", {"scopes": unknown, "allowed": list(API_SCOPES)})
    if active_groups(db, ctx.tenant.id) >= int(plan_limits(ctx.tenant)["max_api_keys"]):
        raise AppError(409, "api_key_limit", "The API key limit for this plan has been reached")
    expires = utcnow() + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    group, items = create_key_pair(
        db, ctx.tenant.id, body.name.strip(), list(dict.fromkeys(body.scopes)), expires, body.rate_limit, ctx.user.id
    )
    write_audit(db, ctx.tenant.id, ctx.user.id, "api_key_created", request, {"group_id": group})
    db.commit()
    return ok(request, pair_out(group, items), status_code=201)


@router.post("/api-keys/{group_id}/rotate")
def api_key_rotate(
    group_id: str,
    request: Request,
    body: RotateIn | None = None,
    ctx: AuthContext = Depends(require_verified_permission("apikeys:manage")),
    db: DbSession = Depends(get_db),
):
    old = group_rows(db, ctx.tenant.id, group_id)
    secret_row = next((row for row in old if row.kind == "sk"), old[0])
    if any(row.revoked_at is not None for row in old):
        raise AppError(409, "api_key_revoked", "A revoked key cannot be rotated")
    grace = timedelta(hours=(body.grace_hours if body and body.grace_hours else settings.apikey_rotation_grace_hours))
    group, items = create_key_pair(
        db, ctx.tenant.id, secret_row.name, list(secret_row.scopes or []), secret_row.expires_at, secret_row.rate_limit, ctx.user.id
    )
    cutoff = utcnow() + grace
    for row in old:
        if row.expires_at is None or row.expires_at > cutoff:
            row.expires_at = cutoff
    write_audit(db, ctx.tenant.id, ctx.user.id, "api_key_rotated", request, {"old_group": group_id, "group_id": group})
    db.commit()
    return ok(request, {**pair_out(group, items), "previous_group_id": group_id, "previous_expires_at": cutoff}, status_code=201)


@router.post("/api-keys/{group_id}/regenerate")
def api_key_regenerate(
    group_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_verified_permission("apikeys:manage")),
    db: DbSession = Depends(get_db),
):
    old = group_rows(db, ctx.tenant.id, group_id)
    secret_row = next((row for row in old if row.kind == "sk"), old[0])
    now = utcnow()
    for row in old:
        if row.revoked_at is None:
            row.revoked_at = now
    group, items = create_key_pair(
        db, ctx.tenant.id, secret_row.name, list(secret_row.scopes or []), secret_row.expires_at, secret_row.rate_limit, ctx.user.id
    )
    write_audit(db, ctx.tenant.id, ctx.user.id, "api_key_regenerated", request, {"old_group": group_id, "group_id": group})
    db.commit()
    return ok(request, pair_out(group, items), status_code=201)


@router.delete("/api-keys/{group_id}")
def api_key_revoke(
    group_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_verified_permission("apikeys:manage")),
    db: DbSession = Depends(get_db),
):
    rows = group_rows(db, ctx.tenant.id, group_id)
    now = utcnow()
    for row in rows:
        if row.revoked_at is None:
            row.revoked_at = now
    write_audit(db, ctx.tenant.id, ctx.user.id, "api_key_revoked", request, {"group_id": group_id})
    db.commit()
    return ok(request, {"revoked": True})


@router.get("/webhooks")
def webhook_list(
    request: Request,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    rows = db.scalars(select(Webhook).where(Webhook.tenant_id == ctx.tenant.id).order_by(Webhook.created_at)).all()
    return ok(request, {"webhooks": [webhook_out(row) for row in rows], "events": list(WEBHOOK_EVENTS)})


@router.post("/webhooks")
def webhook_create(
    request: Request,
    body: WebhookIn,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    events = check_events(body.events)
    check_url(body.url)
    total = db.scalar(select(func.count(Webhook.id)).where(Webhook.tenant_id == ctx.tenant.id)) or 0
    if total >= int(plan_limits(ctx.tenant)["max_webhooks"]):
        raise AppError(409, "webhook_limit", "The webhook limit for this plan has been reached")
    secret = generate_token("whsec_", 24)
    row = Webhook(tenant_id=ctx.tenant.id, url=body.url, secret_enc=encrypt_secret(secret), events=events)
    db.add(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "webhook_created", request, {})
    db.commit()
    invalidate_webhooks(ctx.tenant.id)
    return ok(request, {"webhook": webhook_out(row), "secret": secret}, status_code=201)


@router.patch("/webhooks/{webhook_id}")
def webhook_update(
    webhook_id: str,
    request: Request,
    body: WebhookPatchIn,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    row = own_webhook(db, ctx, webhook_id)
    if body.url is not None:
        check_url(body.url)
        row.url = body.url
    if body.events is not None:
        row.events = check_events(body.events)
    if body.active is not None:
        row.active = body.active
    write_audit(db, ctx.tenant.id, ctx.user.id, "webhook_updated", request, {"webhook_id": row.id})
    db.commit()
    invalidate_webhooks(ctx.tenant.id)
    return ok(request, {"webhook": webhook_out(row)})


@router.post("/webhooks/{webhook_id}/rotate-secret")
def webhook_rotate(
    webhook_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    row = own_webhook(db, ctx, webhook_id)
    secret = generate_token("whsec_", 24)
    row.secret_enc = encrypt_secret(secret)
    write_audit(db, ctx.tenant.id, ctx.user.id, "webhook_secret_rotated", request, {"webhook_id": row.id})
    db.commit()
    return ok(request, {"webhook": webhook_out(row), "secret": secret})


@router.post("/webhooks/{webhook_id}/test")
def webhook_test(
    webhook_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    row = own_webhook(db, ctx, webhook_id)
    delivery_id = new_id()
    now = utcnow()
    db.add(
        WebhookDelivery(
            id=delivery_id,
            webhook_id=row.id,
            tenant_id=ctx.tenant.id,
            event="webhook.test",
            payload={
                "id": delivery_id,
                "event": "webhook.test",
                "created_at": now.isoformat(),
                "tenant_id": ctx.tenant.id,
                "data": {"user_id": None, "request_id": getattr(request.state, "request_id", None), "details": {}},
            },
            status="pending",
            next_attempt_at=now,
        )
    )
    db.commit()
    return ok(request, {"queued": True, "delivery_id": delivery_id})


@router.get("/webhooks/{webhook_id}/deliveries")
def webhook_deliveries(
    webhook_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    row = own_webhook(db, ctx, webhook_id)
    items = db.scalars(
        select(WebhookDelivery)
        .where(WebhookDelivery.webhook_id == row.id)
        .order_by(WebhookDelivery.created_at.desc())
        .limit(50)
    ).all()
    return ok(
        request,
        {
            "deliveries": [
                {
                    "id": item.id,
                    "event": item.event,
                    "status": item.status,
                    "attempts": item.attempts,
                    "last_status": item.last_status,
                    "last_error": item.last_error,
                    "next_attempt_at": item.next_attempt_at,
                    "created_at": item.created_at,
                    "delivered_at": item.delivered_at,
                }
                for item in items
            ]
        },
    )


@router.delete("/webhooks/{webhook_id}")
def webhook_delete(
    webhook_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("webhooks:manage")),
    db: DbSession = Depends(get_db),
):
    row = own_webhook(db, ctx, webhook_id)
    db.query(WebhookDelivery).filter(WebhookDelivery.webhook_id == row.id).delete()
    db.delete(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "webhook_deleted", request, {"webhook_id": webhook_id})
    db.commit()
    invalidate_webhooks(ctx.tenant.id)
    return ok(request, {"deleted": True})


def template_name(name: str) -> str:
    if name not in TEMPLATES:
        raise AppError(404, "template_not_found", "Template not found")
    return name


@router.get("/templates")
def template_list(request: Request, ctx: AuthContext = Depends(require_permission("templates:manage"))):
    custom = (ctx.tenant.options or {}).get("templates") or {}
    return ok(
        request,
        {"templates": [{"name": name, "customized": sorted(custom.get(name, {}).keys())} for name in TEMPLATES]},
    )


@router.get("/templates/{name}")
def template_get(
    name: str, request: Request, ctx: AuthContext = Depends(require_permission("templates:manage"))
):
    template_name(name)
    custom = ((ctx.tenant.options or {}).get("templates") or {}).get(name, {})
    return ok(request, {"name": name, "defaults": TEMPLATES[name], "custom": custom})


@router.put("/templates/{name}")
def template_put(
    name: str,
    request: Request,
    body: TemplateIn,
    ctx: AuthContext = Depends(require_permission("templates:manage")),
    db: DbSession = Depends(get_db),
):
    template_name(name)
    fields = {key: value for key, value in body.model_dump(exclude={"locale"}).items() if value is not None}
    if not fields:
        raise AppError(400, "empty_template", "Provide at least one template field")
    options = dict(ctx.tenant.options or {})
    templates = json.loads(json.dumps(options.get("templates") or {}))
    templates.setdefault(name, {})[body.locale] = fields
    options["templates"] = templates
    ctx.tenant.options = options
    write_audit(db, ctx.tenant.id, ctx.user.id, "template_updated", request, {"name": name, "locale": body.locale})
    db.commit()
    return ok(request, {"name": name, "custom": templates[name]})


@router.delete("/templates/{name}")
def template_delete(
    name: str,
    request: Request,
    locale: Literal["id", "en"] | None = Query(None),
    ctx: AuthContext = Depends(require_permission("templates:manage")),
    db: DbSession = Depends(get_db),
):
    template_name(name)
    options = dict(ctx.tenant.options or {})
    templates = json.loads(json.dumps(options.get("templates") or {}))
    if name in templates:
        if locale:
            templates[name].pop(locale, None)
            if not templates[name]:
                templates.pop(name)
        else:
            templates.pop(name)
    options["templates"] = templates
    ctx.tenant.options = options
    write_audit(db, ctx.tenant.id, ctx.user.id, "template_reset", request, {"name": name})
    db.commit()
    return ok(request, {"reset": True})


@server_router.get("/config")
def server_config(request: Request, key: ApiKeyContext = Depends(api_key_auth("config:read", kinds=("sk", "pk")))):
    tenant = key.tenant
    return ok(
        request,
        {
            "tenant": {"name": tenant.name, "client_id": tenant.client_id, "slug": tenant.slug},
            "enabled_methods": tenant.enabled_methods,
        },
    )


@server_router.post("/verify-token")
def server_verify_token(
    request: Request,
    body: VerifyTokenIn,
    key: ApiKeyContext = Depends(api_key_auth("auth:verify")),
    db: DbSession = Depends(get_db),
):
    inactive = ok(request, {"active": False})
    try:
        payload = decode_access_token(body.token)
    except AppError:
        return inactive
    if payload["tid"] != key.tenant.id:
        return inactive
    if cache.get(f"bl:jti:{payload['jti']}") or cache.get(f"bl:sid:{payload['sid']}"):
        return inactive
    user = db.scalar(select(User).where(User.id == payload["sub"], User.tenant_id == key.tenant.id))
    if user is None or user.deleted_at is not None or user.status != "active":
        return inactive
    return ok(
        request,
        {
            "active": True,
            "user_id": user.id,
            "role": user.role,
            "scope": payload.get("scope"),
            "session_id": payload["sid"],
            "expires_at": payload["exp"],
        },
    )


@server_router.get("/users")
def server_users(
    request: Request,
    q: str | None = Query(None, max_length=100),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    key: ApiKeyContext = Depends(api_key_auth("users:read")),
    db: DbSession = Depends(get_db),
):
    items, total = list_users(db, key.tenant.id, q, None, None, page, per_page)
    return ok(request, {"users": items}, meta={"page": page, "per_page": per_page, "total": total})


@server_router.get("/users/{user_id}")
def server_user(
    user_id: str,
    request: Request,
    key: ApiKeyContext = Depends(api_key_auth("users:read")),
    db: DbSession = Depends(get_db),
):
    user = db.scalar(
        select(User).where(User.id == user_id, User.tenant_id == key.tenant.id, User.deleted_at.is_(None))
    )
    if user is None:
        raise AppError(404, "user_not_found", "User not found")
    return ok(request, {"user": users_out(db, [user])[0]})