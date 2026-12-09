import logging
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, event, func, select, update
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.logs import log_event, write_audit
from app.models import BackupCode, Tenant, TermsAcceptance, User, UserFile, UserIdentity, utcnow
from app.providers import AllProvidersFailed, Message, remove_file, send_message
from app.routers.mfa import check_totp_or_backup
from app.routers.otp import (
    check_code,
    claim_verified,
    count_quota,
    deliver_otp,
    discard_code,
    enforce_send_limits,
    issue_code,
    normalize_target,
    not_ui_fallback,
    pick_locale,
    start_cooldown,
)
from app.schemas import AppError, ok
from app.security import (
    AuthContext,
    enforce_rate_limit,
    fingerprint,
    generate_token,
    get_auth,
    ip_limiter,
    revoke_all_sessions,
    sha256_hex,
    verify_password,
)
from app.templates import render

logger = logging.getLogger("caca.identities")

router = APIRouter(
    prefix="/users/me/identities",
    tags=["identities"],
    dependencies=[Depends(ip_limiter("general", "rate_general"))],
)

MAX_PER_TYPE = 10
WORDS = {
    "id": {"email": "email", "phone": "nomor telepon", "added": "ditambahkan", "removed": "dihapus", "changed": "diganti"},
    "en": {"email": "email", "phone": "phone number", "added": "added", "removed": "removed", "changed": "changed"},
}


class AddIdentityIn(BaseModel):
    type: Literal["email", "phone"]
    value: str = Field(min_length=3, max_length=320)
    channel: Literal["whatsapp", "sms"] = "whatsapp"


class ResendIn(BaseModel):
    channel: Literal["whatsapp", "sms"] = "whatsapp"


class VerifyIdentityIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class ChangeStartIn(BaseModel):
    new_value: str = Field(min_length=3, max_length=320)
    channel: Literal["whatsapp", "sms"] = "whatsapp"


class ChangeConfirmIn(BaseModel):
    new_code: str = Field(pattern=r"^\d{6}$")
    old_code: str | None = Field(default=None, pattern=r"^\d{6}$")


class MergeIn(BaseModel):
    merge_token: str = Field(min_length=10, max_length=256)
    other_password: str | None = Field(default=None, max_length=256)
    other_code: str | None = Field(default=None, max_length=32)


def is_reserved(session: DbSession, tenant_id: str, value: str, user_id: str) -> bool:
    cutoff = utcnow() - timedelta(days=settings.identity_release_days)
    found = session.scalar(
        select(UserIdentity.id)
        .where(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.type == "phone_released",
            UserIdentity.value == value,
            UserIdentity.released_at.is_not(None),
            UserIdentity.released_at > cutoff,
            UserIdentity.user_id != user_id,
        )
        .limit(1)
    )
    return found is not None


@event.listens_for(DbSession, "before_flush")
def guard_reserved_numbers(session, flush_context, instances):
    for obj in list(session.new) + list(session.dirty):
        if not isinstance(obj, UserIdentity) or obj.type != "phone" or obj.verified_at is None:
            continue
        if obj in session.dirty and not session.is_modified(obj):
            continue
        with session.no_autoflush:
            reserved = is_reserved(session, obj.tenant_id, obj.value, obj.user_id)
        if reserved:
            raise AppError(409, "identity_reserved", "This number is temporarily reserved for its previous owner")


def identity_out(item: UserIdentity) -> dict:
    return {
        "id": item.id,
        "type": item.type,
        "value": item.value,
        "verified": item.verified_at is not None,
        "verified_at": item.verified_at,
        "verified_via": item.verified_via,
        "is_primary": item.is_primary,
        "created_at": item.created_at,
    }


def own_identity(db: DbSession, ctx: AuthContext, identity_id: str) -> UserIdentity:
    item = db.scalar(
        select(UserIdentity).where(
            UserIdentity.id == identity_id,
            UserIdentity.user_id == ctx.user.id,
            UserIdentity.tenant_id == ctx.tenant.id,
        )
    )
    if item is None or item.type.endswith("_released"):
        raise AppError(404, "identity_not_found", "Identity not found")
    return item


def other_verified_count(db: DbSession, user_id: str, exclude_id: str) -> int:
    return db.scalar(
        select(func.count(UserIdentity.id)).where(
            UserIdentity.user_id == user_id,
            UserIdentity.id != exclude_id,
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
        )
    ) or 0


def collect_contacts(db: DbSession, user_id: str, tenant_id: str, exclude: tuple = ()) -> list[tuple[str, str]]:
    rows = db.scalars(
        select(UserIdentity).where(
            UserIdentity.user_id == user_id,
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.type.in_(("email", "phone")),
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
        )
    ).all()
    return [(row.type, row.value) for row in rows if row.id not in exclude]


def send_contact_notices(tenant: Tenant, locale: str, name: str, contacts: list, id_type: str, action: str) -> None:
    words = WORDS.get(locale, WORDS["id"])
    options = dict(tenant.options or {})
    variables = {"name": name, "contact_type": words[id_type], "action": words[action]}
    for kind, value in contacts:
        try:
            if kind == "email":
                rendered = render(tenant, "contact_changed", locale, **variables)
                send_message(
                    Message(
                        kind="email",
                        to=value,
                        subject=rendered["subject"],
                        text=rendered["text"],
                        html=rendered["html"],
                        purpose="contact_changed",
                        locale=locale,
                        tenant_options=options,
                    )
                )
                continue
            rendered = render(tenant, "contact_changed", locale, short=True, **variables)
            for channel in ("whatsapp", "sms"):
                try:
                    send_message(
                        Message(
                            kind=channel,
                            to=value,
                            text=rendered["text"],
                            purpose="contact_changed",
                            locale=locale,
                            tenant_options=options,
                        )
                    )
                    break
                except AllProvidersFailed:
                    continue
        except AllProvidersFailed:
            log_event(logger, logging.WARNING, "contact notice failed", tenant_id=tenant.id, kind=kind)


def dispatch_code(tenant: Tenant, id_type: str, channel: str, value: str, code: str, locale: str) -> None:
    if id_type == "email":
        rendered = render(tenant, "otp", locale, code=code)
        send_message(
            Message(
                kind="email",
                to=value,
                subject=rendered["subject"],
                text=rendered["text"],
                html=rendered["html"],
                code=code,
                purpose="identity_verify",
                locale=locale,
                tenant_options=dict(tenant.options or {}),
            )
        )
        return
    deliver_otp(tenant, channel, value, code, locale, None)


def send_identity_code(
    db: DbSession, request: Request, tenant: Tenant, user: User, purpose: str, id_type: str, channel: str, value: str
) -> None:
    enforce_send_limits(request, tenant, value)
    locale = user.locale if user.locale in ("id", "en") else pick_locale(request, tenant)
    code = issue_code(tenant.id, purpose, value)
    try:
        dispatch_code(tenant, id_type, channel, value, code, locale)
    except AllProvidersFailed as exc:
        discard_code(tenant.id, purpose, value)
        start_cooldown(tenant.id, value)
        write_audit(
            db,
            tenant.id,
            user.id,
            "otp_delivery_failed",
            request,
            {"identity": fingerprint(value), "purpose": purpose.split(":")[0], "attempts": len(exc.attempts)},
        )
        db.commit()
        raise AppError(503, "delivery_failed", "Unable to send the code right now, please try again")
    start_cooldown(tenant.id, value)
    count_quota(tenant.id, "email" if id_type == "email" else channel)


def ensure_primary(db: DbSession, identity: UserIdentity) -> None:
    has_primary = db.scalar(
        select(UserIdentity.id).where(
            UserIdentity.user_id == identity.user_id,
            UserIdentity.type == identity.type,
            UserIdentity.is_primary.is_(True),
            UserIdentity.verified_at.is_not(None),
            UserIdentity.id != identity.id,
        )
    )
    if has_primary is None:
        db.execute(
            update(UserIdentity)
            .where(UserIdentity.user_id == identity.user_id, UserIdentity.type == identity.type)
            .values(is_primary=False)
        )
        identity.is_primary = True


def perform_merge(db: DbSession, tenant: Tenant, target: User, source: User, trigger: UserIdentity) -> list:
    now = utcnow()
    target_rows = db.scalars(select(UserIdentity).where(UserIdentity.user_id == target.id)).all()
    target_keys = {(row.type, row.value) for row in target_rows}
    source_rows = db.scalars(select(UserIdentity).where(UserIdentity.user_id == source.id)).all()
    for row in source_rows:
        if (row.type, row.value) in target_keys:
            db.delete(row)
    db.flush()
    for row in source_rows:
        if (row.type, row.value) not in target_keys:
            row.user_id = target.id
            row.is_primary = False
    db.flush()
    if trigger.verified_at is None:
        claim_verified(db, trigger, "provider")
    if not target.name and source.name:
        target.name = source.name
    if not target.bio and source.bio:
        target.bio = source.bio
    if not target.birth_date and source.birth_date:
        target.birth_date = source.birth_date
    leftover = []
    if source.avatar_ref:
        if not target.avatar_ref:
            target.avatar_url = source.avatar_url
            target.avatar_ref = source.avatar_ref
        else:
            leftover.append(source.avatar_ref)
    db.execute(update(UserFile).where(UserFile.user_id == source.id).values(user_id=target.id))
    db.execute(delete(TermsAcceptance).where(TermsAcceptance.user_id == source.id))
    db.execute(delete(BackupCode).where(BackupCode.user_id == source.id))
    revoke_all_sessions(db, source.id, tenant.id, "merged")
    source.status = "disabled"
    source.deleted_at = now
    source.password_hash = None
    source.mfa_enabled = False
    source.mfa_secret = None
    source.avatar_url = None
    source.avatar_ref = None
    source.preferences = {"merged_into": target.id}
    if target.is_anonymous:
        target.is_anonymous = False
        if target.role == "anonymous":
            target.role = "user"
    return leftover


@router.get("")
def list_identities(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    rows = db.scalars(
        select(UserIdentity)
        .where(UserIdentity.user_id == ctx.user.id, UserIdentity.tenant_id == ctx.tenant.id)
        .order_by(UserIdentity.type, UserIdentity.created_at)
    ).all()
    return ok(request, {"identities": [identity_out(row) for row in rows if not row.type.endswith("_released")]})


@router.post("")
def add_identity(
    request: Request, body: AddIdentityIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    id_type, value = normalize_target("email" if body.type == "email" else "whatsapp", body.value)
    total = db.scalar(
        select(func.count(UserIdentity.id)).where(UserIdentity.user_id == ctx.user.id, UserIdentity.type == id_type)
    )
    existing = db.scalar(
        select(UserIdentity).where(
            UserIdentity.tenant_id == ctx.tenant.id,
            UserIdentity.user_id == ctx.user.id,
            UserIdentity.type == id_type,
            UserIdentity.value == value,
        )
    )
    if existing is not None and existing.verified_at is not None:
        raise AppError(409, "identity_exists", "This identity is already on your account")
    if existing is None:
        if total >= MAX_PER_TYPE:
            raise AppError(400, "identity_limit", "You have reached the maximum number of identities of this type")
        existing = UserIdentity(tenant_id=ctx.tenant.id, user_id=ctx.user.id, type=id_type, value=value)
        db.add(existing)
        db.flush()
    send_identity_code(db, request, ctx.tenant, ctx.user, f"idadd:{ctx.user.id}", id_type, body.channel, value)
    write_audit(db, ctx.tenant.id, ctx.user.id, "identity_code_sent", request, {"identity": fingerprint(value)})
    db.commit()
    return ok(
        request,
        {
            "identity": identity_out(existing),
            "sent": True,
            "expires_in": settings.otp_ttl_seconds,
            "resend_in": settings.otp_resend_seconds,
        },
        status_code=201,
    )


@router.post("/merge")
def merge_accounts(
    request: Request,
    body: MergeIn,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    enforce_rate_limit("merge", ctx.user.id, settings.rate_sensitive)
    key = f"merge:{sha256_hex(body.merge_token)}"
    raw = cache.get(key)
    if raw is None:
        raise AppError(400, "merge_token_invalid", "The merge request is invalid or has expired")
    import json

    record = json.loads(raw)
    if record["tenant_id"] != ctx.tenant.id or record["target_user_id"] != ctx.user.id:
        raise AppError(400, "merge_token_invalid", "The merge request is invalid or has expired")
    source = db.scalar(select(User).where(User.id == record["source_user_id"], User.tenant_id == ctx.tenant.id))
    trigger = db.scalar(
        select(UserIdentity).where(UserIdentity.id == record["identity_id"], UserIdentity.user_id == ctx.user.id)
    )
    if source is None or source.deleted_at is not None or source.id == ctx.user.id or trigger is None:
        raise AppError(400, "merge_token_invalid", "The merge request is invalid or has expired")
    if source.role == "owner":
        raise AppError(403, "merge_forbidden", "This account cannot be merged")
    if source.password_hash:
        if not body.other_password or not verify_password(body.other_password, source.password_hash):
            raise AppError(403, "merge_reauth_failed", "The other account's credentials are incorrect")
    if source.mfa_secret:
        if not body.other_code or not check_totp_or_backup(db, source, body.other_code):
            raise AppError(403, "merge_reauth_failed", "The other account's credentials are incorrect")
    contacts = collect_contacts(db, source.id, ctx.tenant.id) + collect_contacts(db, ctx.user.id, ctx.tenant.id)
    leftover = perform_merge(db, ctx.tenant, ctx.user, source, trigger)
    cache.delete(key)
    write_audit(db, ctx.tenant.id, ctx.user.id, "accounts_merged", request, {"source_user_id": source.id})
    write_audit(db, ctx.tenant.id, source.id, "account_merged_into", request, {"target_user_id": ctx.user.id})
    db.commit()
    for ref in leftover:
        background.add_task(remove_file, ref)
    locale = ctx.user.locale if ctx.user.locale in ("id", "en") else "id"
    background.add_task(
        send_contact_notices, ctx.tenant, locale, ctx.user.name or "", list(dict.fromkeys(contacts)), "email", "added"
    )
    return ok(request, {"merged": True, "identity": identity_out(trigger)})


@router.post("/{identity_id}/resend")
def resend_identity_code(
    identity_id: str,
    request: Request,
    body: ResendIn,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    identity = own_identity(db, ctx, identity_id)
    if identity.verified_at is not None:
        raise AppError(409, "already_verified", "This identity is already verified")
    send_identity_code(db, request, ctx.tenant, ctx.user, f"idadd:{ctx.user.id}", identity.type, body.channel, identity.value)
    db.commit()
    return ok(request, {"sent": True, "expires_in": settings.otp_ttl_seconds, "resend_in": settings.otp_resend_seconds})


@router.post("/{identity_id}/verify")
def verify_identity(
    identity_id: str,
    request: Request,
    body: VerifyIdentityIn,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    identity = own_identity(db, ctx, identity_id)
    if identity.verified_at is not None:
        raise AppError(409, "already_verified", "This identity is already verified")
    check_code(ctx.tenant.id, f"idadd:{ctx.user.id}", identity.value, body.code)
    rival = db.scalar(
        select(UserIdentity).where(
            UserIdentity.tenant_id == ctx.tenant.id,
            UserIdentity.type == identity.type,
            UserIdentity.value == identity.value,
            UserIdentity.id != identity.id,
            UserIdentity.verified_at.is_not(None),
            not_ui_fallback(),
        )
    )
    if rival is not None:
        import json

        token = generate_token("mg_", 32)
        record = {
            "tenant_id": ctx.tenant.id,
            "target_user_id": ctx.user.id,
            "source_user_id": rival.user_id,
            "identity_id": identity.id,
        }
        cache.set(f"merge:{sha256_hex(token)}", json.dumps(record), ex=900)
        raise AppError(
            409,
            "identity_in_use",
            "This identity belongs to another account",
            {"merge_available": True, "merge_token": token, "expires_in": 900},
        )
    claim_verified(db, identity, "provider")
    ensure_primary(db, identity)
    if ctx.user.is_anonymous:
        ctx.user.is_anonymous = False
        if ctx.user.role == "anonymous":
            ctx.user.role = "user"
    contacts = collect_contacts(db, ctx.user.id, ctx.tenant.id, (identity.id,))
    write_audit(
        db, ctx.tenant.id, ctx.user.id, "identity_added", request, {"type": identity.type, "identity": fingerprint(identity.value)}
    )
    db.commit()
    locale = ctx.user.locale if ctx.user.locale in ("id", "en") else "id"
    background.add_task(send_contact_notices, ctx.tenant, locale, ctx.user.name or "", contacts, identity.type, "added")
    return ok(request, {"identity": identity_out(identity)})


@router.post("/{identity_id}/primary")
def set_primary(
    identity_id: str, request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    identity = own_identity(db, ctx, identity_id)
    if identity.verified_at is None or identity.verified_via == "ui_fallback":
        raise AppError(409, "identity_not_verified", "Only a verified identity can be primary")
    db.execute(
        update(UserIdentity)
        .where(UserIdentity.user_id == ctx.user.id, UserIdentity.type == identity.type)
        .values(is_primary=False)
    )
    identity.is_primary = True
    write_audit(db, ctx.tenant.id, ctx.user.id, "identity_primary_set", request, {"type": identity.type})
    db.commit()
    return ok(request, {"identity": identity_out(identity)})


@router.delete("/{identity_id}")
def delete_identity(
    identity_id: str,
    request: Request,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    identity = own_identity(db, ctx, identity_id)
    counts_as_verified = identity.verified_at is not None and identity.verified_via != "ui_fallback"
    if counts_as_verified and other_verified_count(db, ctx.user.id, identity.id) == 0:
        raise AppError(409, "last_verified_identity", "You cannot remove your last verified identity")
    contacts = collect_contacts(db, ctx.user.id, ctx.tenant.id) if counts_as_verified else []
    id_type = identity.type
    was_primary = identity.is_primary
    fp = fingerprint(identity.value)
    db.delete(identity)
    db.flush()
    if was_primary:
        replacement = db.scalar(
            select(UserIdentity)
            .where(UserIdentity.user_id == ctx.user.id, UserIdentity.type == id_type)
            .order_by(UserIdentity.verified_at.is_(None), UserIdentity.created_at.asc())
            .limit(1)
        )
        if replacement is not None:
            replacement.is_primary = True
    write_audit(db, ctx.tenant.id, ctx.user.id, "identity_removed", request, {"type": id_type, "identity": fp})
    db.commit()
    if contacts and id_type in ("email", "phone"):
        locale = ctx.user.locale if ctx.user.locale in ("id", "en") else "id"
        background.add_task(send_contact_notices, ctx.tenant, locale, ctx.user.name or "", contacts, id_type, "removed")
    return ok(request, {"removed": True})


@router.post("/{identity_id}/change")
def change_start(
    identity_id: str,
    request: Request,
    body: ChangeStartIn,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    import json

    old = own_identity(db, ctx, identity_id)
    if old.type not in ("email", "phone") or old.verified_at is None or old.verified_via == "ui_fallback":
        raise AppError(409, "identity_not_changeable", "Only a verified email or phone number can be changed")
    id_type, new_value = normalize_target("email" if old.type == "email" else "whatsapp", body.new_value)
    if new_value == old.value:
        raise AppError(400, "same_value", "The new value is the same as the current one")
    taken = db.scalar(
        select(UserIdentity.id).where(
            UserIdentity.tenant_id == ctx.tenant.id,
            UserIdentity.type == id_type,
            UserIdentity.value == new_value,
            UserIdentity.verified_at.is_not(None),
        )
    )
    if taken is not None:
        raise AppError(409, "identity_taken", "This value is already used by a verified identity")
    if id_type == "phone" and is_reserved(db, ctx.tenant.id, new_value, ctx.user.id):
        raise AppError(409, "identity_reserved", "This number is temporarily reserved for its previous owner")
    old_required = old.type == "email"
    channel = "email" if old.type == "email" else body.channel
    send_identity_code(db, request, ctx.tenant, ctx.user, f"idchg_new:{old.id}", id_type, channel, new_value)
    if old_required:
        send_identity_code(db, request, ctx.tenant, ctx.user, f"idchg_old:{old.id}", "email", "email", old.value)
    state = {"new_value": new_value, "type": id_type, "old_required": old_required}
    cache.set(f"idchg:{ctx.tenant.id}:{old.id}", json.dumps(state), ex=settings.identity_change_ttl_seconds)
    write_audit(
        db, ctx.tenant.id, ctx.user.id, "identity_change_started", request, {"type": id_type, "identity": fingerprint(new_value)}
    )
    db.commit()
    return ok(
        request,
        {"sent": True, "old_code_required": old_required, "expires_in": settings.identity_change_ttl_seconds},
    )


@router.post("/{identity_id}/change/confirm")
def change_confirm(
    identity_id: str,
    request: Request,
    body: ChangeConfirmIn,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    import json

    old = own_identity(db, ctx, identity_id)
    key = f"idchg:{ctx.tenant.id}:{old.id}"
    raw = cache.get(key)
    if raw is None or old.verified_at is None:
        raise AppError(400, "change_not_started", "There is no pending change for this identity")
    state = json.loads(raw)
    if state["old_required"]:
        if not body.old_code:
            raise AppError(400, "old_code_required", "A code sent to the current email is required")
        check_code(ctx.tenant.id, f"idchg_old:{old.id}", old.value, body.old_code)
    check_code(ctx.tenant.id, f"idchg_new:{old.id}", state["new_value"], body.new_code)
    contacts = collect_contacts(db, ctx.user.id, ctx.tenant.id)
    now = utcnow()
    new_identity = UserIdentity(
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        type=state["type"],
        value=state["new_value"],
        is_primary=old.is_primary,
    )
    old_type = old.type
    old_fp = fingerprint(old.value)
    old.type = f"{old_type}_released"
    old.verified_at = None
    old.verified_via = None
    old.is_primary = False
    old.released_at = now
    db.flush()
    db.add(new_identity)
    db.flush()
    claim_verified(db, new_identity, "provider")
    cache.delete(key)
    write_audit(
        db,
        ctx.tenant.id,
        ctx.user.id,
        "identity_changed",
        request,
        {"type": old_type, "old": old_fp, "new": fingerprint(new_identity.value)},
    )
    db.commit()
    locale = ctx.user.locale if ctx.user.locale in ("id", "en") else "id"
    background.add_task(send_contact_notices, ctx.tenant, locale, ctx.user.name or "", contacts, old_type, "changed")
    return ok(request, {"identity": identity_out(new_identity), "previous_reserved_days": settings.identity_release_days})