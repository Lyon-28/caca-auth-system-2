import csv
import io
import json
import re
import uuid
from datetime import date, timedelta
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, BackgroundTasks, Depends, File, Request, Response, UploadFile
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app.config import settings
from app.db import cache, get_db
from app.logs import write_audit
from app.models import (
    AuditLog,
    BackupCode,
    RefreshToken,
    Session,
    Tenant,
    TermsAcceptance,
    TermsVersion,
    User,
    UserFile,
    UserIdentity,
    utcnow,
)
from app.providers import (
    AllProvidersFailed,
    locate_ip,
    location_label,
    geocode_address,
    remove_file,
    resize_avatar,
    store_file,
)
from app.routers.auth import find_password_candidates, invalid_credentials
from app.routers.mfa import ReauthIn, primary_identity, reauthenticate
from app.routers.otp import notify_user_email
from app.schemas import AppError, SessionOut, build_user_out, check_password_strength, normalize_email, ok
from app.security import (
    DUMMY_HASH,
    AuthContext,
    client_ip,
    current_terms,
    enforce_rate_limit,
    fingerprint,
    get_auth,
    get_tenant,
    has_accepted_terms,
    hash_password,
    ip_limiter,
    issue_session,
    require_roles,
    require_verified,
    revoke_all_sessions,
    revoke_session,
    verify_password,
)

router = APIRouter(
    prefix="/users",
    tags=["users"],
    dependencies=[Depends(ip_limiter("general", "rate_general"))],
)
terms_router = APIRouter(
    prefix="/terms",
    tags=["terms"],
    dependencies=[Depends(ip_limiter("general", "rate_general"))],
)


def valid_timezone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError("unknown timezone")
    return value


class ProfileIn(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    bio: str | None = Field(default=None, max_length=500)
    birth_date: date | None = None

    @field_validator("name", "bio")
    @classmethod
    def strip_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None

    @field_validator("birth_date")
    @classmethod
    def valid_birth_date(cls, value: date | None) -> date | None:
        if value is None:
            return None
        if value > date.today() or value.year < 1900:
            raise ValueError("birth_date is out of range")
        return value


class PasswordChangeIn(BaseModel):
    current_password: str | None = Field(default=None, max_length=256)
    new_password: str = Field(max_length=128)

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        issues = check_password_strength(value)
        if issues:
            raise ValueError("password " + ", ".join(issues))
        return value


class NotificationPrefs(BaseModel):
    email: bool | None = None
    sms: bool | None = None
    whatsapp: bool | None = None
    marketing: bool | None = None


class PrivacyPrefs(BaseModel):
    profile_visibility: Literal["public", "contacts", "private"] | None = None
    show_email: bool | None = None
    show_last_seen: bool | None = None


class PreferencesIn(BaseModel):
    locale: str | None = Field(default=None, pattern=r"^[a-z]{2}(-[A-Z]{2})?$")
    timezone: str | None = Field(default=None, max_length=64)
    notifications: NotificationPrefs | None = None
    privacy: PrivacyPrefs | None = None
    location_query: str | None = Field(default=None, max_length=200)
    auto_location: bool | None = None

    @field_validator("timezone")
    @classmethod
    def check_timezone(cls, value: str | None) -> str | None:
        return None if value is None else valid_timezone(value)


class ConsentIn(BaseModel):
    functional: bool = True
    analytics: bool = False
    marketing: bool = False


class DeleteIn(ReauthIn):
    confirm: str = Field(max_length=16)


class ReactivateIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def lower_email(cls, value: str) -> str:
        return normalize_email(value)


class TermsIn(BaseModel):
    version: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=200000)
    url: str | None = Field(default=None, max_length=512)


class AcceptIn(BaseModel):
    terms_id: str = Field(min_length=1, max_length=36)


def default_preferences() -> dict:
    return {
        "notifications": {"email": True, "sms": True, "whatsapp": True, "marketing": False},
        "privacy": {"profile_visibility": "private", "show_email": False, "show_last_seen": False},
        "location": None,
        "auto_location": False,
        "consent": None,
    }


def merged_preferences(user: User) -> dict:
    prefs = default_preferences()
    for key, value in (user.preferences or {}).items():
        if isinstance(prefs.get(key), dict) and isinstance(value, dict):
            prefs[key].update(value)
        else:
            prefs[key] = value
    return prefs


def preferences_out(user: User) -> dict:
    return {"locale": user.locale, "timezone": user.timezone, **merged_preferences(user)}


def session_out(sess: Session, current_id: str) -> SessionOut:
    return SessionOut(
        id=sess.id,
        device_name=sess.device_name,
        ip=sess.ip,
        location=sess.location,
        user_agent=sess.user_agent,
        auth_method=sess.auth_method,
        created_at=sess.created_at,
        last_active_at=sess.last_active_at,
        expires_at=sess.expires_at,
        current=sess.id == current_id,
    )


def stored_ref(stored: dict) -> dict:
    return {"provider": stored["provider"], "key": stored["key"], "ref": stored.get("ref") or {}}


def sniff_type(data: bytes) -> tuple[str, str] | None:
    if data.startswith(b"%PDF-"):
        return "application/pdf", ".pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", ".jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", ".webp"
    return None


def read_upload(file: UploadFile) -> bytes:
    data = file.file.read(settings.upload_max_bytes + 1)
    if not data:
        raise AppError(400, "empty_file", "The uploaded file is empty")
    if len(data) > settings.upload_max_bytes:
        raise AppError(413, "file_too_large", "The uploaded file exceeds the size limit")
    return data


def file_out(item: UserFile) -> dict:
    return {
        "id": item.id,
        "name": item.name,
        "content_type": item.content_type,
        "size": item.size,
        "url": item.url,
        "created_at": item.created_at,
    }


def purge_user(db: DbSession, user: User) -> list[dict]:
    files = db.scalars(select(UserFile).where(UserFile.user_id == user.id)).all()
    refs = [{"provider": item.provider, "key": item.key, "ref": item.ref or {}} for item in files]
    if user.avatar_ref:
        refs.append(user.avatar_ref)
    for model in (BackupCode, TermsAcceptance, UserFile, RefreshToken, Session, UserIdentity):
        db.execute(delete(model).where(model.user_id == user.id))
    db.execute(update(AuditLog).where(AuditLog.user_id == user.id).values(user_id=None))
    db.execute(delete(User).where(User.id == user.id))
    return refs


def flatten(prefix: str, value, rows: list) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            flatten(f"{prefix}.{key}" if prefix else str(key), item, rows)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            flatten(f"{prefix}[{index}]", item, rows)
    else:
        text = "" if value is None else str(value)
        if text[:1] in ("=", "+", "-", "@"):
            text = "'" + text
        rows.append((prefix, text))


def reauth_if_needed(db: DbSession, ctx: AuthContext, body: ReauthIn) -> None:
    if ctx.user.is_anonymous:
        return
    reauthenticate(db, ctx.tenant, ctx.user, body.password, body.code)


@router.get("/me")
def get_me(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    terms = current_terms(db, ctx.tenant.id)
    pending = terms is not None and not has_accepted_terms(db, ctx.user.id, terms["id"])
    return ok(
        request,
        {
            "user": build_user_out(db, ctx.user),
            "profile": {"bio": ctx.user.bio, "birth_date": ctx.user.birth_date},
            "terms_pending": pending,
            "terms": terms if pending else None,
        },
    )


@router.patch("/me")
def update_profile(
    request: Request, body: ProfileIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    data = body.model_dump(exclude_unset=True)
    user = ctx.user
    if "name" in data:
        user.name = data["name"]
    if "bio" in data:
        user.bio = data["bio"]
    if "birth_date" in data:
        user.birth_date = data["birth_date"].isoformat() if data["birth_date"] else None
    write_audit(db, ctx.tenant.id, user.id, "profile_updated", request, {"fields": sorted(data)})
    db.commit()
    return ok(
        request,
        {"user": build_user_out(db, user), "profile": {"bio": user.bio, "birth_date": user.birth_date}},
    )


@router.put("/me/password")
def change_password(
    request: Request,
    body: PasswordChangeIn,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(require_verified),
    db: DbSession = Depends(get_db),
):
    user = ctx.user
    enforce_rate_limit("pwchange", user.id, settings.rate_sensitive)
    if user.password_hash:
        if not body.current_password or not verify_password(body.current_password, user.password_hash):
            raise AppError(403, "invalid_password", "The current password is incorrect")
        if verify_password(body.new_password, user.password_hash):
            raise AppError(400, "password_reused", "The new password must be different from the current one")
    user.password_hash = hash_password(body.new_password)
    user.failed_attempts = 0
    user.locked_until = None
    others = db.scalars(
        select(Session).where(
            Session.user_id == user.id,
            Session.tenant_id == ctx.tenant.id,
            Session.revoked_at.is_(None),
            Session.id != ctx.session_id,
        )
    ).all()
    for sess in others:
        revoke_session(db, sess, "password_changed")
    write_audit(db, ctx.tenant.id, user.id, "password_changed", request, {"sessions_revoked": len(others)})
    identity = primary_identity(db, user, "email")
    db.commit()
    if identity is not None:
        locale = user.locale if user.locale in ("id", "en") else "id"
        background.add_task(
            notify_user_email, ctx.tenant, identity.value, "password_changed", locale, name=user.name or ""
        )
    return ok(request, {"password_changed": True, "sessions_revoked": len(others)})


@router.get("/me/preferences")
def get_preferences(request: Request, ctx: AuthContext = Depends(get_auth)):
    return ok(request, {"preferences": preferences_out(ctx.user)})


@router.put("/me/preferences")
def update_preferences(
    request: Request, body: PreferencesIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    data = body.model_dump(exclude_none=True)
    user = ctx.user
    prefs = merged_preferences(user)
    if "locale" in data:
        user.locale = data["locale"]
    if "timezone" in data:
        user.timezone = data["timezone"]
    for section in ("notifications", "privacy"):
        if section in data:
            prefs[section].update(data[section])
    if "auto_location" in data:
        prefs["auto_location"] = data["auto_location"]
    if "location_query" in body.model_fields_set and body.location_query is not None:
        query = body.location_query.strip()
        if not query:
            prefs["location"] = None
        else:
            result = geocode_address(query)
            if result is None:
                raise AppError(422, "location_unresolved", "The location could not be resolved")
            prefs["location"] = {
                "query": query,
                "label": result.get("display_name"),
                "latitude": result.get("latitude"),
                "longitude": result.get("longitude"),
                "country_code": result.get("country_code"),
                "source": "geocoding",
            }
    user.preferences = prefs
    write_audit(db, ctx.tenant.id, user.id, "preferences_updated", request, {"fields": sorted(data)})
    db.commit()
    return ok(request, {"preferences": preferences_out(user)})


@router.post("/me/preferences/detect-location")
def detect_location(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    geo = locate_ip(client_ip(request))
    label = location_label(geo)
    if geo is None or label is None:
        raise AppError(422, "location_unresolved", "The location could not be detected from this connection")
    prefs = merged_preferences(ctx.user)
    prefs["location"] = {
        "label": label,
        "latitude": geo.get("latitude"),
        "longitude": geo.get("longitude"),
        "country_code": geo.get("country_code"),
        "source": "ip",
    }
    ctx.user.preferences = prefs
    db.commit()
    return ok(request, {"location": prefs["location"], "timezone_hint": geo.get("timezone")})


@router.put("/me/consent")
def update_consent(
    request: Request, body: ConsentIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    prefs = merged_preferences(ctx.user)
    prefs["consent"] = {
        "necessary": True,
        "functional": body.functional,
        "analytics": body.analytics,
        "marketing": body.marketing,
        "updated_at": utcnow().isoformat(),
        "version": "1",
    }
    ctx.user.preferences = prefs
    write_audit(db, ctx.tenant.id, ctx.user.id, "consent_updated", request, {})
    db.commit()
    return ok(request, {"consent": prefs["consent"]})


@router.post("/me/avatar")
def upload_avatar(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    enforce_rate_limit("upload", ctx.user.id, settings.rate_upload)
    data = read_upload(file)
    resized, content_type = resize_avatar(data, settings.avatar_max_side)
    key = f"avatars/{ctx.tenant.id}/{ctx.user.id}/{uuid.uuid4().hex}.webp"
    try:
        stored = store_file(key, resized, content_type, "avatar")
    except AllProvidersFailed:
        raise AppError(503, "storage_unavailable", "Unable to store the file right now, please try again")
    previous = ctx.user.avatar_ref
    ctx.user.avatar_url = stored["url"]
    ctx.user.avatar_ref = stored_ref(stored)
    write_audit(db, ctx.tenant.id, ctx.user.id, "avatar_updated", request, {"provider": stored["provider"]})
    db.commit()
    if previous:
        background.add_task(remove_file, previous)
    return ok(request, {"avatar_url": stored["url"]})


@router.delete("/me/avatar")
def delete_avatar(
    request: Request,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    previous = ctx.user.avatar_ref
    ctx.user.avatar_url = None
    ctx.user.avatar_ref = None
    write_audit(db, ctx.tenant.id, ctx.user.id, "avatar_removed", request, {})
    db.commit()
    if previous:
        background.add_task(remove_file, previous)
    return ok(request, {"avatar_url": None})


@router.get("/me/files")
def list_files(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    rows = db.scalars(
        select(UserFile).where(UserFile.user_id == ctx.user.id).order_by(UserFile.created_at.desc())
    ).all()
    return ok(request, {"files": [file_out(item) for item in rows]})


@router.post("/me/files")
def upload_file(
    request: Request,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    enforce_rate_limit("upload", ctx.user.id, settings.rate_upload)
    count = len(db.scalars(select(UserFile.id).where(UserFile.user_id == ctx.user.id)).all())
    if count >= settings.user_file_limit:
        raise AppError(400, "file_limit", "You have reached the maximum number of files")
    data = read_upload(file)
    detected = sniff_type(data)
    if detected is None:
        raise AppError(415, "unsupported_file", "Only PDF, PNG, JPEG and WEBP files are accepted")
    content_type, extension = detected
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", file.filename or "file")[:80] or "file"
    key = f"files/{ctx.tenant.id}/{ctx.user.id}/{uuid.uuid4().hex}{extension}"
    try:
        stored = store_file(key, data, content_type, "file")
    except AllProvidersFailed:
        raise AppError(503, "storage_unavailable", "Unable to store the file right now, please try again")
    item = UserFile(
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        name=safe_name,
        content_type=content_type,
        size=len(data),
        provider=stored["provider"],
        key=stored["key"],
        url=stored["url"],
        ref=stored.get("ref") or {},
    )
    db.add(item)
    write_audit(db, ctx.tenant.id, ctx.user.id, "file_uploaded", request, {"size": len(data), "type": content_type})
    db.commit()
    return ok(request, {"file": file_out(item)}, status_code=201)


@router.delete("/me/files/{file_id}")
def delete_file(
    file_id: str,
    request: Request,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    item = db.scalar(select(UserFile).where(UserFile.id == file_id, UserFile.user_id == ctx.user.id))
    if item is None:
        raise AppError(404, "file_not_found", "File not found")
    ref = {"provider": item.provider, "key": item.key, "ref": item.ref or {}}
    db.delete(item)
    write_audit(db, ctx.tenant.id, ctx.user.id, "file_deleted", request, {})
    db.commit()
    background.add_task(remove_file, ref)
    return ok(request, {"deleted": True})


@router.get("/me/sessions")
def list_sessions(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    rows = db.scalars(
        select(Session)
        .where(
            Session.user_id == ctx.user.id,
            Session.tenant_id == ctx.tenant.id,
            Session.revoked_at.is_(None),
            Session.expires_at > utcnow(),
        )
        .order_by(Session.last_active_at.desc())
    ).all()
    return ok(request, {"sessions": [session_out(item, ctx.session_id) for item in rows]})


@router.delete("/me/sessions/{session_id}")
def revoke_user_session(
    session_id: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth),
    db: DbSession = Depends(get_db),
):
    sess = db.scalar(
        select(Session).where(
            Session.id == session_id,
            Session.user_id == ctx.user.id,
            Session.tenant_id == ctx.tenant.id,
        )
    )
    if sess is None:
        raise AppError(404, "session_not_found", "Session not found")
    revoke_session(db, sess, "revoked_by_user")
    write_audit(db, ctx.tenant.id, ctx.user.id, "session_revoked", request, {"session_id": sess.id})
    db.commit()
    return ok(request, {"revoked": True, "session_id": sess.id})


@router.get("/me/export")
def export_data(
    request: Request,
    format: Literal["json", "csv"] = "json",
    ctx: AuthContext = Depends(require_verified),
    db: DbSession = Depends(get_db),
):
    enforce_rate_limit("export", ctx.user.id, settings.rate_export)
    user = ctx.user
    identities = db.scalars(select(UserIdentity).where(UserIdentity.user_id == user.id)).all()
    sessions = db.scalars(
        select(Session).where(Session.user_id == user.id).order_by(Session.created_at.desc()).limit(200)
    ).all()
    files = db.scalars(select(UserFile).where(UserFile.user_id == user.id)).all()
    acceptances = db.execute(
        select(TermsAcceptance, TermsVersion.version)
        .join(TermsVersion, TermsVersion.id == TermsAcceptance.terms_id)
        .where(TermsAcceptance.user_id == user.id)
    ).all()
    audit = db.scalars(
        select(AuditLog).where(AuditLog.user_id == user.id).order_by(AuditLog.created_at.desc()).limit(1000)
    ).all()
    data = {
        "exported_at": utcnow().isoformat(),
        "user": {
            "id": user.id,
            "name": user.name,
            "bio": user.bio,
            "birth_date": user.birth_date,
            "avatar_url": user.avatar_url,
            "locale": user.locale,
            "timezone": user.timezone,
            "role": user.role,
            "status": user.status,
            "is_anonymous": user.is_anonymous,
            "mfa_enabled": user.mfa_enabled,
            "created_at": user.created_at,
            "last_login_at": user.last_login_at,
            "last_login_ip": user.last_login_ip,
        },
        "preferences": merged_preferences(user),
        "identities": [
            {
                "type": item.type,
                "value": item.value,
                "verified_at": item.verified_at,
                "verified_via": item.verified_via,
                "is_primary": item.is_primary,
                "created_at": item.created_at,
            }
            for item in identities
            if not item.type.endswith("_released")
        ],
        "sessions": [
            {
                "device_name": item.device_name,
                "ip": item.ip,
                "location": item.location,
                "auth_method": item.auth_method,
                "created_at": item.created_at,
                "last_active_at": item.last_active_at,
                "revoked_at": item.revoked_at,
            }
            for item in sessions
        ],
        "files": [file_out(item) for item in files],
        "terms_acceptances": [{"version": version, "accepted_at": row.accepted_at, "ip": row.ip} for row, version in acceptances],
        "audit_log": [
            {"event": item.event, "ip": item.ip, "created_at": item.created_at, "details": item.details}
            for item in audit
        ],
    }
    write_audit(db, ctx.tenant.id, user.id, "data_exported", request, {"format": format})
    db.commit()
    if format == "json":
        content = json.dumps(data, default=str, ensure_ascii=False, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="account-export.json"'},
        )
    rows: list = []
    flatten("", json.loads(json.dumps(data, default=str)), rows)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["path", "value"])
    writer.writerows(rows)
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="account-export.csv"'},
    )


@router.post("/me/deactivate")
def deactivate_account(
    request: Request, body: ReauthIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    reauth_if_needed(db, ctx, body)
    user = ctx.user
    user.status = "disabled"
    user.deactivated_at = utcnow()
    revoked = revoke_all_sessions(db, user.id, ctx.tenant.id, "account_deactivated")
    write_audit(db, ctx.tenant.id, user.id, "account_deactivated", request, {"sessions_revoked": revoked})
    db.commit()
    return ok(request, {"deactivated": True, "reactivation": "sign in with email and password via /users/reactivate"})


@router.delete("/me")
def delete_account(
    request: Request, body: DeleteIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    if body.confirm != "DELETE":
        raise AppError(400, "confirmation_required", 'Type "DELETE" in the confirm field to continue')
    reauth_if_needed(db, ctx, body)
    user = ctx.user
    now = utcnow()
    scheduled = now + timedelta(days=settings.account_grace_days)
    user.status = "disabled"
    user.deactivated_at = now
    user.deletion_scheduled_at = scheduled
    revoked = revoke_all_sessions(db, user.id, ctx.tenant.id, "account_deletion")
    write_audit(
        db,
        ctx.tenant.id,
        user.id,
        "account_deletion_scheduled",
        request,
        {"sessions_revoked": revoked, "scheduled_at": scheduled.isoformat()},
    )
    db.commit()
    return ok(request, {"scheduled": True, "deletion_at": scheduled, "grace_days": settings.account_grace_days})


@router.post("/reactivate")
def reactivate_account(
    request: Request,
    body: ReactivateIn,
    db: DbSession = Depends(get_db),
    tenant: Tenant = Depends(get_tenant),
    _: None = Depends(ip_limiter("reactivate", "rate_login_ip")),
):
    fp = fingerprint(body.email)
    enforce_rate_limit("reactivate_id", f"{tenant.id}:{fp}", "5/900")
    rows = find_password_candidates(db, tenant.id, body.email)
    if not rows:
        verify_password(body.password, DUMMY_HASH)
        raise invalid_credentials(0)
    user = None
    for _identity, candidate in rows:
        if verify_password(body.password, candidate.password_hash):
            user = candidate
            break
    if user is None or user.status != "disabled":
        raise invalid_credentials(0)
    user.status = "active"
    user.deactivated_at = None
    user.deletion_scheduled_at = None
    user.failed_attempts = 0
    user.locked_until = None
    write_audit(db, tenant.id, user.id, "account_reactivated", request, {"identity": fp})
    db.commit()
    tokens = issue_session(db, request, user, tenant, "password")
    db.commit()
    return ok(request, {"user": build_user_out(db, user), **tokens})


@terms_router.get("/current")
def get_current_terms(request: Request, db: DbSession = Depends(get_db), tenant: Tenant = Depends(get_tenant)):
    row = db.scalar(select(TermsVersion).where(TermsVersion.tenant_id == tenant.id, TermsVersion.is_current.is_(True)))
    if row is None:
        return ok(request, {"terms": None})
    return ok(
        request,
        {
            "terms": {
                "id": row.id,
                "version": row.version,
                "title": row.title,
                "content": row.content,
                "url": row.url,
                "created_at": row.created_at,
            }
        },
    )


@terms_router.get("/status")
def terms_status(request: Request, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)):
    terms = current_terms(db, ctx.tenant.id)
    if terms is None:
        return ok(request, {"required": False, "accepted": True, "current": None})
    accepted_at = db.scalar(
        select(TermsAcceptance.accepted_at).where(
            TermsAcceptance.user_id == ctx.user.id, TermsAcceptance.terms_id == terms["id"]
        )
    )
    return ok(request, {"required": True, "accepted": accepted_at is not None, "accepted_at": accepted_at, "current": terms})


@terms_router.post("/accept")
def accept_terms(
    request: Request, body: AcceptIn, ctx: AuthContext = Depends(get_auth), db: DbSession = Depends(get_db)
):
    terms = current_terms(db, ctx.tenant.id)
    if terms is None or terms["id"] != body.terms_id:
        raise AppError(409, "terms_outdated", "These terms are no longer current", {"current": terms})
    existing = db.scalar(
        select(TermsAcceptance.id).where(
            TermsAcceptance.user_id == ctx.user.id, TermsAcceptance.terms_id == terms["id"]
        )
    )
    if existing is None:
        db.add(
            TermsAcceptance(
                tenant_id=ctx.tenant.id, user_id=ctx.user.id, terms_id=terms["id"], ip=client_ip(request)
            )
        )
        write_audit(db, ctx.tenant.id, ctx.user.id, "terms_accepted", request, {"version": terms["version"]})
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
    cache.set(f"terms:ok:{ctx.user.id}:{terms['id']}", "1", ex=3600)
    return ok(request, {"accepted": True, "version": terms["version"]})


@terms_router.post("")
def publish_terms(
    request: Request,
    body: TermsIn,
    ctx: AuthContext = Depends(require_roles("admin")),
    db: DbSession = Depends(get_db),
):
    exists = db.scalar(
        select(TermsVersion.id).where(TermsVersion.tenant_id == ctx.tenant.id, TermsVersion.version == body.version)
    )
    if exists is not None:
        raise AppError(409, "version_exists", "This terms version already exists")
    db.execute(
        update(TermsVersion)
        .where(TermsVersion.tenant_id == ctx.tenant.id, TermsVersion.is_current.is_(True))
        .values(is_current=False)
    )
    db.flush()
    row = TermsVersion(
        tenant_id=ctx.tenant.id,
        version=body.version,
        title=body.title,
        content=body.content,
        url=body.url,
        is_current=True,
    )
    db.add(row)
    write_audit(db, ctx.tenant.id, ctx.user.id, "terms_published", request, {"version": body.version})
    db.commit()
    cache.delete(f"terms:cur:{ctx.tenant.id}")
    return ok(request, {"id": row.id, "version": row.version}, status_code=201)