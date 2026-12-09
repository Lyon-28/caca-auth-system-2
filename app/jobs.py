import hashlib
import hmac
import json
import logging
import threading
import time
from datetime import timedelta
from zoneinfo import ZoneInfo

import httpx
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from app.access import EVENT_MAP, assert_public_https, tenant_webhooks
from app.config import settings
from app.db import SessionLocal, cache
from app.logs import audit_dict, register_audit_hook, ship_siem, siem_enabled, write_audit
from app.models import (
    ApiKey,
    AuditLog,
    IpRule,
    LoginFingerprint,
    PasskeyCredential,
    RefreshToken,
    Session,
    Tenant,
    UsageRecord,
    User,
    Webhook,
    WebhookDelivery,
    new_id,
    utcnow,
)
from app.providers import (
    AllProvidersFailed,
    Message,
    detect_device,
    locate_ip,
    location_label,
    provider_health,
    remove_file,
    send_message,
)
from app.routers.mfa import primary_identity
from app.routers.otp import notify_user_email
from app.routers.users import purge_user
from app.security import decrypt_secret, fingerprint, sha256_hex

logger = logging.getLogger("caca.jobs")

CHANNELS = ("whatsapp", "sms", "email")
ADMIN_ALERT_EVENTS = {
    "otp_delivered_via_ui",
    "verification_delivery_failed",
    "wa_number_blocked",
    "ip_auto_blocked",
    "api_key_suspicious",
}
REASON_TEXT = {
    "id": {
        "new_country": "login dari negara baru",
        "new_ip": "login dari alamat IP baru",
        "new_device": "login dari perangkat baru",
        "unusual_time": "login di waktu yang tidak biasa",
        "password_change_new_device": "ganti password dari perangkat atau IP baru",
    },
    "en": {
        "new_country": "sign-in from a new country",
        "new_ip": "sign-in from a new IP address",
        "new_device": "sign-in from a new device",
        "unusual_time": "sign-in at an unusual time",
        "password_change_new_device": "password change from a new device or IP",
    },
}
http_client = httpx.Client(timeout=httpx.Timeout(float(settings.webhook_timeout_seconds), connect=4.0), follow_redirects=False)


def webhook_hook(db, tenant_id, user_id, event, ip, request_id, details):
    if not tenant_id:
        return
    name = EVENT_MAP.get(event)
    if event == "login_failed" and int(details.get("attempts", 0) or 0) >= settings.lockout_warn_at:
        name = "login_failed_repeated"
    if not name:
        return
    now = utcnow()
    for item in tenant_webhooks(db, tenant_id):
        if name not in item["events"] and "*" not in item["events"]:
            continue
        delivery_id = new_id()
        payload = {
            "id": delivery_id,
            "event": name,
            "created_at": now.isoformat(),
            "tenant_id": tenant_id,
            "data": {
                "user_id": user_id,
                "request_id": request_id,
                "ip_fingerprint": fingerprint(ip) if ip else None,
                "details": details,
            },
        }
        db.add(
            WebhookDelivery(
                id=delivery_id,
                webhook_id=item["id"],
                tenant_id=tenant_id,
                event=name,
                payload=payload,
                status="pending",
                next_attempt_at=now,
            )
        )


register_audit_hook(webhook_hook)


def sign_payload(secret: str, timestamp: int, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + body, hashlib.sha256).hexdigest()


def dispatch_webhooks(limit: int = 50) -> None:
    with SessionLocal() as db:
        rows = db.scalars(
            select(WebhookDelivery)
            .where(WebhookDelivery.status == "pending", WebhookDelivery.next_attempt_at <= utcnow())
            .order_by(WebhookDelivery.next_attempt_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        ).all()
        for row in rows:
            webhook = db.get(Webhook, row.webhook_id)
            if webhook is None or not webhook.active:
                row.status = "failed"
                row.last_error = "webhook_inactive"
                db.commit()
                continue
            secret = decrypt_secret(webhook.secret_enc) or ""
            body = json.dumps(row.payload, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
            timestamp = int(time.time())
            row.attempts += 1
            error = None
            status_code = None
            try:
                assert_public_https(webhook.url)
                response = http_client.post(
                    webhook.url,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "caca-auth-webhook/1.0",
                        "X-Signature": "sha256=" + sign_payload(secret, timestamp, body),
                        "X-Timestamp": str(timestamp),
                        "X-Webhook-Event": row.event,
                        "X-Webhook-Id": row.id,
                    },
                )
                status_code = response.status_code
                if status_code >= 300:
                    error = f"http_{status_code}"
            except ValueError as exc:
                error = str(exc)[:100]
            except httpx.HTTPError as exc:
                error = type(exc).__name__
            row.last_status = status_code
            row.last_error = error
            if error is None:
                row.status = "success"
                row.delivered_at = utcnow()
            elif row.attempts >= settings.webhook_max_attempts:
                row.status = "failed"
            else:
                row.next_attempt_at = utcnow() + timedelta(seconds=min(30 * 4 ** (row.attempts - 1), 21600))
            db.commit()


def read_cursor(name: str):
    raw = cache.get(f"cursor:{name}")
    if not raw:
        return None
    from datetime import datetime

    return datetime.fromisoformat(raw)


def fetch_rows(db, name: str, limit: int) -> list[AuditLog]:
    cutoff = utcnow() - timedelta(seconds=5)
    cursor = read_cursor(name)
    if cursor is None:
        cache.set(f"cursor:{name}", cutoff.isoformat())
        return []
    return db.scalars(
        select(AuditLog)
        .where(AuditLog.created_at > cursor, AuditLog.created_at <= cutoff)
        .order_by(AuditLog.created_at)
        .limit(limit)
    ).all()


def remember(db, tenant_id: str, user_id: str, known: set, kind: str, value: str) -> None:
    if (kind, value) in known:
        return
    known.add((kind, value))
    try:
        with db.begin_nested():
            db.add(LoginFingerprint(tenant_id=tenant_id, user_id=user_id, kind=kind, value=value))
    except IntegrityError:
        pass


def alert_user(db, tenant: Tenant, user: User, template: str, reasons: list, **info) -> None:
    identity = primary_identity(db, user, "email")
    if identity is None:
        return
    locale = user.locale if user.locale in ("id", "en") else "id"
    words = REASON_TEXT[locale]
    notify_user_email(
        tenant,
        identity.value,
        template,
        locale,
        name=user.name or "",
        reason=", ".join(words.get(item, item) for item in reasons),
        ip=info.get("ip") or "",
        device=info.get("device") or "",
        location=info.get("location") or "-",
        time=info.get("time") or "",
    )


def hour_distance(hour: int, seen: set) -> int:
    return min(min((hour - item) % 24, (item - hour) % 24) for item in seen)


def detect_login(db, tenant: Tenant, user: User, row: AuditLog) -> None:
    if user.is_anonymous:
        return
    sess = db.get(Session, (row.details or {}).get("session_id", "")) if (row.details or {}).get("session_id") else None
    user_agent = sess.user_agent if sess is not None else ""
    ip = row.ip or ""
    geo = locate_ip(ip) if ip else None
    country = (geo or {}).get("country_code")
    device = detect_device(user_agent or "")
    device_key = sha256_hex(f"{device.get('device_name')}|{device.get('device_type')}")[:32]
    try:
        zone = ZoneInfo(user.timezone)
    except Exception:
        zone = ZoneInfo("UTC")
    local = row.created_at.astimezone(zone)
    hour = local.hour
    known = {
        (item.kind, item.value)
        for item in db.scalars(select(LoginFingerprint).where(LoginFingerprint.user_id == user.id)).all()
    }
    reasons = []
    if known:
        if country and ("country", country) not in known:
            reasons.append("new_country")
        elif not country and ip and ("ip", fingerprint(ip)) not in known:
            reasons.append("new_ip")
        if ("device", device_key) not in known:
            reasons.append("new_device")
        seen_hours = {int(value) for kind, value in known if kind == "hour"}
        if len(seen_hours) >= 5 and hour_distance(hour, seen_hours) > 1:
            reasons.append("unusual_time")
    if country:
        remember(db, tenant.id, user.id, known, "country", country)
    if ip:
        remember(db, tenant.id, user.id, known, "ip", fingerprint(ip))
    remember(db, tenant.id, user.id, known, "device", device_key)
    remember(db, tenant.id, user.id, known, "hour", f"{hour:02d}")
    if not reasons:
        return
    write_audit(
        db,
        tenant.id,
        user.id,
        "suspicious_activity",
        None,
        {"reasons": reasons, "ip_fp": fingerprint(ip) if ip else None, "session_id": (row.details or {}).get("session_id")},
    )
    if cache.incr(f"susp:cool:{user.id}", ex=3600) != 1:
        return
    template = "new_device_login" if reasons == ["new_device"] else "suspicious_activity"
    alert_user(
        db,
        tenant,
        user,
        template,
        reasons,
        ip=ip,
        device=device.get("device_name"),
        location=location_label(geo),
        time=local.strftime("%Y-%m-%d %H:%M"),
    )


def detect_password_change(db, tenant: Tenant, user: User, row: AuditLog) -> None:
    known = {
        (item.kind, item.value)
        for item in db.scalars(select(LoginFingerprint).where(LoginFingerprint.user_id == user.id)).all()
    }
    ip = row.ip or ""
    if not known or not ip or ("ip", fingerprint(ip)) in known:
        return
    reasons = ["password_change_new_device"]
    write_audit(db, tenant.id, user.id, "suspicious_activity", None, {"reasons": reasons, "ip_fp": fingerprint(ip)})
    if cache.incr(f"susp:cool:{user.id}", ex=3600) != 1:
        return
    alert_user(
        db,
        tenant,
        user,
        "suspicious_activity",
        reasons,
        ip=ip,
        device="-",
        location=location_label(locate_ip(ip)),
        time=row.created_at.strftime("%Y-%m-%d %H:%M UTC"),
    )


def alert_admin(row: AuditLog) -> None:
    target = settings.admin_alert_email
    if not target or cache.incr(f"alert:cool:{row.event}", ex=600) != 1:
        return
    body = json.dumps(
        {"event": row.event, "tenant_id": row.tenant_id, "at": row.created_at.isoformat(), "details": row.details or {}},
        indent=2,
        default=str,
    )
    message = Message(kind="email", to=target, subject=f"[{settings.app_name}] {row.event}", text=body, purpose="admin_alert")
    try:
        send_message(message)
    except AllProvidersFailed:
        logger.warning("admin alert could not be delivered")


def handle_event(db, row: AuditLog) -> None:
    if row.event in ADMIN_ALERT_EVENTS:
        alert_admin(row)
    if not row.tenant_id or not row.user_id:
        return
    if row.event not in ("login_success", "password_changed", "password_reset", "account_locked"):
        return
    tenant = db.get(Tenant, row.tenant_id)
    user = db.get(User, row.user_id)
    if tenant is None or user is None or user.deleted_at is not None:
        return
    if row.event == "login_success":
        detect_login(db, tenant, user, row)
    elif row.event == "account_locked":
        if cache.incr(f"lockmail:{user.id}", ex=3600) == 1:
            identity = primary_identity(db, user, "email")
            if identity is not None:
                locale = user.locale if user.locale in ("id", "en") else "id"
                notify_user_email(tenant, identity.value, "account_locked", locale, name=user.name or "")
    else:
        detect_password_change(db, tenant, user, row)


def process_stream() -> None:
    with SessionLocal() as db:
        rows = fetch_rows(db, "stream", 200)
        if not rows:
            return
        last = rows[-1].created_at
        for row in rows:
            try:
                handle_event(db, row)
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("stream handler failed")
        cache.set("cursor:stream", last.isoformat())


def ship_stream() -> None:
    if not siem_enabled():
        return
    with SessionLocal() as db:
        rows = fetch_rows(db, "siem", 200)
        if not rows:
            return
        if ship_siem([audit_dict(row) for row in rows]):
            cache.set("cursor:siem", rows[-1].created_at.isoformat())


def purge_complete(db, user: User) -> list[dict]:
    db.execute(delete(PasskeyCredential).where(PasskeyCredential.user_id == user.id))
    db.execute(delete(LoginFingerprint).where(LoginFingerprint.user_id == user.id))
    return purge_user(db, user)


def cleanup() -> None:
    now = utcnow()
    refs: list[dict] = []
    with SessionLocal() as db:
        db.execute(delete(RefreshToken).where(RefreshToken.expires_at < now - timedelta(days=7)))
        old_sessions = select(Session.id).where(
            or_(Session.expires_at < now - timedelta(days=30), Session.revoked_at < now - timedelta(days=30))
        )
        db.execute(delete(RefreshToken).where(RefreshToken.session_id.in_(old_sessions)))
        db.execute(delete(Session).where(Session.id.in_(old_sessions)))
        db.execute(delete(AuditLog).where(AuditLog.created_at < now - timedelta(days=settings.audit_retention_days)))
        db.execute(
            delete(WebhookDelivery).where(
                WebhookDelivery.created_at < now - timedelta(days=settings.delivery_retention_days),
                WebhookDelivery.status != "pending",
            )
        )
        db.execute(delete(IpRule).where(IpRule.expires_at.is_not(None), IpRule.expires_at < now))
        db.commit()
        scheduled = db.scalars(
            select(User).where(User.deletion_scheduled_at.is_not(None), User.deletion_scheduled_at <= now).limit(100)
        ).all()
        for user in scheduled:
            refs.extend(purge_complete(db, user))
        cutoff = now - timedelta(days=settings.anonymous_retention_days)
        candidates = db.scalars(
            select(User).where(User.is_anonymous.is_(True), User.deleted_at.is_(None), User.created_at < cutoff).limit(200)
        ).all()
        for user in candidates:
            last = db.scalar(select(func.max(Session.last_active_at)).where(Session.user_id == user.id))
            if (last or user.created_at) < cutoff:
                refs.extend(purge_complete(db, user))
        db.commit()
    for ref in refs:
        remove_file(ref)


def persist_usage() -> None:
    now = utcnow()
    periods = [now.strftime("%Y%m"), (now.replace(day=1) - timedelta(days=1)).strftime("%Y%m")]
    with SessionLocal() as db:
        for tenant_id in db.scalars(select(Tenant.id)).all():
            for period in periods:
                metrics = [("otp", f"quota:otp:{tenant_id}:{period}")]
                metrics += [(f"otp:{channel}", f"quota:otp:{tenant_id}:{period}:{channel}") for channel in CHANNELS]
                for metric, key in metrics:
                    raw = cache.get(key)
                    if raw is None:
                        continue
                    record = db.scalar(
                        select(UsageRecord).where(
                            UsageRecord.tenant_id == tenant_id, UsageRecord.period == period, UsageRecord.metric == metric
                        )
                    )
                    if record is None:
                        db.add(UsageRecord(tenant_id=tenant_id, period=period, metric=metric, value=int(raw)))
                    else:
                        record.value = int(raw)
        db.commit()


def check_providers() -> None:
    report = provider_health()
    for item in report["wa_sessions"]:
        if item["status"] not in ("blocked", "disconnected"):
            continue
        if cache.incr(f"wa:alerted:{item['id']}:{item['status']}", ex=21600) != 1:
            continue
        details = {"session": item["id"], "status": item["status"]}
        with SessionLocal() as db:
            write_audit(db, None, None, "wa_number_blocked", None, details)
            for tenant in db.scalars(select(Tenant)).all():
                pool = (tenant.options or {}).get("wa_pool") or {}
                if pool.get("mode") == "dedicated" and item["id"] in [str(entry) for entry in pool.get("sidecar", [])]:
                    write_audit(db, tenant.id, None, "wa_number_blocked", None, details)
            db.commit()


JOBS = [
    ("webhooks", 5, dispatch_webhooks),
    ("stream", 30, process_stream),
    ("siem", 30, ship_stream),
    ("providers", 120, check_providers),
    ("usage", 600, persist_usage),
    ("cleanup", 3600, cleanup),
]


class Worker(threading.Thread):
    def __init__(self, name: str, interval: int, func, stop: threading.Event):
        super().__init__(name=f"job-{name}", daemon=True)
        self.job_name = name
        self.interval = interval
        self.func = func
        self.stop_event = stop

    def run(self) -> None:
        self.stop_event.wait(2)
        while not self.stop_event.is_set():
            try:
                if cache.incr(f"job:lock:{self.job_name}", ex=max(self.interval - 1, 1)) == 1:
                    self.func()
            except Exception:
                logger.exception("job failed: %s", self.job_name)
            self.stop_event.wait(self.interval)


def start_scheduler() -> threading.Event:
    stop = threading.Event()
    for name, interval, func in JOBS:
        Worker(name, interval, func, stop).start()
    return stop