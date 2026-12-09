import base64
import hashlib
import hmac
import io
import ipaddress
import json
import re
import time
import uuid
from datetime import timedelta
from types import SimpleNamespace

import jwt
import pytest
from PIL import Image
from sqlalchemy import select
from starlette.requests import Request

from app import access, jobs, providers, security, templates
from app.config import settings
from app.db import Cache, cache
from app.models import RefreshToken, Session, Tenant, User, Webhook, WebhookDelivery, utcnow
from app.routers import otp
from app.schemas import AppError, check_password_strength, error_body, normalize_email

TENANT = "tenant-unit"


def make_request(ip="203.0.113.10", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36", headers=None):
    raw = [(b"user-agent", ua.encode())]
    raw += [(key.encode(), value.encode()) for key, value in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": raw,
        "client": (ip, 5000),
        "server": ("testserver", 80),
        "scheme": "http",
    }
    return Request(scope)


def encode(overrides=None, key=None, alg="HS256", drop=()):
    now = int(time.time())
    payload = {
        "iss": settings.jwt_issuer,
        "sub": "user-1",
        "tid": "tenant-1",
        "aud": "client-1",
        "sid": "session-1",
        "jti": uuid.uuid4().hex,
        "typ": "access",
        "role": "user",
        "scope": "read:profile write:data",
        "iat": now,
        "exp": now + 600,
    }
    payload.update(overrides or {})
    for name in drop:
        payload.pop(name)
    return jwt.encode(payload, settings.jwt_secret if key is None else key, algorithm=alg)


def rejected(token):
    with pytest.raises(AppError) as exc:
        security.decode_access_token(token)
    return exc.value.code


@pytest.fixture()
def actor(db):
    tenant = Tenant(
        name="Unit",
        slug="unit-" + uuid.uuid4().hex[:8],
        client_id="caca_" + uuid.uuid4().hex[:24],
        client_secret_hash="x",
    )
    db.add(tenant)
    db.flush()
    user = User(tenant_id=tenant.id, name="Unit", role="user")
    db.add(user)
    db.flush()
    return tenant, user


def test_access_token_claims(actor):
    tenant, user = actor
    token, ttl, jti = security.create_access_token(user, tenant, "sid-1")
    payload = security.decode_access_token(token)
    assert ttl == settings.access_token_ttl_minutes * 60
    assert payload["exp"] - payload["iat"] == ttl
    assert payload["tid"] == tenant.id
    assert payload["aud"] == tenant.client_id
    assert payload["sid"] == "sid-1"
    assert payload["jti"] == jti
    assert payload["typ"] == "access"
    assert payload["scope"] == "read:profile write:data"


def test_anonymous_tokens_are_read_only(actor):
    tenant, user = actor
    user.is_anonymous = True
    user.role = "anonymous"
    token, _, _ = security.create_access_token(user, tenant, "sid-1")
    assert security.decode_access_token(token)["scope"] == "read:profile"


def test_decode_rejects_bad_tokens():
    assert security.decode_access_token(encode())["sub"] == "user-1"
    assert rejected(encode({"exp": int(time.time()) - 10})) == "token_expired"
    assert rejected(encode(key="another-secret-another-secret-123456")) == "invalid_token"
    assert rejected(encode(key="", alg="none")) == "invalid_token"
    assert rejected(encode({"iss": "someone-else"})) == "invalid_token"
    assert rejected(encode({"typ": "refresh"})) == "invalid_token"
    assert rejected(encode(drop=("tid",))) == "invalid_token"
    assert rejected("not-a-token") == "invalid_token"
    valid = encode()
    tampered = valid[:-2] + ("AA" if not valid.endswith("AA") else "BB")
    assert rejected(tampered) == "invalid_token"


def test_blacklist_jti_sets_ttl():
    token = encode()
    payload = security.decode_access_token(token)
    security.blacklist_jti(payload)
    assert cache.get(f"bl:jti:{payload['jti']}") == "1"
    assert 0 < cache.ttl(f"bl:jti:{payload['jti']}") <= 600


def test_generate_token_and_fingerprint():
    first = security.generate_token("rt_")
    second = security.generate_token("rt_")
    assert first.startswith("rt_") and first != second
    assert security.fingerprint("a@b.co") == security.fingerprint("a@b.co")
    assert security.fingerprint("a@b.co") != security.fingerprint("c@d.co")
    assert re.fullmatch(r"[0-9a-f]{32}", security.fingerprint("a@b.co"))


def test_password_hashing_handles_long_passwords():
    password = "Rahasia#2026x"
    hashed = security.hash_password(password)
    assert hashed != password
    assert security.verify_password(password, hashed)
    assert not security.verify_password(password + "x", hashed)
    long_a = "A1!" + "a" * 100 + "X"
    long_b = "A1!" + "a" * 100 + "Y"
    hashed_long = security.hash_password(long_a)
    assert security.verify_password(long_a, hashed_long)
    assert not security.verify_password(long_b, hashed_long)
    assert not security.verify_password("x", "not-a-hash")


def test_password_strength_rules():
    assert check_password_strength("Abcdef1!") == []
    assert len(check_password_strength("abcdefgh")) == 3
    assert "must be at least 8 characters" in check_password_strength("Ab1!")


def test_totp_matches_rfc6238_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert security.totp_at(secret, 59 // 30) == "287082"
    assert security.totp_at(secret, 1111111109 // 30) == "081804"
    assert security.totp_at(secret, 1111111111 // 30) == "050471"
    assert security.totp_at(secret, 1234567890 // 30) == "005924"
    assert security.totp_at(secret, 2000000000 // 30) == "279037"
    assert security.totp_at(secret, 20000000000 // 30) == "353130"


def test_totp_codes_cannot_be_replayed():
    secret = security.new_totp_secret()
    user_id = uuid.uuid4().hex
    code = security.totp_at(secret, int(time.time() // 30))
    assert security.verify_totp(user_id, secret, code) is True
    assert security.verify_totp(user_id, secret, code) is False
    assert security.verify_totp(user_id, secret, "12ab56") is False
    assert security.verify_totp(user_id, secret, "12345") is False


def test_secret_encryption_roundtrip():
    sealed = security.encrypt_secret("JBSWY3DPEHPK3PXP")
    assert sealed != "JBSWY3DPEHPK3PXP"
    assert security.decrypt_secret(sealed) == "JBSWY3DPEHPK3PXP"
    assert security.decrypt_secret("garbage") is None
    uri = security.totp_uri("JBSWY3DPEHPK3PXP", "a@b.co", "Caca")
    assert uri.startswith("otpauth://totp/") and "secret=JBSWY3DPEHPK3PXP" in uri


def test_rate_limit_blocks_after_threshold():
    scope = "unit-" + uuid.uuid4().hex
    assert security.parse_rate("3/60") == (3, 60)
    for _ in range(3):
        security.enforce_rate_limit(scope, "subject", "3/60")
    with pytest.raises(AppError) as exc:
        security.enforce_rate_limit(scope, "subject", "3/60")
    error = exc.value
    assert error.status_code == 429 and error.code == "rate_limited"
    assert 1 <= error.details["retry_after"] <= 60
    assert error.headers["Retry-After"] == str(error.details["retry_after"])
    security.enforce_rate_limit(scope, "other", "3/60")


def test_client_ip_respects_proxy_trust(monkeypatch):
    forwarded = {"x-forwarded-for": "1.1.1.1, 2.2.2.2"}
    assert security.client_ip(make_request(headers=forwarded)) == "203.0.113.10"
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    assert security.client_ip(make_request(headers=forwarded)) == "2.2.2.2"
    monkeypatch.setattr(settings, "trusted_proxy_hops", 2)
    assert security.client_ip(make_request(headers=forwarded)) == "1.1.1.1"
    assert security.client_ip(make_request(headers={"x-forwarded-for": "not-an-ip"})) == "unknown"
    assert security.client_ip(make_request(headers={"x-forwarded-for": "2001:db8::1"})) == "2001:db8::1"


def test_device_name_detection():
    assert security.device_name("") == "Unknown device"
    assert security.device_name("Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile Safari/537.36") == "Chrome on Android"
    assert security.device_name("Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Firefox/120.0") == "Firefox on Linux"


def test_issue_session_stores_hashed_refresh_token(db, actor):
    tenant, user = actor
    tokens = security.issue_session(db, make_request(), user, tenant, "password")
    db.flush()
    sess = db.get(Session, tokens["session_id"])
    assert sess.user_id == user.id and sess.ip == "203.0.113.10"
    assert sess.device_name == "Chrome on Windows"
    stored = db.scalar(select(RefreshToken).where(RefreshToken.session_id == sess.id))
    assert stored.token_hash == security.sha256_hex(tokens["refresh_token"])
    assert stored.token_hash != tokens["refresh_token"]
    assert stored.expires_at <= sess.expires_at
    payload = security.decode_access_token(tokens["access_token"])
    assert payload["sid"] == sess.id and payload["tid"] == tenant.id and payload["aud"] == tenant.client_id


def test_revoke_session_blacklists_session(db, actor):
    tenant, user = actor
    tokens = security.issue_session(db, make_request(), user, tenant, "password")
    db.flush()
    sess = db.get(Session, tokens["session_id"])
    security.revoke_session(db, sess, "logout")
    token = db.scalar(select(RefreshToken).where(RefreshToken.session_id == sess.id))
    db.refresh(token)
    assert sess.revoked_at is not None and sess.revoked_reason == "logout"
    assert token.revoked_at is not None
    assert cache.get(f"bl:sid:{sess.id}") == "1"


def test_revoke_all_sessions_counts_active(db, actor):
    tenant, user = actor
    security.issue_session(db, make_request(), user, tenant, "password")
    security.issue_session(db, make_request(), user, tenant, "otp")
    db.flush()
    assert security.revoke_all_sessions(db, user.id, tenant.id, "logout_all") == 2
    assert security.revoke_all_sessions(db, user.id, tenant.id, "logout_all") == 0


def test_lockout_threshold_and_release(actor):
    _, user = actor
    now = utcnow()
    for expected in range(1, settings.lockout_max_attempts):
        attempts, locked = security.record_failed_login(user, now)
        assert attempts == expected and locked is False
    attempts, locked = security.record_failed_login(user, now)
    assert locked is True
    assert user.locked_until == now + timedelta(minutes=settings.lockout_minutes)
    security.release_expired_lock(user, now + timedelta(minutes=settings.lockout_minutes, seconds=1))
    assert user.locked_until is None and user.failed_attempts == 0


def test_memory_cache_semantics():
    memory = Cache("", "")
    assert memory.health()["backend"] == "memory"
    memory.set("k", "v")
    assert memory.get("k") == "v" and memory.exists("k") and memory.ttl("k") == -1
    assert memory.incr("c") == 1 and memory.incr("c") == 2
    assert memory.incr("d", ex=30) == 1 and memory.incr("d", ex=30) == 2
    assert 0 < memory.ttl("d") <= 30
    memory.set("e", "1", ex=1)
    assert 0 < memory.ttl("e") <= 1
    time.sleep(1.2)
    assert memory.get("e") is None and memory.ttl("e") == -2
    memory.delete("k")
    assert memory.get("k") is None


def test_otp_codes_are_hashed_and_single_use():
    target = f"{uuid.uuid4().hex}@example.com"
    code = otp.issue_code(TENANT, "login", target)
    assert re.fullmatch(r"\d{6}", code)
    record = json.loads(cache.get(otp.code_key(TENANT, "login", target)))
    assert record["h"] == otp.code_hash(TENANT, "login", target, code) and record["h"] != code
    assert otp.check_code(TENANT, "login", target, code) == "provider"
    with pytest.raises(AppError) as exc:
        otp.check_code(TENANT, "login", target, code)
    assert exc.value.code == "otp_invalid"


def test_otp_wrong_code_counts_failures():
    target = f"{uuid.uuid4().hex}@example.com"
    code = otp.issue_code(TENANT, "login", target)
    wrong = "000000" if code != "000000" else "111111"
    with pytest.raises(AppError) as exc:
        otp.check_code(TENANT, "login", target, wrong)
    assert exc.value.status_code == 400
    assert cache.get(otp.verify_failures_key(TENANT, target)) == "1"
    assert otp.check_code(TENANT, "login", target, code) == "provider"


def test_otp_purposes_and_tenants_are_isolated():
    target = f"{uuid.uuid4().hex}@example.com"
    code = otp.issue_code(TENANT, "login", target)
    with pytest.raises(AppError):
        otp.check_code(TENANT, "email_verify", target, code)
    assert otp.code_hash(TENANT, "login", target, code) != otp.code_hash("other", "login", target, code)
    assert otp.code_hash(TENANT, "login", target, code) != otp.code_hash(TENANT, "reset", target, code)


def test_otp_ui_fallback_marker_is_returned():
    target = f"{uuid.uuid4().hex}@example.com"
    code = otp.issue_code(TENANT, "email_verify", target)
    otp.mark_code_via(TENANT, "email_verify", target, "ui_fallback")
    assert otp.check_code(TENANT, "email_verify", target, code) == "ui_fallback"


def test_phone_normalization():
    assert otp.normalize_phone("0812-3456-7890") == "6281234567890"
    assert otp.normalize_phone("+62 812 3456 7890") == "6281234567890"
    assert otp.normalize_phone("8123456789") == "628123456789"
    assert otp.normalize_phone("0062812345678") == "62812345678"
    with pytest.raises(AppError) as exc:
        otp.normalize_phone("12")
    assert exc.value.code == "invalid_phone"


def test_target_normalization():
    assert otp.normalize_target("email", "  User@Example.COM ") == ("email", "user@example.com")
    assert otp.normalize_target("sms", "081234567890") == ("phone", "6281234567890")
    with pytest.raises(AppError) as exc:
        otp.normalize_target("email", "not-an-email")
    assert exc.value.code == "invalid_email"


def test_link_tokens_are_single_use():
    raw = "tk_" + uuid.uuid4().hex
    otp.put_token("magic", raw, {"email": "a@b.co"}, 60)
    assert otp.peek_token("magic", raw) == {"email": "a@b.co"}
    assert otp.take_token("magic", raw) == {"email": "a@b.co"}
    with pytest.raises(AppError) as exc:
        otp.take_token("magic", raw)
    assert exc.value.code == "token_invalid"


class Flaky(providers.Provider):
    kinds = ("email",)

    def __init__(self, name, fail):
        self.name = name
        self.fail = fail
        self.calls = 0

    def available(self):
        return True

    def send(self, msg):
        self.calls += 1
        if self.fail:
            raise providers.ProviderError("boom")


def build_router(*items):
    router = providers.Router()
    for item in items:
        router.register(item)
    return router


def order_for(*items):
    return {"provider_order": {"email": [item.name for item in items]}}


def test_router_fails_over_and_opens_circuit():
    suffix = uuid.uuid4().hex[:8]
    bad = Flaky("bad-" + suffix, True)
    good = Flaky("good-" + suffix, False)
    router = build_router(bad, good)
    options = order_for(bad, good)
    message = providers.Message(kind="email", to="a@b.co")
    for _ in range(providers.CIRCUIT_THRESHOLD):
        provider, _ = router.run("email", lambda item: item.send(message), options)
        assert provider is good
    assert bad.calls == providers.CIRCUIT_THRESHOLD
    assert router.circuit_open(bad.name)
    router.run("email", lambda item: item.send(message), options)
    assert bad.calls == providers.CIRCUIT_THRESHOLD
    assert cache.get(f"ph:err:{bad.name}")
    cache.delete(f"cb:open:{bad.name}", f"cb:fail:{bad.name}")


def test_router_reports_all_failures():
    suffix = uuid.uuid4().hex[:8]
    first = Flaky("a-" + suffix, True)
    second = Flaky("b-" + suffix, True)
    router = build_router(first, second)
    message = providers.Message(kind="email", to="a@b.co")
    with pytest.raises(providers.AllProvidersFailed) as exc:
        router.run("email", lambda item: item.send(message), order_for(first, second))
    assert [item["provider"] for item in exc.value.attempts] == [first.name, second.name]
    cache.delete(f"cb:fail:{first.name}", f"cb:fail:{second.name}")


def test_ui_alert_only_when_explicitly_allowed():
    message = providers.Message(kind="email", to="a@b.co", subject="s", text="t", allow_ui_alert=True)
    delivery = providers.send_message(message)
    assert delivery.ui_alert is True and delivery.provider == "ui_alert"
    denied = providers.Message(kind="email", to="a@b.co", subject="s", text="t")
    with pytest.raises(providers.AllProvidersFailed):
        providers.send_message(denied)
    sms = providers.Message(kind="sms", to="6281234567890", text="t", allow_ui_alert=True)
    assert providers.send_message(sms).ui_alert is True
    whatsapp = providers.Message(kind="whatsapp", to="6281234567890", text="t", allow_ui_alert=True)
    with pytest.raises(providers.AllProvidersFailed):
        providers.send_message(whatsapp)


def test_all_documented_providers_are_registered():
    expected = {
        "email": "postmark resend brevo mailjet smtp_gmail mailgun sendgrid gmail_api firebase supabase ntfy gotify apprise ui_alert",
        "sms": "zenziva twilio vonage termii fonnte wablas messagebird firebase supabase telegram meta ntfy gotify apprise textbee ui_alert",
        "whatsapp": "meta sidecar neonize fonnte wablas",
        "storage": "r2 s3 supabase_storage imagekit imgbb github local",
        "geoip": "ipapi_co ip_api ipgeolocation ipwho_is",
        "geocoding": "nominatim photon maps_co",
        "device": "user_agents ua_parser device_detector fiftyone builtin",
    }
    for kind, names in expected.items():
        assert set(names.split()) <= set(providers.router.registry[kind]), kind
    assert providers.ALIASES["gateway"] == ["fonnte", "wablas"]


def test_whatsapp_pool_round_robin_and_daily_limit():
    group = "unit-" + uuid.uuid4().hex[:8]
    picks = [providers.pick_from_pool(group, ["a", "b", "c"], 0) for _ in range(3)]
    assert sorted(picks) == ["a", "b", "c"]
    single = "unit-" + uuid.uuid4().hex[:8]
    assert providers.pick_from_pool(single, ["only"], 2) == "only"
    assert providers.pick_from_pool(single, ["only"], 2) == "only"
    assert providers.pick_from_pool(single, ["only"], 2) is None
    assert providers.pick_from_pool(single, [], 2) is None


def test_avatar_resize_outputs_small_webp():
    buffer = io.BytesIO()
    Image.new("RGB", (2000, 1000), (30, 60, 90)).save(buffer, "PNG")
    data, content_type = providers.resize_avatar(buffer.getvalue(), 512)
    image = Image.open(io.BytesIO(data))
    assert content_type == "image/webp" and image.format == "WEBP" and max(image.size) <= 512
    with pytest.raises(AppError) as exc:
        providers.resize_avatar(b"not an image")
    assert exc.value.code == "invalid_image"


def test_sigv4_headers_do_not_leak_secret():
    payload = b"data"
    headers = providers.sigv4_headers("PUT", "bucket.s3.amazonaws.com", "/k", "us-east-1", "AKID", "topsecret", payload, "image/webp")
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKID/")
    assert headers["x-amz-content-sha256"] == hashlib.sha256(payload).hexdigest()
    assert all("topsecret" not in value for value in headers.values())


def test_templates_render_and_override():
    tenant = SimpleNamespace(name="Acme", options={})
    short = templates.render(tenant, "otp", "id", short=True, code="123456")
    assert "123456" in short["text"] and "Acme" in short["text"] and short["html"] == ""
    welcome = templates.render(tenant, "welcome", "en", name="Sinta")
    assert "Sinta" in welcome["text"] and "<html" in welcome["html"]
    hostile = templates.render(tenant, "welcome", "en", name="<script>alert(1)</script>")
    assert "<script>" not in hostile["html"]
    assert templates.render(tenant, "otp", "fr")["subject"] == "Kode verifikasi Acme"
    custom = SimpleNamespace(name="Acme", options={"templates": {"otp": {"id": {"short": "X $code"}}}})
    assert templates.render(custom, "otp", "id", short=True, code="654321")["text"] == "X 654321"
    for name, variants in templates.TEMPLATES.items():
        for locale in ("id", "en"):
            assert variants[locale]["subject"] and variants[locale]["text"], (name, locale)


def test_permission_matrix():
    assert access.has_permission("owner", "anything:at-all")
    assert access.has_permission("admin", "users:read") and access.has_permission("admin", "tenant:manage")
    assert not access.has_permission("user", "tenant:read")
    assert access.has_permission("moderator", "users:block") and not access.has_permission("moderator", "users:manage")
    assert access.has_permission("anonymous", "profile:read") and not access.has_permission("anonymous", "profile:write")
    assert not access.has_permission("ghost", "profile:read")


def test_plan_limits_follow_mode():
    tenant = SimpleNamespace(plan="free", options={"quota": {"otp_monthly": 7, "unknown": 1}})
    limits = access.plan_limits(tenant)
    assert settings.mode == "single" and limits["otp_monthly"] == 7 and "unknown" not in limits
    assert access.PLANS["free"]["otp_monthly"] == 100 and access.PLANS["unlimited"]["otp_monthly"] == 0


def test_ip_rule_precedence(monkeypatch):
    items = [
        (ipaddress.ip_network("10.0.0.0/8"), "block"),
        (ipaddress.ip_network("10.1.1.1/32"), "allow"),
        (ipaddress.ip_network("2001:db8::/32"), "block"),
    ]
    monkeypatch.setattr(access.ip_rules, "items", items)
    assert access.ip_decision("10.5.5.5") == "block"
    assert access.ip_decision("10.1.1.1") == "allow"
    assert access.ip_decision("2001:db8::1") == "block"
    assert access.ip_decision("8.8.8.8") is None
    assert access.ip_decision("not-an-ip") is None


def test_auto_block_only_targets_public_ips():
    assert access.auto_block("10.0.0.1", 1, "test") is False
    assert access.auto_block("unknown", 1, "test") is False
    assert access.auto_block("8.8.4.4", 1, "unit test") is True
    assert access.auto_block("8.8.4.4", 1, "unit test") is False
    from app.db import SessionLocal
    from app.models import IpRule

    with SessionLocal() as session:
        for rule in session.scalars(select(IpRule).where(IpRule.ip == "8.8.4.4")).all():
            session.delete(rule)
        session.commit()
    access.invalidate_ip_rules()


def test_api_keys_are_hashed_and_scoped(db, actor):
    tenant, user = actor
    group, items = access.create_key_pair(db, tenant.id, "Backend", ["users:read"], None, None, user.id)
    (secret_row, secret_raw), (public_row, public_raw) = items
    assert secret_raw.startswith("caca-sk_") and public_raw.startswith("caca-pk_")
    assert secret_row.key_hash == security.sha256_hex(secret_raw) and secret_row.key_hash != secret_raw
    assert secret_row.group_id == public_row.group_id == group
    assert secret_row.scopes == ["users:read"] and public_row.scopes == ["config:read"]
    assert access.key_status(secret_row) == "active"
    public_row.revoked_at = utcnow()
    assert access.key_status(public_row) == "revoked"
    secret_row.expires_at = utcnow() - timedelta(seconds=1)
    assert access.key_status(secret_row) == "expired"
    exposed = access.key_out(secret_row)
    assert "key_hash" not in exposed and secret_raw not in json.dumps(exposed, default=str)


def test_webhook_hook_queues_minimal_payloads(db, actor):
    tenant, user = actor
    hook = Webhook(
        tenant_id=tenant.id,
        url="https://hooks.example.test/caca",
        secret_enc=security.encrypt_secret("whsec_unit"),
        events=["account_locked", "providers_all_failed"],
    )
    db.add(hook)
    db.flush()
    access.invalidate_webhooks(tenant.id)
    ip = "203.0.113.5"
    jobs.webhook_hook(db, tenant.id, user.id, "account_locked", ip, "req-1", {"identity": "fp"})
    jobs.webhook_hook(db, tenant.id, user.id, "otp_delivered_via_ui", ip, "req-2", {})
    jobs.webhook_hook(db, tenant.id, user.id, "identity_added", ip, "req-3", {})
    jobs.webhook_hook(db, tenant.id, user.id, "login_success", ip, "req-4", {})
    db.flush()
    rows = db.scalars(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook.id)).all()
    assert sorted(row.event for row in rows) == ["account_locked", "providers_all_failed"]
    for row in rows:
        assert row.payload["data"]["ip_fingerprint"] == security.fingerprint(ip)
        assert ip not in json.dumps(row.payload)
    cache.delete(f"wh:list:{tenant.id}")


def test_webhook_signature_format():
    body = b'{"a":1}'
    expected = hmac.new(b"secret", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert jobs.sign_payload("secret", 1700000000, body) == expected
    assert jobs.sign_payload("secret", 1700000001, body) != expected


def test_schema_helpers():
    assert normalize_email("  User@Example.COM ") == "user@example.com"
    body = error_body("code", "message", {"a": 1}, "req-1")
    assert body == {"success": False, "error": {"code": "code", "message": "message", "details": {"a": 1}, "request_id": "req-1"}}
    error = AppError(418, "teapot", "short and stout")
    assert (error.status_code, error.code, error.details, error.headers) == (418, "teapot", {}, {})