import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import time
import uuid
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from PIL import Image
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import access, jobs, main
from app.config import settings
from app.db import SessionLocal, cache
from app.models import (
    ApiKey,
    Tenant,
    TermsAcceptance,
    TermsVersion,
    User,
    UserIdentity,
    Webhook,
    WebhookDelivery,
    utcnow,
)
from app.routers.otp import issue_code, put_token
from app.security import encrypt_secret, sha256_hex, totp_at

PASSWORD = "Rahasia#2026x"


def unique_email():
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def register(client, email=None, password=PASSWORD):
    email = email or unique_email()
    res = client.post("/auth/register", json={"email": email, "password": password, "name": "Tester"})
    assert res.status_code == 201, res.text
    body = res.json()
    data = body["data"]
    return {
        "email": email,
        "password": password,
        "access": data["access_token"],
        "refresh": data["refresh_token"],
        "user_id": data["user"]["id"],
        "session_id": data["session_id"],
        "verification": data["verification"],
        "body": body,
    }


def login(client, email, password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def db_run(fn):
    with SessionLocal() as db:
        result = fn(db)
        db.commit()
        return result


def mark_verified(user_id):
    def run(db):
        for row in db.scalars(select(UserIdentity).where(UserIdentity.user_id == user_id)).all():
            row.verified_at = utcnow()
            row.verified_via = "provider"

    db_run(run)


def set_role(user_id, role):
    def run(db):
        db.get(User, user_id).role = role

    db_run(run)


def identity_id(user_id):
    return db_run(lambda db: db.scalar(select(UserIdentity.id).where(UserIdentity.user_id == user_id, UserIdentity.type == "email")))


def make_admin(client):
    user = register(client)
    mark_verified(user["user_id"])
    set_role(user["user_id"], "admin")
    return user


def create_tenant_row():
    def run(db):
        tenant = Tenant(
            name="Other",
            slug="other-" + uuid.uuid4().hex[:8],
            client_id="caca_" + uuid.uuid4().hex[:24],
            client_secret_hash="x",
        )
        db.add(tenant)
        db.flush()
        return {"id": tenant.id, "client_id": tenant.client_id}

    return db_run(run)


def admin_headers(client):
    res = client.post("/admin/login", json={"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]})
    assert res.status_code == 200, res.text
    return bearer(res.json()["data"]["access_token"])


def forge(user, tenant_info, **overrides):
    now = int(time.time())
    payload = {
        "iss": settings.jwt_issuer,
        "sub": user["user_id"],
        "tid": tenant_info["id"],
        "aud": tenant_info["client_id"],
        "sid": user["session_id"],
        "jti": uuid.uuid4().hex,
        "typ": "access",
        "role": "user",
        "scope": "read:profile write:data",
        "iat": now,
        "exp": now + 600,
    }
    key = overrides.pop("key", settings.jwt_secret)
    alg = overrides.pop("alg", "HS256")
    for name in overrides.pop("drop", ()):
        payload.pop(name)
    payload.update(overrides)
    return jwt.encode(payload, key, algorithm=alg)


def error_code(res):
    return res.json()["error"]["code"]


def test_health_and_request_id(client):
    res = client.get("/health")
    body = res.json()
    assert res.status_code == 200 and body["success"] is True
    assert body["data"]["status"] == "ok" and body["data"]["mode"] == "single"
    assert client.get("/health/db").status_code == 200
    redis = client.get("/health/redis").json()["data"]
    assert redis["ok"] is True and redis["backend"] in ("memory", "tcp", "rest")
    echoed = client.get("/health", headers={"X-Request-ID": "req-abcdef123456"})
    assert echoed.headers["x-request-id"] == "req-abcdef123456"
    assert echoed.json()["meta"]["request_id"] == "req-abcdef123456"
    replaced = client.get("/health", headers={"X-Request-ID": "bad id with spaces!"})
    assert replaced.headers["x-request-id"] != "bad id with spaces!"
    failure = client.get("/users/me")
    assert failure.json()["error"]["request_id"] == failure.headers["x-request-id"]


def test_security_headers_cors_and_error_envelopes(client):
    res = client.get("/health", headers={"Origin": "https://evil.example"})
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["access-control-allow-origin"] == "*"
    assert "access-control-allow-credentials" not in res.headers
    preflight = client.options(
        "/auth/login",
        headers={"Origin": "https://app.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"},
    )
    assert preflight.status_code == 200
    missing = client.get("/no/such/route")
    assert missing.status_code == 404 and error_code(missing) == "not_found"
    malformed = client.post("/auth/login", content="{broken", headers={"Content-Type": "application/json"})
    assert malformed.status_code == 400 and error_code(malformed) == "validation_error"


def test_register_returns_tokens_and_ui_fallback(client):
    user = register(client)
    data = user["body"]["data"]
    assert data["token_type"] == "Bearer" and data["expires_in"] == 900
    assert data["user"]["email"] == user["email"] and data["user"]["email_verified"] is False
    assert user["verification"]["delivery"] == "ui_alert"
    assert re.fullmatch(r"\d{6}", user["verification"]["otp"])
    assert user["body"]["meta"]["fallback"] == "ui_alert"


def test_register_validation(client):
    weak = client.post("/auth/register", json={"email": unique_email(), "password": "short"})
    assert weak.status_code == 400 and error_code(weak) == "validation_error"
    assert any(item["field"] == "password" for item in weak.json()["error"]["details"]["fields"])
    invalid = client.post("/auth/register", json={"email": "nope", "password": PASSWORD})
    assert invalid.status_code == 400


def test_login_does_not_reveal_which_part_failed(client):
    user = register(client)
    good = login(client, user["email"])
    assert good.status_code == 200 and good.json()["data"]["user"]["id"] == user["user_id"]
    bad = login(client, user["email"], "Wrong#Pass123")
    ghost = login(client, unique_email(), "Wrong#Pass123")
    assert bad.status_code == ghost.status_code == 401
    assert error_code(bad) == error_code(ghost) == "invalid_credentials"
    assert bad.json()["error"]["message"] == ghost.json()["error"]["message"]


def test_sql_injection_and_mass_assignment(client):
    user = register(client)
    attack = login(client, user["email"], "' OR '1'='1")
    assert attack.status_code == 401
    odd_email = client.post("/auth/login", json={"email": "admin'--@example.com", "password": "x"})
    assert odd_email.status_code in (400, 401)
    h = bearer(user["access"])
    patched = client.patch("/users/me", headers=h, json={"name": "Sinta", "role": "owner", "status": "blocked"})
    assert patched.status_code == 200
    assert client.get("/users/me", headers=h).json()["data"]["user"]["role"] == "user"


def test_account_lockout_after_five_failures(client):
    user = register(client)
    responses = [login(client, user["email"], "Wrong#Pass123") for _ in range(4)]
    assert [res.status_code for res in responses] == [401, 401, 401, 401]
    assert responses[2].json()["error"]["details"]["attempts_left"] == 2
    locked = login(client, user["email"], "Wrong#Pass123")
    assert locked.status_code == 423 and error_code(locked) == "account_locked"
    assert int(locked.headers["retry-after"]) > 0
    still = login(client, user["email"])
    assert still.status_code == 423


def test_protected_endpoints_reject_bad_tokens(client, tenant_info):
    user = register(client)
    anonymous = client.get("/users/me")
    assert anonymous.status_code == 401 and error_code(anonymous) == "missing_token"
    assert anonymous.headers["www-authenticate"] == "Bearer"
    assert error_code(client.get("/users/me", headers=bearer("garbage"))) == "invalid_token"
    assert client.get("/users/me", headers=bearer(forge(user, tenant_info))).status_code == 200
    expired = client.get("/users/me", headers=bearer(forge(user, tenant_info, exp=int(time.time()) - 5)))
    assert error_code(expired) == "token_expired"
    assert error_code(client.get("/users/me", headers=bearer(forge(user, tenant_info, key="x" * 40)))) == "invalid_token"
    assert error_code(client.get("/users/me", headers=bearer(forge(user, tenant_info, key="", alg="none")))) == "invalid_token"
    assert error_code(client.get("/users/me", headers=bearer(forge(user, tenant_info, typ="refresh")))) == "invalid_token"
    assert error_code(client.get("/users/me", headers=bearer(forge(user, tenant_info, drop=("tid",))))) == "invalid_token"


def test_tokens_are_bound_to_their_tenant(client, tenant_info):
    user = register(client)
    other = create_tenant_row()
    wrong_header = client.get("/users/me", headers={**bearer(user["access"]), "X-Client-Id": other["client_id"]})
    assert wrong_header.status_code == 401 and error_code(wrong_header) == "invalid_token"
    wrong_aud = client.get("/users/me", headers=bearer(forge(user, tenant_info, aud=other["client_id"])))
    assert wrong_aud.status_code == 401
    right_header = client.get("/users/me", headers={**bearer(user["access"]), "X-Client-Id": tenant_info["client_id"]})
    assert right_header.status_code == 200


def test_identity_uniqueness_is_per_tenant():
    tenant_a = create_tenant_row()
    tenant_b = create_tenant_row()
    value = unique_email()

    def add(db, tenant_id, verified):
        user = User(tenant_id=tenant_id, role="user")
        db.add(user)
        db.flush()
        db.add(
            UserIdentity(
                tenant_id=tenant_id,
                user_id=user.id,
                type="email",
                value=value,
                verified_at=utcnow() if verified else None,
                verified_via="provider" if verified else None,
            )
        )
        db.flush()

    with SessionLocal() as db:
        add(db, tenant_a["id"], True)
        add(db, tenant_b["id"], True)
        add(db, tenant_a["id"], False)
        db.commit()
        with pytest.raises(IntegrityError):
            add(db, tenant_a["id"], True)
        db.rollback()


def test_refresh_rotation_and_reuse_detection(client):
    user = register(client)
    assert error_code(client.post("/auth/refresh", json={"refresh_token": "rt_does_not_exist"})) == "invalid_refresh_token"
    rotated = client.post("/auth/refresh", json={"refresh_token": user["refresh"]})
    assert rotated.status_code == 200
    fresh = rotated.json()["data"]
    assert fresh["refresh_token"] != user["refresh"]
    assert client.get("/users/me", headers=bearer(fresh["access_token"])).status_code == 200
    reuse = client.post("/auth/refresh", json={"refresh_token": user["refresh"]})
    assert reuse.status_code == 401 and error_code(reuse) == "token_reuse"
    after = client.post("/auth/refresh", json={"refresh_token": fresh["refresh_token"]})
    assert error_code(after) == "session_revoked"
    assert error_code(client.get("/users/me", headers=bearer(fresh["access_token"]))) == "token_revoked"


def test_logout_and_logout_all(client):
    user = register(client)
    assert client.post("/auth/logout", headers=bearer(user["access"])).status_code == 200
    assert error_code(client.get("/users/me", headers=bearer(user["access"]))) == "token_revoked"
    assert error_code(client.post("/auth/refresh", json={"refresh_token": user["refresh"]})) == "session_revoked"
    other = register(client)
    second = login(client, other["email"]).json()["data"]
    res = client.post("/auth/logout-all", headers=bearer(other["access"]))
    assert res.status_code == 200 and res.json()["data"]["sessions_revoked"] == 2
    assert error_code(client.get("/users/me", headers=bearer(second["access_token"]))) == "token_revoked"


def test_session_listing_and_revocation_respect_ownership(client):
    user = register(client)
    second = login(client, user["email"]).json()["data"]
    sessions = client.get("/users/me/sessions", headers=bearer(user["access"])).json()["data"]["sessions"]
    assert len(sessions) == 2
    assert [item["id"] for item in sessions if item["current"]] == [user["session_id"]]
    stranger = register(client)
    denied = client.delete(f"/users/me/sessions/{second['session_id']}", headers=bearer(stranger["access"]))
    assert denied.status_code == 404 and error_code(denied) == "session_not_found"
    revoked = client.delete(f"/users/me/sessions/{second['session_id']}", headers=bearer(user["access"]))
    assert revoked.status_code == 200
    assert client.get("/users/me", headers=bearer(second["access_token"])).status_code == 401


def test_email_otp_login_creates_then_reuses_account(client, tenant_info):
    email = unique_email()
    code = issue_code(tenant_info["id"], "login", email)
    wrong = "000000" if code != "000000" else "111111"
    payload = {"channel": "email", "target": email}
    assert error_code(client.post("/auth/otp/verify", json={**payload, "code": wrong})) == "otp_invalid"
    created = client.post("/auth/otp/verify", json={**payload, "code": code})
    assert created.status_code == 201
    data = created.json()["data"]
    assert data["is_new_user"] is True and data["user"]["email_verified"] is True
    assert client.post("/auth/otp/verify", json={**payload, "code": code}).status_code == 400
    again = client.post("/auth/otp/verify", json={**payload, "code": issue_code(tenant_info["id"], "login", email)})
    assert again.status_code == 200
    assert again.json()["data"]["is_new_user"] is False and again.json()["data"]["user"]["id"] == data["user"]["id"]


def test_otp_limits_and_no_ui_fallback(client, tenant_info):
    email = unique_email()
    code = issue_code(tenant_info["id"], "login", email)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert client.post("/auth/otp/verify", json={"channel": "email", "target": email, "code": wrong}).status_code == 400
    assert client.post("/auth/otp/verify", json={"channel": "email", "target": email, "code": code}).status_code == 400
    target = unique_email()
    statuses = [client.post("/auth/otp/verify", json={"channel": "email", "target": target, "code": "123456"}).status_code for _ in range(11)]
    assert statuses[:10] == [400] * 10 and statuses[10] == 423
    fresh = unique_email()
    first = client.post("/auth/otp/request", json={"channel": "email", "target": fresh})
    assert first.status_code == 503 and error_code(first) == "delivery_failed" and "otp" not in first.text
    second = client.post("/auth/otp/request", json={"channel": "email", "target": fresh})
    assert second.status_code == 429 and error_code(second) == "otp_cooldown" and "retry-after" in second.headers
    assert error_code(client.post("/auth/otp/request", json={"channel": "whatsapp", "target": "abc"})) == "invalid_phone"
    sms = client.post("/auth/otp/request", json={"channel": "sms", "target": "081234567890"})
    assert sms.status_code == 503 and "otp" not in sms.text


def test_monthly_quota_blocks_message_sending(client, tenant_info, monkeypatch):
    monkeypatch.setattr(
        access, "plan_limits", lambda tenant: {"otp_monthly": 2, "api_rate": "1000/60", "max_api_keys": 1, "max_webhooks": 1}
    )
    key = f"quota:otp:{tenant_info['id']}:{utcnow().strftime('%Y%m')}"
    cache.set(key, "2")
    try:
        blocked = client.post("/auth/otp/request", json={"channel": "email", "target": unique_email()})
        assert blocked.status_code == 429 and error_code(blocked) == "quota_exceeded"
        assert login(client, unique_email()).status_code == 401
    finally:
        cache.delete(key)


def test_magic_link_is_single_use(client, tenant_info):
    email = unique_email()
    token = "ml_" + uuid.uuid4().hex + uuid.uuid4().hex
    put_token("magic", token, {"tenant_id": tenant_info["id"], "email": email}, 600)
    first = client.post("/auth/magic-link/verify", json={"token": token})
    assert first.status_code == 201 and first.json()["data"]["is_new_user"] is True
    second = client.post("/auth/magic-link/verify", json={"token": token})
    assert second.status_code == 400 and error_code(second) == "token_invalid"
    undeliverable = client.post("/auth/magic-link/request", json={"email": unique_email()})
    assert undeliverable.status_code == 503


def test_password_reset_flow(client, tenant_info):
    user = register(client)
    unknown = client.post("/auth/password/forgot", json={"email": unique_email()})
    known = client.post("/auth/password/forgot", json={"email": user["email"]})
    assert unknown.status_code == known.status_code == 200
    assert unknown.json()["data"] == known.json()["data"] == {"sent": True}
    token = "pr_" + uuid.uuid4().hex + uuid.uuid4().hex
    put_token(
        "reset",
        token,
        {"tenant_id": tenant_info["id"], "user_id": user["user_id"], "identity_id": identity_id(user["user_id"])},
        600,
    )
    assert client.post("/auth/password/reset/validate", json={"token": token}).json()["data"]["valid"] is True
    weak = client.post("/auth/password/reset", json={"token": token, "password": "weak"})
    assert weak.status_code == 400
    new_password = "NewPassw0rd#2026"
    done = client.post("/auth/password/reset", json={"token": token, "password": new_password})
    assert done.status_code == 200
    assert login(client, user["email"], user["password"]).status_code == 401
    relogin = login(client, user["email"], new_password)
    assert relogin.status_code == 200 and relogin.json()["data"]["user"]["email_verified"] is True
    assert error_code(client.get("/users/me", headers=bearer(user["access"]))) == "token_revoked"
    assert error_code(client.post("/auth/password/reset", json={"token": token, "password": new_password})) == "token_invalid"


def test_ui_fallback_never_unlocks_sensitive_endpoints(client, tenant_info):
    user = register(client)
    h = bearer(user["access"])
    change = {"current_password": PASSWORD, "new_password": "Another#Pass2026"}
    assert error_code(client.put("/users/me/password", headers=h, json=change)) == "verification_required"
    resend = client.post("/auth/verify-email/resend", headers=h)
    assert resend.status_code == 429 and error_code(resend) == "otp_cooldown"
    assert error_code(client.post("/auth/verify-email/code", headers=h, json={"code": "000000"})) == "otp_invalid"
    verified = client.post("/auth/verify-email/code", headers=h, json={"code": user["verification"]["otp"]})
    assert verified.status_code == 200
    assert verified.json()["data"] == {"email_verified": True, "full_access": False}
    assert client.get("/users/me", headers=h).json()["data"]["user"]["email_verified"] is True
    assert error_code(client.put("/users/me/password", headers=h, json=change)) == "verification_required"
    row = db_run(lambda db: db.scalar(select(UserIdentity).where(UserIdentity.user_id == user["user_id"])))
    assert row.verified_via == "ui_fallback"
    owner_code = issue_code(tenant_info["id"], "login", user["email"])
    owner = client.post("/auth/otp/verify", json={"channel": "email", "target": user["email"], "code": owner_code})
    assert owner.status_code == 201 and owner.json()["data"]["user"]["id"] != user["user_id"]
    lost = db_run(lambda db: db.scalar(select(UserIdentity).where(UserIdentity.user_id == user["user_id"])))
    assert lost.verified_at is None


def test_totp_enrollment_backup_codes_and_login(client):
    unverified = register(client)
    assert error_code(client.post("/mfa/totp/setup", headers=bearer(unverified["access"]))) == "verification_required"
    user = register(client)
    mark_verified(user["user_id"])
    h = bearer(user["access"])
    secret = client.post("/mfa/totp/setup", headers=h).json()["data"]["secret"]
    counter = int(time.time() // 30)
    enabled = client.post("/mfa/totp/enable", headers=h, json={"code": totp_at(secret, counter)})
    assert enabled.status_code == 200
    backup = enabled.json()["data"]["backup_codes"]
    assert len(backup) == 10
    assert client.get("/mfa", headers=h).json()["data"]["enabled"] is True
    challenge = login(client, user["email"])
    assert challenge.status_code == 401 and error_code(challenge) == "mfa_required"
    details = challenge.json()["error"]["details"]
    assert "totp" in details["methods"] and "backup_code" in details["methods"]
    wrong = client.post("/auth/mfa/verify", json={"mfa_token": details["mfa_token"], "method": "totp", "code": "abcdef"})
    assert wrong.status_code in (400, 401, 422)
    good = client.post(
        "/auth/mfa/verify",
        json={"mfa_token": details["mfa_token"], "method": "totp", "code": totp_at(secret, counter + 1)},
    )
    assert good.status_code == 200 and good.json()["data"]["user"]["id"] == user["user_id"]
    second = login(client, user["email"]).json()["error"]["details"]["mfa_token"]
    used = client.post("/auth/mfa/verify", json={"mfa_token": second, "method": "backup_code", "code": backup[0]})
    assert used.status_code == 200
    third = login(client, user["email"]).json()["error"]["details"]["mfa_token"]
    replay = client.post("/auth/mfa/verify", json={"mfa_token": third, "method": "backup_code", "code": backup[0]})
    assert replay.status_code == 401 and error_code(replay) == "mfa_invalid"
    assert error_code(client.post("/mfa/disable", headers=h, json={"password": "Wrong#Pass123"})) == "reauth_failed"
    assert client.post("/mfa/disable", headers=h, json={"password": PASSWORD}).status_code == 200
    assert login(client, user["email"]).status_code == 200


def test_anonymous_sessions_are_restricted(client):
    res = client.post("/auth/anonymous")
    assert res.status_code == 201
    data = res.json()["data"]
    assert data["user"]["is_anonymous"] is True and data["user"]["role"] == "anonymous"
    claims = jwt.decode(data["access_token"], options={"verify_signature": False})
    assert claims["scope"] == "read:profile"
    h = bearer(data["access_token"])
    assert client.get("/users/me", headers=h).status_code == 200
    assert error_code(client.post("/mfa/totp/setup", headers=h)) == "verification_required"
    scan = client.post("/auth/qr/scan", headers=h, json={"qr_id": "qr_" + "x" * 20})
    assert scan.status_code == 403
    assert client.get("/users/me/export", headers=h).status_code == 403


def test_qr_login_flow(client):
    user = register(client)
    created = client.post("/auth/qr/create").json()["data"]
    payload = {"qr_id": created["qr_id"], "poll_token": created["poll_token"]}

    def poll():
        return client.post("/auth/qr/poll", json=payload).json()["data"]

    assert created["qr_payload"] == f"caca-qr:{created['qr_id']}" and poll()["status"] == "pending"
    h = bearer(user["access"])
    assert client.post("/auth/qr/scan", headers=h, json={"qr_id": created["qr_id"]}).status_code == 200
    assert poll()["status"] == "scanned"
    stranger = register(client)
    denied = client.post("/auth/qr/approve", headers=bearer(stranger["access"]), json={"qr_id": created["qr_id"]})
    assert denied.status_code == 409
    assert client.post("/auth/qr/approve", headers=h, json={"qr_id": created["qr_id"]}).status_code == 200
    final = poll()
    assert final["status"] == "approved" and final["user"]["id"] == user["user_id"] and final["access_token"]
    assert poll()["status"] == "expired"
    other = client.post("/auth/qr/create").json()["data"]
    forged = client.post("/auth/qr/poll", json={"qr_id": other["qr_id"], "poll_token": "qp_" + "z" * 20})
    assert forged.json()["data"]["status"] == "expired"


def test_rbac_and_privilege_escalation(client):
    user = register(client)
    h = bearer(user["access"])
    for path in ("/tenant", "/tenant/usage", "/tenant/users", "/tenant/webhooks", "/tenant/templates"):
        res = client.get(path, headers=h)
        assert res.status_code == 403 and error_code(res) == "forbidden", path
    assert client.post(f"/tenant/users/{user['user_id']}/set_role", headers=h, json={"role": "admin"}).status_code == 403
    assert client.get("/admin/users", headers=h).status_code == 401
    set_role(user["user_id"], "moderator")
    assert client.get("/tenant", headers=h).status_code == 403
    assert client.get("/tenant/users", headers=h).status_code == 200
    assert client.get("/tenant/audit", headers=h).status_code == 200
    target = register(client)
    assert client.post(f"/tenant/users/{target['user_id']}/set_role", headers=h, json={"role": "admin"}).status_code == 403
    assert client.post(f"/tenant/users/{target['user_id']}/block", headers=h).status_code == 200
    assert error_code(client.get("/users/me", headers=bearer(target["access"]))) == "account_blocked"
    set_role(user["user_id"], "admin")
    assert client.get("/tenant", headers=h).status_code == 200
    assert client.get("/tenant/usage", headers=h).status_code == 200
    assert error_code(client.post(f"/tenant/users/{user['user_id']}/block", headers=h)) == "self_action"
    escalate = client.post(f"/tenant/users/{target['user_id']}/set_role", headers=h, json={"role": "owner"})
    assert escalate.status_code == 400 and error_code(escalate) == "invalid_role"
    foreign = create_tenant_row()

    def add_foreign(db):
        stranger = User(tenant_id=foreign["id"], role="user")
        db.add(stranger)
        db.flush()
        return stranger.id

    foreign_id = db_run(add_foreign)
    assert client.post(f"/tenant/users/{foreign_id}/block", headers=h).status_code == 404


def test_api_keys_require_full_verification(client):
    user = register(client)
    set_role(user["user_id"], "admin")
    h = bearer(user["access"])
    assert error_code(client.get("/tenant/api-keys", headers=h)) == "verification_required"
    client.post("/auth/verify-email/code", headers=h, json={"code": user["verification"]["otp"]})
    assert error_code(client.post("/tenant/api-keys", headers=h, json={"name": "x"})) == "verification_required"


def test_api_key_lifecycle(client):
    admin = make_admin(client)
    h = bearer(admin["access"])
    created = client.post(
        "/tenant/api-keys",
        headers=h,
        json={"name": "Backend", "scopes": ["users:read", "auth:verify", "config:read"]},
    )
    assert created.status_code == 201
    data = created.json()["data"]
    secret, public = data["secret"]["key"], data["public"]["key"]
    assert secret.startswith("caca-sk_") and public.startswith("caca-pk_")
    rows = db_run(lambda db: db.scalars(select(ApiKey).where(ApiKey.group_id == data["group_id"])).all())
    assert {row.key_hash for row in rows} == {sha256_hex(secret), sha256_hex(public)}
    assert secret not in client.get("/tenant/api-keys", headers=h).text
    assert client.get("/server/config", headers=bearer(secret)).status_code == 200
    assert client.get("/server/config", headers=bearer(public)).status_code == 200
    assert client.get("/server/config", headers={"X-API-Key": secret}).status_code == 200
    assert error_code(client.get("/server/config")) == "invalid_api_key"
    assert error_code(client.get("/server/config", headers=bearer("caca-sk_nope"))) == "invalid_api_key"
    assert error_code(client.get("/server/config", headers=bearer(admin["access"]))) == "invalid_api_key"
    assert error_code(client.get("/server/users", headers=bearer(public))) == "wrong_key_type"
    listed = client.get("/server/users", headers=bearer(secret), params={"q": admin["email"][:12]})
    assert admin["user_id"] in [item["id"] for item in listed.json()["data"]["users"]]
    check = client.post("/server/verify-token", headers=bearer(secret), json={"token": admin["access"]})
    assert check.json()["data"]["active"] is True and check.json()["data"]["user_id"] == admin["user_id"]
    rotated = client.post(f"/tenant/api-keys/{data['group_id']}/rotate", headers=h)
    assert rotated.status_code == 201
    new_secret = rotated.json()["data"]["secret"]["key"]
    assert client.get("/server/config", headers=bearer(secret)).status_code == 200
    assert client.get("/server/config", headers=bearer(new_secret)).status_code == 200
    regenerated = client.post(f"/tenant/api-keys/{rotated.json()['data']['group_id']}/regenerate", headers=h)
    assert regenerated.status_code == 201
    assert error_code(client.get("/server/config", headers=bearer(new_secret))) == "invalid_api_key"
    latest = regenerated.json()["data"]
    assert client.get("/server/config", headers=bearer(latest["secret"]["key"])).status_code == 200
    assert client.delete(f"/tenant/api-keys/{latest['group_id']}", headers=h).status_code == 200
    assert error_code(client.get("/server/config", headers=bearer(latest["secret"]["key"]))) == "invalid_api_key"
    client.post("/auth/logout", headers=h)
    again = client.post("/server/verify-token", headers=bearer(secret), json={"token": admin["access"]})
    assert again.json()["data"]["active"] is False


def test_webhooks_are_signed_and_retried(client, tenant_info, monkeypatch):
    secret = "whsec_testsecret"

    def add(db):
        hook = Webhook(
            tenant_id=tenant_info["id"],
            url="https://hooks.example.test/caca",
            secret_enc=encrypt_secret(secret),
            events=["account_locked"],
        )
        db.add(hook)
        db.flush()
        return hook.id

    hook_id = db_run(add)
    access.invalidate_webhooks(tenant_info["id"])
    calls = []

    class FakeResponse:
        status_code = 200

    class FakeClient:
        def post(self, url, content=None, headers=None):
            calls.append((url, content, headers))
            return FakeResponse()

    try:
        user = register(client)
        for _ in range(5):
            login(client, user["email"], "Wrong#Pass123")
        rows = db_run(lambda db: db.scalars(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook_id)).all())
        assert len(rows) == 1 and rows[0].event == "account_locked" and rows[0].status == "pending"
        assert user["email"] not in json.dumps(rows[0].payload)
        monkeypatch.setattr(jobs, "http_client", FakeClient())
        monkeypatch.setattr(jobs, "assert_public_https", lambda url: None)
        jobs.dispatch_webhooks()
        mine = [call for call in calls if call[2]["X-Webhook-Id"] == rows[0].id]
        assert len(mine) == 1
        url, content, headers = mine[0]
        expected = hmac.new(secret.encode(), headers["X-Timestamp"].encode() + b"." + content, hashlib.sha256).hexdigest()
        assert url == "https://hooks.example.test/caca" and headers["X-Signature"] == "sha256=" + expected
        assert json.loads(content)["event"] == "account_locked"
        done = db_run(lambda db: db.get(WebhookDelivery, rows[0].id))
        assert done.status == "success" and done.attempts == 1

        class Failing(FakeClient):
            def post(self, url, content=None, headers=None):
                response = FakeResponse()
                response.status_code = 500
                return response

        monkeypatch.setattr(jobs, "http_client", Failing())
        delivery_id = str(uuid.uuid4())

        def queue(db):
            db.add(
                WebhookDelivery(
                    id=delivery_id,
                    webhook_id=hook_id,
                    tenant_id=tenant_info["id"],
                    event="webhook.test",
                    payload={"id": delivery_id, "event": "webhook.test"},
                    status="pending",
                    next_attempt_at=utcnow(),
                )
            )

        db_run(queue)
        delays = [30, 120, 480, 1920]
        for attempt in range(1, 6):
            jobs.dispatch_webhooks()
            row = db_run(lambda db: db.get(WebhookDelivery, delivery_id))
            assert row.attempts == attempt and row.last_error == "http_500"
            if attempt < 5:
                wait = (row.next_attempt_at - utcnow()).total_seconds()
                assert row.status == "pending" and delays[attempt - 1] - 5 <= wait <= delays[attempt - 1] + 5
                db_run(lambda db: setattr(db.get(WebhookDelivery, delivery_id), "next_attempt_at", utcnow() - timedelta(seconds=1)))
        assert row.status == "failed"
    finally:

        def cleanup(db):
            for row in db.scalars(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook_id)).all():
                db.delete(row)
            db.delete(db.get(Webhook, hook_id))

        db_run(cleanup)
        access.invalidate_webhooks(tenant_info["id"])


def test_terms_enforcement(client, tenant_info):
    admin = make_admin(client)
    user = register(client)
    h = bearer(user["access"])
    try:
        published = client.post(
            "/terms",
            headers=bearer(admin["access"]),
            json={"version": "t-" + uuid.uuid4().hex[:8], "title": "Syarat", "content": "Isi"},
        )
        assert published.status_code == 201
        terms_id = published.json()["data"]["id"]
        blocked = client.get("/users/me/preferences", headers=h)
        assert blocked.status_code == 403 and error_code(blocked) == "terms_required"
        assert blocked.json()["error"]["details"]["terms_id"] == terms_id
        me = client.get("/users/me", headers=h)
        assert me.status_code == 200 and me.json()["data"]["terms_pending"] is True
        stale = client.post("/terms/accept", headers=h, json={"terms_id": "bogus"})
        assert stale.status_code == 409 and error_code(stale) == "terms_outdated"
        assert client.post("/terms/accept", headers=h, json={"terms_id": terms_id}).status_code == 200
        assert client.get("/users/me/preferences", headers=h).status_code == 200
    finally:

        def cleanup(db):
            for row in db.scalars(select(TermsAcceptance)).all():
                db.delete(row)
            for row in db.scalars(select(TermsVersion).where(TermsVersion.tenant_id == tenant_info["id"])).all():
                db.delete(row)

        db_run(cleanup)
        cache.delete(f"terms:cur:{tenant_info['id']}")


def test_profile_preferences_and_password_change(client):
    user = register(client)
    mark_verified(user["user_id"])
    h = bearer(user["access"])
    patched = client.patch("/users/me", headers=h, json={"name": "  Sinta Dewi  ", "bio": "Hi", "birth_date": "1998-04-21"})
    assert patched.status_code == 200 and patched.json()["data"]["user"]["name"] == "Sinta Dewi"
    assert client.patch("/users/me", headers=h, json={"birth_date": "2999-01-01"}).status_code == 400
    assert client.get("/users/me/preferences", headers=h).json()["data"]["preferences"]["timezone"] == "Asia/Jakarta"
    updated = client.put(
        "/users/me/preferences",
        headers=h,
        json={"timezone": "Asia/Makassar", "locale": "en", "notifications": {"marketing": True}},
    )
    prefs = updated.json()["data"]["preferences"]
    assert prefs["timezone"] == "Asia/Makassar" and prefs["notifications"]["marketing"] is True
    assert client.put("/users/me/preferences", headers=h, json={"timezone": "Mars/Base"}).status_code == 400
    second = login(client, user["email"]).json()["data"]
    wrong = client.put("/users/me/password", headers=h, json={"current_password": "Wrong#Pass123", "new_password": "Another#Pass2026"})
    assert error_code(wrong) == "invalid_password"
    same = client.put("/users/me/password", headers=h, json={"current_password": PASSWORD, "new_password": PASSWORD})
    assert error_code(same) == "password_reused"
    changed = client.put("/users/me/password", headers=h, json={"current_password": PASSWORD, "new_password": "Another#Pass2026"})
    assert changed.status_code == 200 and changed.json()["data"]["sessions_revoked"] == 1
    assert error_code(client.get("/users/me", headers=bearer(second["access_token"]))) == "token_revoked"
    assert client.get("/users/me", headers=h).status_code == 200
    assert login(client, user["email"], "Another#Pass2026").status_code == 200
    export = client.get("/users/me/export", headers=h, params={"format": "json"})
    assert export.status_code == 200 and "attachment" in export.headers["content-disposition"]
    assert export.json()["user"]["id"] == user["user_id"]
    stored_hash = db_run(lambda db: db.get(User, user["user_id"]).password_hash)
    assert "password_hash" not in export.text and stored_hash not in export.text
    csv_export = client.get("/users/me/export", headers=h, params={"format": "csv"})
    assert csv_export.text.startswith("path,value") and csv_export.headers["content-type"].startswith("text/csv")


def test_avatar_and_file_uploads(client):
    user = register(client)
    h = bearer(user["access"])
    buffer = io.BytesIO()
    Image.new("RGB", (900, 600), (10, 120, 200)).save(buffer, "PNG")
    uploaded = client.post("/users/me/avatar", headers=h, files={"file": ("a.png", buffer.getvalue(), "image/png")})
    assert uploaded.status_code == 200
    url = uploaded.json()["data"]["avatar_url"]
    assert url.endswith(".webp")
    assert (Path(os.environ["LOCAL_STORAGE_DIR"]) / url.split("/files/", 1)[1]).exists()
    assert client.get("/users/me", headers=h).json()["data"]["user"]["avatar_url"] == url
    broken = client.post("/users/me/avatar", headers=h, files={"file": ("a.png", b"not an image", "image/png")})
    assert error_code(broken) == "invalid_image"
    huge = client.post("/users/me/avatar", headers=h, files={"file": ("a.png", b"\0" * (5 * 1024 * 1024 + 1), "image/png")})
    assert huge.status_code == 413 and error_code(huge) == "file_too_large"
    assert client.delete("/users/me/avatar", headers=h).json()["data"]["avatar_url"] is None
    evil = client.post("/users/me/files", headers=h, files={"file": ("evil.exe", b"MZ\x90\x00", "application/octet-stream")})
    assert evil.status_code == 415 and error_code(evil) == "unsupported_file"
    pdf = client.post("/users/me/files", headers=h, files={"file": ("../../etc/passwd.pdf", b"%PDF-1.4\n%unit\n", "application/pdf")})
    assert pdf.status_code == 201
    stored = pdf.json()["data"]["file"]
    assert stored["content_type"] == "application/pdf" and "/" not in stored["name"]
    stranger = register(client)
    assert client.delete(f"/users/me/files/{stored['id']}", headers=bearer(stranger["access"])).status_code == 404
    assert client.delete(f"/users/me/files/{stored['id']}", headers=h).status_code == 200


def test_identity_rules(client):
    user = register(client)
    mark_verified(user["user_id"])
    h = bearer(user["access"])
    ident = identity_id(user["user_id"])
    last = client.delete(f"/users/me/identities/{ident}", headers=h)
    assert last.status_code == 409 and error_code(last) == "last_verified_identity"
    added = client.post("/users/me/identities", headers=h, json={"type": "email", "value": unique_email()})
    assert added.status_code == 503 and error_code(added) == "delivery_failed" and "otp" not in added.text
    listed = client.get("/users/me/identities", headers=h).json()["data"]["identities"]
    assert any(item["id"] == ident and item["verified"] for item in listed)


def test_deactivate_reactivate_and_scheduled_deletion(client):
    user = register(client)
    h = bearer(user["access"])
    assert error_code(client.post("/users/me/deactivate", headers=h, json={"password": "Wrong#Pass123"})) == "reauth_failed"
    assert client.post("/users/me/deactivate", headers=h, json={"password": PASSWORD}).status_code == 200
    assert error_code(client.get("/users/me", headers=h)) == "account_disabled"
    assert error_code(login(client, user["email"])) == "account_disabled"
    back = client.post("/users/reactivate", json={"email": user["email"], "password": PASSWORD})
    assert back.status_code == 200
    fresh = bearer(back.json()["data"]["access_token"])
    assert client.get("/users/me", headers=fresh).status_code == 200
    refused = client.request("DELETE", "/users/me", headers=fresh, json={"confirm": "nope", "password": PASSWORD})
    assert error_code(refused) == "confirmation_required"
    scheduled = client.request("DELETE", "/users/me", headers=fresh, json={"confirm": "DELETE", "password": PASSWORD})
    assert scheduled.status_code == 200 and scheduled.json()["data"]["grace_days"] == 30
    db_run(lambda db: setattr(db.get(User, user["user_id"]), "deletion_scheduled_at", utcnow() - timedelta(days=1)))
    jobs.cleanup()
    assert db_run(lambda db: db.get(User, user["user_id"])) is None
    assert db_run(lambda db: db.scalar(select(UserIdentity.id).where(UserIdentity.user_id == user["user_id"]))) is None


def test_ip_rules_and_proxy_header_spoofing(client, monkeypatch):
    items = [
        (ipaddress.ip_network("198.51.100.0/24"), "block"),
        (ipaddress.ip_network("198.51.100.7/32"), "allow"),
    ]
    monkeypatch.setattr(access.ip_rules, "items", items)
    monkeypatch.setattr(access.ip_rules, "loaded_at", time.monotonic() + 3600)
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    blocked = client.get("/users/me", headers={"X-Forwarded-For": "198.51.100.20"})
    assert blocked.status_code == 403 and error_code(blocked) == "ip_blocked"
    assert client.get("/users/me", headers={"X-Forwarded-For": "198.51.100.7"}).status_code == 401
    assert client.get("/health", headers={"X-Forwarded-For": "198.51.100.20"}).status_code == 200
    monkeypatch.setattr(settings, "trust_proxy_headers", False)
    assert client.get("/users/me", headers={"X-Forwarded-For": "198.51.100.20"}).status_code == 401


def test_login_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setattr(settings, "rate_login_ip", "3/60")
    last = None
    for _ in range(8):
        last = client.post("/auth/login", json={"email": unique_email(), "password": "Wrong#Pass123"})
        if last.status_code == 429:
            break
    assert last.status_code == 429 and error_code(last) == "rate_limited"
    assert int(last.headers["retry-after"]) >= 1


def test_admin_authentication_and_user_management(client):
    bad = client.post("/admin/login", json={"email": os.environ["ADMIN_EMAIL"], "password": "wrong-password-123"})
    wrong_email = client.post("/admin/login", json={"email": "nobody@example.com", "password": os.environ["ADMIN_PASSWORD"]})
    assert bad.status_code == wrong_email.status_code == 401
    assert client.get("/admin/users").status_code == 401
    user = register(client)
    assert error_code(client.get("/admin/users", headers=bearer(user["access"]))) == "invalid_token"
    h = admin_headers(client)
    assert error_code(client.get("/users/me", headers=h)) == "invalid_token"
    found = client.get("/admin/users", headers=h, params={"q": user["email"][:12], "per_page": 5})
    assert found.status_code == 200 and user["user_id"] in [item["id"] for item in found.json()["data"]["users"]]
    assert client.get("/admin/users", headers=h, params={"q": "' OR 1=1; --"}).status_code == 200
    detail = client.get(f"/admin/users/{user['user_id']}", headers=h)
    assert detail.status_code == 200 and len(detail.json()["data"]["identities"]) == 1
    assert client.post(f"/admin/users/{user['user_id']}/block", headers=h).status_code == 200
    assert error_code(client.get("/users/me", headers=bearer(user["access"]))) == "account_blocked"
    assert client.post(f"/admin/users/{user['user_id']}/unblock", headers=h).status_code == 200
    promoted = client.post(f"/admin/users/{user['user_id']}/set_role", headers=h, json={"role": "moderator"})
    assert promoted.json()["data"]["user"]["role"] == "moderator"
    assert client.post(f"/admin/users/{user['user_id']}/set_role", headers=h, json={"role": "superuser"}).status_code == 400
    assert client.delete(f"/admin/users/{user['user_id']}", headers=h).status_code == 200
    assert error_code(client.get("/users/me", headers=bearer(user["access"]))) == "invalid_token"
    assert client.post("/admin/logout", headers=h).status_code == 200
    assert error_code(client.get("/admin/users", headers=h)) == "token_revoked"


def test_admin_tenants_and_operations(client):
    h = admin_headers(client)
    slug = "t-" + uuid.uuid4().hex[:10]
    body = {
        "name": "Toko",
        "slug": slug,
        "plan": "pro",
        "admin_email": f"admin@{slug}.example.com",
        "admin_password": "Rahasia#2026x",
    }
    created = client.post("/admin/tenants", headers=h, json=body)
    assert created.status_code == 201 and created.json()["data"]["client_secret"].startswith("cts_")
    tenant_id = created.json()["data"]["tenant"]["id"]
    assert error_code(client.post("/admin/tenants", headers=h, json=body)) == "slug_taken"
    owner = db_run(lambda db: db.get(User, created.json()["data"]["admin_user_id"]))
    assert owner.role == "admin" and owner.tenant_id == tenant_id
    patched = client.patch(f"/admin/tenants/{tenant_id}", headers=h, json={"plan": "business", "status": "suspended"})
    assert patched.json()["data"]["tenant"]["status"] == "suspended"
    assert client.patch(f"/admin/tenants/{tenant_id}", headers=h, json={"hacker": True}).status_code == 400
    assert client.get(f"/admin/tenants/{tenant_id}", headers=h).json()["data"]["stats"]["users"] == 1
    assert client.get("/admin/tenants", headers=h).status_code == 200
    assert error_code(client.post("/admin/ip-rules", headers=h, json={"ip": "not-an-ip", "kind": "block"})) == "invalid_ip"
    rule = client.post("/admin/ip-rules", headers=h, json={"ip": "198.51.100.0/24", "kind": "block", "reason": "test"})
    assert rule.status_code == 201
    assert client.delete(f"/admin/ip-rules/{rule.json()['data']['id']}", headers=h).status_code == 200
    tables = client.get("/admin/schema/tables", headers=h).json()["data"]["tables"]
    assert "users" in [item["name"] for item in tables]
    users_table = client.get("/admin/schema/tables/users", headers=h).json()["data"]
    assert "tenant_id" in [column["name"] for column in users_table["columns"]]
    assert client.get("/admin/schema/tables/nope", headers=h).status_code == 404
    assert client.get("/admin/monitor/db", headers=h).json()["data"]["reachable"] is True
    assert "dau" in client.get("/admin/metrics", headers=h).json()["data"]["metrics"]
    assert client.get("/admin/stats/series", headers=h, params={"days": 7}).status_code == 200
    events = client.get("/admin/audit", headers=h, params={"event": "user_registered"})
    assert events.status_code == 200 and events.json()["meta"]["total"] >= 1
    assert client.get("/admin/alerts", headers=h).status_code == 200
    providers_report = client.get("/admin/providers", headers=h).json()["data"]
    postmark = next(item for item in providers_report["providers"] if item["name"] == "postmark")
    assert postmark["configured"] is False and "email" in providers_report["orders"]


def test_maintenance_mode(client):
    h = admin_headers(client)
    try:
        enabled = client.post("/admin/maintenance", headers=h, json={"enabled": True, "message": "Down", "retry_after": 120})
        assert enabled.status_code == 200
        main.maintenance_state["checked_at"] = 0.0
        blocked = client.post("/auth/login", json={"email": unique_email(), "password": PASSWORD})
        assert blocked.status_code == 503 and error_code(blocked) == "maintenance"
        assert blocked.headers["retry-after"] == "120" and blocked.json()["error"]["message"] == "Down"
        assert client.get("/health").json()["data"]["status"] == "maintenance"
        assert client.get("/admin/maintenance", headers=h).status_code == 200
    finally:
        client.post("/admin/maintenance", headers=h, json={"enabled": False})
        main.maintenance_state["checked_at"] = 0.0
    assert client.get("/health").json()["data"]["status"] == "ok"


def test_sso_identity_provider_authorization_code_flow(client, tenant_info):
    admin = make_admin(client)
    h = bearer(admin["access"])
    issuer = f"http://testserver/sso/{tenant_info['slug']}"
    discovery = client.get(f"/sso/{tenant_info['slug']}/.well-known/openid-configuration").json()
    assert discovery["issuer"] == issuer and discovery["id_token_signing_alg_values_supported"] == ["RS256"]
    assert client.get("/sso/unknown-tenant/.well-known/openid-configuration").status_code == 404
    redirect_uri = "https://rp.example.test/callback"
    created = client.post("/sso/clients", headers=h, json={"name": "RP", "redirect_uris": [redirect_uri]})
    assert created.status_code == 201
    client_id = created.json()["data"]["client"]["client_id"]
    client_secret = created.json()["data"]["client_secret"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": "xyz",
        "nonce": "n-123",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    bad_uri = client.get(f"/sso/{tenant_info['slug']}/authorize", params={**params, "redirect_uri": "https://evil.example/cb"})
    assert bad_uri.status_code == 400 and error_code(bad_uri) == "invalid_redirect_uri"
    authorize = client.get(f"/sso/{tenant_info['slug']}/authorize", params=params, follow_redirects=False)
    assert authorize.status_code == 302
    request_token = parse_qs(urlparse(authorize.headers["location"]).query)["token"][0]
    details = client.get(f"/sso/request/{request_token}", headers=h).json()["data"]
    assert details["client_name"] == "RP" and details["auto_approve"] is False
    approved = client.post(f"/sso/request/{request_token}/approve", headers=h)
    assert approved.status_code == 200
    query = parse_qs(urlparse(approved.json()["data"]["redirect_to"]).query)
    assert query["state"] == ["xyz"]
    code = query["code"][0]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "client_secret": client_secret,
        "code_verifier": verifier,
    }
    wrong_secret = client.post(f"/sso/{tenant_info['slug']}/token", data={**form, "client_secret": "cs_wrong"})
    assert wrong_secret.status_code == 401 and wrong_secret.json()["error"] == "invalid_client"
    token = client.post(f"/sso/{tenant_info['slug']}/token", data=form)
    assert token.status_code == 200
    tokens = token.json()
    jwks = client.get(f"/sso/{tenant_info['slug']}/jwks.json").json()["keys"]
    kid = jwt.get_unverified_header(tokens["id_token"])["kid"]
    jwk = next(item for item in jwks if item["kid"] == kid)
    claims = jwt.decode(
        tokens["id_token"], jwt.PyJWK(jwk).key, algorithms=["RS256"], audience=client_id, issuer=issuer
    )
    assert claims["sub"] == admin["user_id"] and claims["nonce"] == "n-123" and claims["email"] == admin["email"]
    replay = client.post(f"/sso/{tenant_info['slug']}/token", data=form)
    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
    info = client.get(f"/sso/{tenant_info['slug']}/userinfo", headers=bearer(tokens["access_token"]))
    assert info.status_code == 200 and info.json()["sub"] == admin["user_id"]
    assert client.get(f"/sso/{tenant_info['slug']}/userinfo").status_code == 401