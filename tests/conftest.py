import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK = Path(tempfile.mkdtemp(prefix="caca-tests-"))

TEST_ENV = {
    "APP_ENV": "test",
    "MODE": "single",
    "LOG_LEVEL": "WARNING",
    "APP_BASE_URL": "http://testserver",
    "JWT_SECRET": "test-jwt-secret-0123456789-abcdefghijklmnop",
    "OTP_SECRET": "test-otp-secret-zyxwvutsrqponmlk",
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL") or "sqlite:///" + (WORK / "test.db").as_posix(),
    "REDIS_URL": os.environ.get("TEST_REDIS_URL", ""),
    "REDIS_REST_TOKEN": "",
    "AUTO_MIGRATE": "true",
    "SCHEDULER_ENABLED": "false",
    "MAINTENANCE_MODE": "false",
    "TRUST_PROXY_HEADERS": "false",
    "LOCAL_STORAGE_DIR": (WORK / "uploads").as_posix(),
    "ADMIN_EMAIL": "owner@example.com",
    "ADMIN_PASSWORD": "Owner#Passw0rd-2026",
    "RATE_LOGIN_IP": "100000/60",
    "RATE_LOGIN_IDENTIFIER": "100000/900",
    "RATE_REGISTER_IP": "100000/3600",
    "RATE_REFRESH_IP": "100000/60",
    "RATE_GENERAL": "100000/60",
    "RATE_USER": "100000/60",
    "RATE_SENSITIVE": "1000/900",
    "RATE_UPLOAD": "1000/3600",
    "RATE_EXPORT": "1000/3600",
    "RATE_ADMIN_LOGIN": "1000/900",
    "RATE_UI_FALLBACK_IP": "100000/3600",
    "OTP_DAILY_LIMIT_PER_IP": "100000",
}

PROVIDER_KEYS = [
    "POSTMARK_API_KEY",
    "RESEND_API_KEY",
    "BREVO_API_KEY",
    "MAILJET_API_KEY",
    "GMAIL_SMTP_USER",
    "GMAIL_CLIENT_ID",
    "MAILGUN_API_KEY",
    "SENDGRID_API_KEY",
    "FIREBASE_PROJECT_ID",
    "SUPABASE_URL",
    "NTFY_URL",
    "GOTIFY_URL",
    "APPRISE_URL",
    "ZENZIVA_USERKEY",
    "TWILIO_ACCOUNT_SID",
    "VONAGE_API_KEY",
    "TERMII_API_KEY",
    "FONNTE_TOKEN",
    "WABLAS_TOKEN",
    "MESSAGEBIRD_API_KEY",
    "TEXTBEE_API_KEY",
    "TELEGRAM_BOT_TOKEN",
    "META_WA_TOKEN",
    "NEONIZE_URL",
    "WA_SIDECAR_URL",
    "WA_SIDECAR_TOKEN",
    "R2_ACCOUNT_ID",
    "AWS_ACCESS_KEY_ID",
    "SUPABASE_SERVICE_KEY",
    "IMAGEKIT_PRIVATE_KEY",
    "IMGBB_API_KEY",
    "GITHUB_STORAGE_TOKEN",
    "CAPTCHA_SECRET",
    "SIEM_PROVIDER",
    "SIEM_API_KEY",
]

os.environ.update(TEST_ENV)
for provider_key in PROVIDER_KEYS:
    os.environ[provider_key] = ""


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def tenant_info(client):
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import Tenant

    with SessionLocal() as session:
        tenant = session.scalar(select(Tenant).where(Tenant.slug == "default"))
        return {"id": tenant.id, "client_id": tenant.client_id, "slug": tenant.slug}


@pytest.fixture()
def db():
    from app.db import SessionLocal, engine
    from app.models import Base

    Base.metadata.create_all(engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.rollback()
        session.close()