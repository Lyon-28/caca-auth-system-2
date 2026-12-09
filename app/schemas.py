import re
from datetime import datetime

from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.models import User, UserIdentity


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict | None = None,
        headers: dict | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}
        self.headers = headers or {}


def error_body(code: str, message: str, details: dict | None = None, request_id: str | None = None) -> dict:
    return {
        "success": False,
        "error": {
            "code": code,
            "message": message,
            "details": details or {},
            "request_id": request_id,
        },
    }


def ok(request, data=None, meta: dict | None = None, status_code: int = 200, headers: dict | None = None):
    merged_meta = {"request_id": getattr(request.state, "request_id", None)}
    merged_meta.update(meta or {})
    body = {"success": True, "data": data if data is not None else {}, "meta": merged_meta}
    return JSONResponse(status_code=status_code, content=jsonable_encoder(body), headers=headers)


def normalize_email(value: str) -> str:
    return value.strip().lower()


def check_password_strength(password: str) -> list[str]:
    issues = []
    if len(password) < 8:
        issues.append("must be at least 8 characters")
    if not re.search(r"[a-z]", password):
        issues.append("must contain a lowercase letter")
    if not re.search(r"[A-Z]", password):
        issues.append("must contain an uppercase letter")
    if not re.search(r"[0-9]", password):
        issues.append("must contain a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        issues.append("must contain a symbol")
    return issues


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)
    name: str | None = Field(default=None, max_length=100)

    @field_validator("email", mode="after")
    @classmethod
    def lower_email(cls, value: str) -> str:
        return normalize_email(value)

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        issues = check_password_strength(value)
        if issues:
            raise ValueError("password " + ", ".join(issues))
        return value

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email", mode="after")
    @classmethod
    def lower_email(cls, value: str) -> str:
        return normalize_email(value)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str | None
    role: str
    is_anonymous: bool
    email: str | None
    email_verified: bool
    locale: str
    timezone: str
    avatar_url: str | None
    mfa_enabled: bool
    created_at: datetime
    last_login_at: datetime | None


class SessionOut(BaseModel):
    id: str
    device_name: str | None
    ip: str | None
    location: str | None
    user_agent: str | None
    auth_method: str
    created_at: datetime
    last_active_at: datetime
    expires_at: datetime
    current: bool


def build_user_out(db: DbSession, user: User) -> UserOut:
    identity = db.scalar(
        select(UserIdentity)
        .where(UserIdentity.user_id == user.id, UserIdentity.type == "email")
        .order_by(UserIdentity.is_primary.desc(), UserIdentity.created_at.asc())
        .limit(1)
    )
    return UserOut(
        id=user.id,
        name=user.name,
        role=user.role,
        is_anonymous=user.is_anonymous,
        email=identity.value if identity else None,
        email_verified=bool(identity and identity.verified_at),
        locale=user.locale,
        timezone=user.timezone,
        avatar_url=user.avatar_url,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )