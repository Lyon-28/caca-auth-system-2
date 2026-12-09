from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    app_name: str = "Caca Auth API"
    app_version: str = "1.0.0"
    app_base_url: str = ""
    mode: Literal["single", "saas"] = "single"
    log_level: str = "INFO"
    port: int = 7860

    jwt_secret: str
    otp_secret: str
    jwt_issuer: str = "caca-auth"

    database_url: str = "sqlite:///./caca.db"
    redis_url: str = ""
    redis_rest_token: str = ""
    auto_migrate: bool = True

    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 30
    session_max_days: int = 90

    default_tenant_name: str = "Caca"
    default_tenant_slug: str = "default"

    trust_proxy_headers: bool = False
    trusted_proxy_hops: int = 1
    cors_origins: str = "*"

    maintenance_mode: bool = False
    maintenance_retry_after: int = 600
    maintenance_allow_ips: str = ""

    lockout_max_attempts: int = 5
    lockout_warn_at: int = 3
    lockout_minutes: int = 30

    rate_login_ip: str = "20/60"
    rate_login_identifier: str = "10/900"
    rate_register_ip: str = "10/3600"
    rate_refresh_ip: str = "60/60"
    rate_general: str = "120/60"
    rate_user: str = "300/60"
    rate_sensitive: str = "10/900"
    rate_upload: str = "20/3600"
    rate_export: str = "3/3600"
    rate_admin_login: str = "5/900"

    otp_provider_order: str = "meta,sidecar,neonize,gateway,sms,email"
    otp_daily_limit_per_phone: int = 5
    otp_daily_limit_per_ip: int = 20
    verify_failures_daily_limit: int = 10
    otp_ttl_seconds: int = 300
    otp_resend_seconds: int = 60
    otp_max_attempts_per_code: int = 5
    magic_link_ttl_seconds: int = 900
    email_verify_ttl_seconds: int = 86400
    password_reset_ttl_seconds: int = 3600
    ui_otp_fallback_enabled: str = ""
    rate_ui_fallback_ip: str = "3/3600"

    mfa_challenge_ttl_seconds: int = 300
    mfa_max_attempts: int = 5
    mfa_backup_codes: int = 10
    account_grace_days: int = 30
    identity_release_days: int = 7
    identity_change_ttl_seconds: int = 900
    upload_max_bytes: int = 5242880
    avatar_max_side: int = 512
    user_file_limit: int = 20
    terms_cache_seconds: int = 60

    admin_email: str = ""
    admin_password: str = ""
    admin_token_ttl_minutes: int = 60
    admin_alert_email: str = ""

    scheduler_enabled: bool = True
    webhook_max_attempts: int = 5
    webhook_timeout_seconds: int = 8
    anonymous_retention_days: int = 30
    audit_retention_days: int = 90
    delivery_retention_days: int = 30
    ip_auto_block_threshold: int = 100
    ip_auto_block_minutes: int = 60
    apikey_rotation_grace_hours: int = 24
    slow_query_ms: int = 500

    siem_provider: str = ""
    siem_api_key: str = ""
    siem_dataset: str = "caca-auth"
    siem_url: str = ""
    siem_site: str = "datadoghq.com"

    wa_sidecar_url: str = ""
    wa_sidecar_token: str = ""

    @model_validator(mode="after")
    def check_secrets(self):
        if len(self.jwt_secret) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        if len(self.otp_secret) < 16:
            raise ValueError("OTP_SECRET must be at least 16 characters")
        if self.jwt_secret == self.otp_secret:
            raise ValueError("JWT_SECRET and OTP_SECRET must be different")
        if self.admin_password and not self.admin_password.startswith("$2") and len(self.admin_password) < 10:
            raise ValueError("ADMIN_PASSWORD must be at least 10 characters")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()] or ["*"]

    @property
    def maintenance_ip_list(self) -> list[str]:
        return [item.strip() for item in self.maintenance_allow_ips.split(",") if item.strip()]

    def ui_fallback_default(self) -> bool:
        raw = self.ui_otp_fallback_enabled.strip().lower()
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
        return self.mode == "single"


settings = Settings()