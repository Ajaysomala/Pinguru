from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(Path(__file__).parent.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    MONGODB_URI: str
    DB_NAME: str = "pinguru"
    META_APP_ID: str
    META_APP_SECRET: str
    IG_APP_ID: str = ""
    IG_APP_SECRET: str = ""
    META_WEBHOOK_VERIFY_TOKEN: str
    INSTAGRAM_GRAPH_API_VERSION: str = "v22.0"

    # Razorpay
    RAZORPAY_KEY_ID: str = ""
    RAZORPAY_KEY_SECRET: str = ""
    RAZORPAY_PLAN_STARTER: str = ""   # plan_xxx from Razorpay dashboard
    RAZORPAY_PLAN_PRO: str = ""       # plan_xxx from Razorpay dashboard
    RAZORPAY_PLAN_STARTER_MONTHLY: str = ""
    RAZORPAY_PLAN_STARTER_QUARTERLY: str = ""
    RAZORPAY_PLAN_STARTER_YEARLY: str = ""
    RAZORPAY_PLAN_PRO_MONTHLY: str = ""
    RAZORPAY_PLAN_PRO_QUARTERLY: str = ""
    RAZORPAY_PLAN_PRO_YEARLY: str = ""
    RAZORPAY_WEBHOOK_SECRET: str = ""
    RAZORPAY_SUBSCRIPTION_TOTAL_COUNT: int = 120

    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 10080
    BASE_URL: str = "https://api.pinguru.me"
    FRONTEND_URL: str = ""
    INSTAGRAM_REDIRECT_URI: str = ""
    ADMIN_FRONTEND_URLS: str = ""
    ENCRYPTION_KEY: str
    admin_api_key: str = ""
    ADMIN_EMAIL: str = ""
    ADMIN_PASSWORD_HASH: str = ""
    ADMIN_RECOVERY_EMAIL: str = ""
    GOOGLE_CLIENT_ID: str = ""
    DEFAULT_OAUTH_PASSWORD: str = ""
    RESEND_API_KEY: str = ""
    SMTP_EMAIL: str = ""
    SMTP_APP_PASSWORD: str = ""
    OTP_FROM_EMAIL: str = ""
    ENVIRONMENT: str = "production"
    DISABLE_WEBHOOK_SIGNATURE: bool = False
    # Only trust X-Forwarded-For when a known proxy sets it. Default off:
    # a spoofable header must not key login lockouts.
    TRUST_PROXY_HEADERS: bool = False

    @field_validator("ENVIRONMENT", mode="before")
    @classmethod
    def _normalize_environment(cls, value):
        # Normalize once so " Production " cannot silently disable
        # production-only protections keyed off exact string matches.
        return str(value or "production").strip().lower()


settings = Settings()  # pyright: ignore[reportCallIssue]


def validate_startup_config(target_settings: Settings | None = None) -> None:
    """Validate critical environment secrets and keys at startup.

    Refuses to boot in production if:
    - JWT_SECRET must be at least 32 characters long
    - ENCRYPTION_KEY must be a valid 32-byte urlsafe base64-encoded Fernet key
    - META_APP_SECRET must be non-empty
    - RAZORPAY_WEBHOOK_SECRET must be non-empty
    - DISABLE_WEBHOOK_SIGNATURE must be false (signature checks are
      never optional in production; fail at boot, not per-request)
    """
    cfg = target_settings or settings
    env = str(getattr(cfg, "ENVIRONMENT", "production") or "production").strip().lower()

    # Fail closed: anything that is not explicitly development/test is
    # treated as production, so a typo like ENVIRONMENT=prod cannot
    # silently disable startup secret validation.
    if env not in ("development", "test"):
        from cryptography.fernet import Fernet

        jwt_sec = str(getattr(cfg, "JWT_SECRET", "") or "").strip()
        if len(jwt_sec) < 32:
            raise RuntimeError("Startup validation failed: JWT_SECRET must be at least 32 characters long in production")

        enc_key = getattr(cfg, "ENCRYPTION_KEY", "") or ""
        if isinstance(enc_key, str):
            enc_key = enc_key.strip().encode("utf-8")
        try:
            Fernet(enc_key)
        except Exception as e:
            raise RuntimeError(f"Startup validation failed: ENCRYPTION_KEY must be a valid Fernet key in production: {e}")

        meta_sec = str(getattr(cfg, "META_APP_SECRET", "") or "").strip()
        if not meta_sec:
            raise RuntimeError("Startup validation failed: META_APP_SECRET must not be empty in production")

        rp_webhook_sec = str(getattr(cfg, "RAZORPAY_WEBHOOK_SECRET", "") or "").strip()
        if not rp_webhook_sec:
            raise RuntimeError("Startup validation failed: RAZORPAY_WEBHOOK_SECRET must not be empty in production")

        for field_name in ("META_APP_SECRET", "RAZORPAY_WEBHOOK_SECRET", "JWT_SECRET"):
            field_value = str(getattr(cfg, field_name, "") or "").strip()
            if field_value.upper().startswith("YOUR_"):
                raise RuntimeError(
                    f"Startup validation failed: {field_name} is still a template placeholder"
                )

        if str(getattr(cfg, "JWT_ALGORITHM", "HS256") or "HS256") != "HS256":
            raise RuntimeError("Startup validation failed: JWT_ALGORITHM must be HS256")
        try:
            expire_minutes = int(getattr(cfg, "JWT_EXPIRE_MINUTES", 10080) or 0)
        except (TypeError, ValueError):
            expire_minutes = 0
        if not (5 <= expire_minutes <= 43200):
            raise RuntimeError(
                "Startup validation failed: JWT_EXPIRE_MINUTES must be between 5 and 43200"
            )
        frontend_url = str(getattr(cfg, "FRONTEND_URL", "") or "").strip()
        if frontend_url and not frontend_url.startswith("https://"):
            raise RuntimeError("Startup validation failed: FRONTEND_URL must use https in production")
        if str(getattr(cfg, "ADMIN_EMAIL", "") or "").strip() and not str(
            getattr(cfg, "ADMIN_RECOVERY_EMAIL", "") or ""
        ).strip():
            raise RuntimeError(
                "Startup validation failed: ADMIN_RECOVERY_EMAIL must be set when ADMIN_EMAIL is set"
            )
        admin_api_key = str(getattr(cfg, "admin_api_key", "") or "")
        if admin_api_key and len(admin_api_key) < 32:
            raise RuntimeError(
                "Startup validation failed: ADMIN_API_KEY must be at least 32 characters"
            )

        if bool(getattr(cfg, "DISABLE_WEBHOOK_SIGNATURE", False)):
            raise RuntimeError(
                "Startup validation failed: DISABLE_WEBHOOK_SIGNATURE must be false in production"
            )


