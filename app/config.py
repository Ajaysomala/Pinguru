import logging

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path

logger = logging.getLogger(__name__)

# Canonical environment names. Anything else is treated as production by
# startup validation (fail closed) and can never enable sandbox features.
KNOWN_ENVIRONMENTS = {"development", "staging", "production", "test"}
# Environments where sandbox/test backdoors may exist at all. Production
# is deliberately absent: ENVIRONMENT=production + SANDBOX_MODE=true is a
# startup error, not a silently-ignored flag (see validate_startup_config).
SANDBOX_ENVIRONMENTS = {"development", "staging", "test"}
# Database names reserved for production data. Sandbox mode refuses to
# boot against them so test payments can never grant entitlements in
# production data even if staging is mis-pointed at the prod database.
PRODUCTION_DB_NAMES = {"pinguru", "pinguru_prod", "pinguru_production", "production"}


def normalize_environment(value: object) -> str:
    return str(value or "production").strip().lower()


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
    # Send Instagram tokens as "Authorization: Bearer" (default) so they never
    # appear in request URLs. Set false to fall back to the access_token
    # query/body parameter if Graph rejects the header (rollback switch).
    IG_TOKEN_IN_HEADER: bool = True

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
    # Where admin alert emails go (defaults to ADMIN_EMAIL). Optional:
    # alerts are always stored in admin_alerts; email is best-effort and
    # never required at startup.
    ADMIN_ALERT_EMAIL: str = ""
    ADMIN_PASSWORD_HASH: str = ""
    ADMIN_RECOVERY_EMAIL: str = ""
    GOOGLE_CLIENT_ID: str = ""
    DEFAULT_OAUTH_PASSWORD: str = ""
    RESEND_API_KEY: str = ""
    SMTP_EMAIL: str = ""
    SMTP_APP_PASSWORD: str = ""
    OTP_FROM_EMAIL: str = ""
    # development | staging | production | test (see docs/ENVIRONMENTS.md)
    ENVIRONMENT: str = "production"
    # Sandbox/testing backdoors (test login OTP, mock card payments,
    # webhook simulators). Honored ONLY when ENVIRONMENT is development,
    # staging, or test; production refuses to boot with this set.
    SANDBOX_MODE: bool = False
    DISABLE_WEBHOOK_SIGNATURE: bool = False
    # Legacy switch: only trust X-Forwarded-For when a known proxy sets
    # it. Default off: a spoofable header must not key login lockouts.
    # Kept for backward compatibility — true is now treated as
    # CLIENT_IP_HEADER=x-forwarded-for with right-read parsing (see
    # app/security.py). Prefer CLIENT_IP_HEADER for new setups.
    TRUST_PROXY_HEADERS: bool = False
    # Real client IP behind a proxy. Leave empty to use the direct peer.
    # Set to "cf-connecting-ip", "x-real-ip" or "x-forwarded-for" ONLY
    # when that header is set/overwritten by a proxy you control
    # (FastAPI Cloud verification steps: docs/CSRF_TRUSTED_IP_ROLLOUT.md).
    CLIENT_IP_HEADER: str = ""
    # Comma-separated IPs/CIDRs of proxies allowed to set
    # CLIENT_IP_HEADER. Empty = trust the header from any peer (only
    # safe when the origin is reachable solely through that proxy).
    TRUSTED_PROXY_IPS: str = ""
    # For x-forwarded-for: number of trusted proxies that append to the
    # header; the client IP is read that many entries from the right.
    TRUSTED_PROXY_COUNT: int = 1
    # Rate-limit store. "memory://" is per-process; use a mongodb:// or
    # redis:// URI when running more than one worker/instance so limits
    # are shared. Changing it requires a restart.
    RATE_LIMIT_STORAGE_URI: str = "memory://"
    # Cookie transition switch. True (safe default) keeps the old
    # shared parent-domain cookies (pg_token/pg_csrf on .pinguru.me) so
    # deploying this backend cannot break a frontend that still reads
    # the CSRF cookie. Once the frontend that fetches /auth/csrf and
    # sends X-CSRF-Token is live everywhere, set false to switch to
    # __Host- host-only cookies (one-time sign-out for everyone).
    # Rollout order: docs/CSRF_TRUSTED_IP_ROLLOUT.md.
    LEGACY_SHARED_COOKIES: bool = True

    @field_validator("ENVIRONMENT", mode="before")
    @classmethod
    def _normalize_environment(cls, value):
        # Normalize once so " Production " cannot silently disable
        # production-only protections keyed off exact string matches.
        return str(value or "production").strip().lower()

    # WhatsApp handoff (optional). When the access token / phone number ID
    # are unset, WhatsApp features degrade gracefully to wa.me deep links.
    # These must never become required at startup.
    WHATSAPP_ACCESS_TOKEN: str = ""
    WHATSAPP_PHONE_NUMBER_ID: str = ""
    WHATSAPP_WEBHOOK_VERIFY_TOKEN: str = ""
    WHATSAPP_API_VERSION: str = "v22.0"
    # The Cloud API credentials above belong to ONE shared business number.
    # Sending from it means every customer's leads receive messages from
    # that single number. Cloud API sending therefore stays OFF (wa.me
    # handoff links only) unless this is explicitly set to true. Keep it
    # false — and WHATSAPP_* empty — in production until per-user WhatsApp
    # numbers exist.
    WHATSAPP_SHARED_NUMBER_ACK: bool = False


settings = Settings()  # pyright: ignore[reportCallIssue]


def sandbox_active(cfg: Settings | None = None) -> bool:
    """True only when sandbox backdoors are allowed to exist.

    Both conditions are required: a non-production environment AND
    SANDBOX_MODE=true. Every test-login, mock-payment, and simulator
    code path must check this (directly or via require_sandbox) so no
    single mis-set flag can enable a backdoor in production.
    """
    target = cfg or settings
    env = normalize_environment(getattr(target, "ENVIRONMENT", "production"))
    return env in SANDBOX_ENVIRONMENTS and bool(getattr(target, "SANDBOX_MODE", False))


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
    env = normalize_environment(getattr(cfg, "ENVIRONMENT", "production"))
    sandbox_requested = bool(getattr(cfg, "SANDBOX_MODE", False))

    # Fail closed on sandbox flags: test backdoors must never exist in
    # production, and a mis-set flag must be loud (refuse to boot)
    # rather than silently ignored or silently honored.
    if sandbox_requested and env not in SANDBOX_ENVIRONMENTS:
        raise RuntimeError(
            "Startup validation failed: SANDBOX_MODE=true is only allowed when "
            "ENVIRONMENT is development, staging, or test; refusing to boot "
            f"with ENVIRONMENT={env!r}"
        )
    if sandbox_requested:
        db_name = str(getattr(cfg, "DB_NAME", "") or "").strip().lower()
        if db_name in PRODUCTION_DB_NAMES:
            raise RuntimeError(
                "Startup validation failed: SANDBOX_MODE=true refuses to run "
                f"against production database name {db_name!r}; use a separate "
                "staging/dev database (see docs/ENVIRONMENTS.md)"
            )
        razorpay_key = str(getattr(cfg, "RAZORPAY_KEY_ID", "") or "").strip()
        if razorpay_key.startswith("rzp_live_"):
            raise RuntimeError(
                "Startup validation failed: SANDBOX_MODE=true must never use "
                "Razorpay live keys (rzp_live_*); use test keys (rzp_test_*) "
                "or leave Razorpay unconfigured for the mock provider"
            )
    if env == "production":
        razorpay_key = str(getattr(cfg, "RAZORPAY_KEY_ID", "") or "").strip()
        if razorpay_key.startswith("rzp_test_"):
            logger.warning(
                "RAZORPAY_KEY_ID is a test key (rzp_test_*) in production; "
                "real payments will not settle"
            )
    if env == "staging" and str(getattr(cfg, "RAZORPAY_KEY_ID", "") or "").strip().startswith("rzp_live_"):
        logger.warning(
            "Staging is configured with Razorpay live keys; staging should "
            "use rzp_test_* keys (see docs/ENVIRONMENTS.md)"
        )

    # Trusted client-IP config: a typo here silently changes who the
    # rate limiter / login lockout thinks the client is, so validate it
    # loudly at boot in every environment.
    import ipaddress
    import re as _re

    client_ip_header = str(getattr(cfg, "CLIENT_IP_HEADER", "") or "").strip().lower()
    if client_ip_header and not _re.fullmatch(r"[a-z0-9-]+", client_ip_header):
        raise RuntimeError(
            "Startup validation failed: CLIENT_IP_HEADER must be a plain "
            f"header name like 'x-forwarded-for', got {client_ip_header!r}"
        )
    for raw in str(getattr(cfg, "TRUSTED_PROXY_IPS", "") or "").split(","):
        value = raw.strip()
        if not value:
            continue
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise RuntimeError(
                "Startup validation failed: TRUSTED_PROXY_IPS entry "
                f"{value!r} is not a valid IP or CIDR"
            )
    try:
        trusted_proxy_count = int(getattr(cfg, "TRUSTED_PROXY_COUNT", 1) or 1)
    except (TypeError, ValueError):
        trusted_proxy_count = 0
    if not (1 <= trusted_proxy_count <= 10):
        raise RuntimeError(
            "Startup validation failed: TRUSTED_PROXY_COUNT must be between 1 and 10"
        )
    if env in ("production", "staging") and bool(
        getattr(cfg, "LEGACY_SHARED_COOKIES", True)
    ):
        logger.warning(
            "LEGACY_SHARED_COOKIES is on: session cookies use the shared "
            "parent domain. Turn it off once the X-CSRF-Token frontend is "
            "live everywhere (docs/CSRF_TRUSTED_IP_ROLLOUT.md)"
        )

    # Fail closed: anything that is not explicitly development/test is
    # treated as production, so a typo like ENVIRONMENT=prod cannot
    # silently disable startup secret validation. Staging intentionally
    # gets the same strict validation as production.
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


