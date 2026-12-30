import logging

from app.log_redaction import install_log_redaction

logging.basicConfig(level=logging.INFO)
# Redact credentials from every log record, installed before the app modules
# below are imported so import-time logging is covered too.
install_log_redaction()
# httpx logs every request URL at INFO. Token exchange/refresh calls still
# carry tokens in the query string (Meta's grant endpoints require it), so
# keep these loggers at WARNING; redaction above is the backstop.
for _noisy_logger in ("httpx", "httpcore"):
    logging.getLogger(_noisy_logger).setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import hmac
import asyncio
from app.config import sandbox_active, settings, validate_startup_config
from app.database import connect_db, disconnect_db, get_db
from app.routes import webhook, auth, automation, dashboard, plans, admin, contacts, billing, sandbox, whatsapp
from app.routes.billing import billing_pending_expiry_background_loop
from app.services.dm_delivery import dm_retry_background_loop
from app.services.token_refresh import token_refresh_background_loop
from app.security import get_cookie, limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
SAFE_HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
# CSRF (double-submit token + Origin) applies only to cookie-authenticated
# state-changing requests. Signature-verified webhooks carry no session
# cookie and must never be blocked by a stray cookie in the caller's jar;
# Bearer-token API clients are likewise exempt (a cross-site form cannot
# set an Authorization header). Logout stays exempt so a stale CSRF
# cookie can never trap a user in a session.
CSRF_EXEMPT_PATHS = {
    "/auth/logout",
    "/admin/logout",
    "/admin/auth/logout",
    "/auth/data-deletion-callback",
    "/auth/meta/data-deletion",
    "/auth/deauthorize",
    "/auth/meta/deauthorize",
    "/billing/razorpay-webhook",
    "/whatsapp/webhook",
}
CSRF_EXEMPT_PREFIXES = ("/webhook/",)
PRE_AUTH_USER_PATHS = {
    "/auth/login",
    "/auth/register",
    "/auth/verify-email",
    "/auth/resend-otp",
    "/auth/google/callback",
    "/auth/forgot-password/request",
    "/auth/forgot-password/reset",
    # Sandbox test login is pre-auth like /auth/login; the endpoint
    # itself 404s unless sandbox mode is active.
    "/sandbox/test-login",
}
PRE_AUTH_ADMIN_PATHS = {
    "/admin/login",
    "/admin/auth/login",
    "/admin/auth/forgot-password/request",
    "/admin/auth/forgot-password/reset",
}

@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_startup_config()
    await connect_db()
    logger.info("✅ PinGuru backend started — MongoDB connected")
    refresh_task = asyncio.create_task(token_refresh_background_loop())
    # Retries rate-limited (429/613) and hourly-capped DMs from
    # dm_retry_queue; jobs are claimed atomically, so running this in
    # every instance is safe.
    dm_retry_task = asyncio.create_task(dm_retry_background_loop())
    # Expires/promotes pending Razorpay upgrades after 60 minutes
    # (Razorpay-checked), so a missed webhook cannot double-bill or
    # strand a paid upgrade. Idempotent across instances.
    billing_expiry_task = asyncio.create_task(billing_pending_expiry_background_loop())
    try:
        yield
    finally:
        for task in (refresh_task, dm_retry_task, billing_expiry_task):
            task.cancel()
        for task in (refresh_task, dm_retry_task, billing_expiry_task):
            try:
                await task
            except asyncio.CancelledError:
                pass
        await disconnect_db()
        logger.info("🛑 PinGuru backend shutting down")

app = FastAPI(
    title="PinGuru API",
    description="Instagram DM Automation SaaS Backend",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if (settings.ENVIRONMENT.lower() == "development" or sandbox_active()) else None,
    redoc_url="/redoc" if (settings.ENVIRONMENT.lower() == "development" or sandbox_active()) else None,
    openapi_url="/openapi.json" if (settings.ENVIRONMENT.lower() == "development" or sandbox_active()) else None,
)

app.state.limiter = limiter


@app.exception_handler(Exception)
async def unhandled_exception_handler(request, exc):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request, exc):
    return JSONResponse(status_code=429, content={"detail": "Too many requests, slow down"})


@app.middleware("http")
async def add_security_headers(request, call_next):
    # Mode-aware names: __Host-pg_token in production/staging once
    # LEGACY_SHARED_COOKIES is off, plain pg_token otherwise.
    has_user_cookie = bool(get_cookie(request, "pg_token"))
    has_admin_cookie = bool(get_cookie(request, "pg_admin_token"))
    path = request.url.path
    is_pre_auth_user_route = path in PRE_AUTH_USER_PATHS
    is_pre_auth_admin_route = path in PRE_AUTH_ADMIN_PATHS
    is_csrf_exempt = path in CSRF_EXEMPT_PATHS or path.startswith(CSRF_EXEMPT_PREFIXES)
    auth_header = (request.headers.get("authorization") or "").strip()
    has_bearer_token = auth_header.lower().startswith("bearer ") and bool(
        auth_header[7:].strip()
    )
    # Cookie-auth only: no cookie, a Bearer header, a pre-auth route, or
    # a signature-verified webhook never needs a CSRF token. Only the
    # route-relevant cookie counts (admin cookie on /admin/*, user
    # cookie elsewhere), so holding the other session cannot turn a
    # plain 401 into a CSRF 403.
    has_relevant_cookie = has_admin_cookie if path.startswith("/admin") else has_user_cookie
    csrf_applies = (
        has_relevant_cookie
        and not has_bearer_token
        and not is_csrf_exempt
        and not is_pre_auth_user_route
        and not is_pre_auth_admin_route
    )

    if request.method.upper() not in SAFE_HTTP_METHODS:
        origin = (request.headers.get("origin") or "").rstrip("/")
        if origin:
            if is_pre_auth_admin_route:
                allowed_origin_values = {value.rstrip("/") for value in allowed_admin_origins}
            elif is_pre_auth_user_route:
                allowed_origin_values = {value.rstrip("/") for value in allowed_user_origins}
            elif csrf_applies:
                allowed_origin_values = {value.rstrip("/") for value in allowed_origins}
            else:
                allowed_origin_values = set()

            if allowed_origin_values and origin not in allowed_origin_values:
                return JSONResponse(status_code=403, content={"detail": "Invalid request origin"})

        if csrf_applies:
            csrf_header = request.headers.get("X-CSRF-Token") or ""
            # Choose by route, not cookie presence: a browser holding
            # both cookies must use the user CSRF cookie on user routes.
            csrf_cookie_name = "pg_admin_csrf" if path.startswith("/admin") else "pg_csrf"
            csrf_cookie = get_cookie(request, csrf_cookie_name) or ""
            if not csrf_header or not csrf_cookie or not hmac.compare_digest(csrf_header, csrf_cookie):
                return JSONResponse(status_code=403, content={"detail": "Invalid CSRF token"})

    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-site"
    if settings.ENVIRONMENT.lower() in {"production", "staging"}:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path in {"/docs", "/redoc", "/openapi.json"}:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "font-src 'self' data: https://cdn.jsdelivr.net; "
            "connect-src 'self'"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response

environment = settings.ENVIRONMENT.lower()
if environment in {"production", "staging"} and not settings.FRONTEND_URL:
    raise RuntimeError(f"FRONTEND_URL must be set in {environment}")

if environment in {"production", "staging"} and settings.FRONTEND_URL:
    frontend_origin = settings.FRONTEND_URL.strip()
    frontend_host = (frontend_origin.split("//", 1)[1] if "//" in frontend_origin else frontend_origin).split("/", 1)[0].strip()
    frontend_scheme = "https://" if frontend_origin.startswith("https://") else "http://"
    frontend_non_www = frontend_host[4:] if frontend_host.startswith("www.") else frontend_host
    frontend_www = frontend_host if frontend_host.startswith("www.") else f"www.{frontend_host}"

    configured_admin_origins = [
        origin.strip()
        for origin in settings.ADMIN_FRONTEND_URLS.split(",")
        if origin.strip()
    ]
    derived_admin_origins = {
        f"{frontend_scheme}admin.{frontend_non_www}",
        f"{frontend_scheme}admin.{frontend_www}",
    }
    allowed_user_origins = list({
        f"{frontend_scheme}{frontend_non_www}",
        f"{frontend_scheme}{frontend_www}",
    })
    allowed_admin_origins = list({
        *derived_admin_origins,
        *configured_admin_origins,
    })
    allowed_origins = list({
        *allowed_user_origins,
        *allowed_admin_origins,
    })
else:
    allowed_origins = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    allowed_user_origins = list(allowed_origins)
    allowed_admin_origins = list(allowed_origins)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(SlowAPIMiddleware)

app.include_router(webhook.router,    prefix="/webhook",    tags=["Webhook"])
app.include_router(auth.router,       prefix="/auth",       tags=["Auth"])
app.include_router(automation.router, prefix="/automation", tags=["Automation"])
app.include_router(dashboard.router,  prefix="/dashboard",  tags=["Dashboard"])
app.include_router(plans.router,      prefix="/plans",      tags=["Plans"])
app.include_router(billing.router,    prefix="/billing",    tags=["Billing"])
app.include_router(admin.router,      prefix="/admin",      tags=["Admin"])
app.include_router(contacts.router,   prefix="/contacts",   tags=["Contacts"])
app.include_router(sandbox.router,    prefix="/sandbox",    tags=["Sandbox"])
app.include_router(whatsapp.router,   prefix="/whatsapp",   tags=["WhatsApp"])

@app.get("/")
async def root():
    return {"status": "PinGuru is live 🚀", "version": "1.0.0"}

@app.get("/health")
async def health():
    """Liveness + dependency check.

    Always returns HTTP 200 so the DigitalOcean health check does not
    restart-loop the service during a transient database outage; the
    body reports "degraded" when MongoDB does not answer a fast ping,
    so monitoring can alert on real readiness instead of a blind "ok".
    """
    db = get_db()
    if db is None:
        return {"status": "degraded", "database": "not_connected"}
    try:
        await asyncio.wait_for(db.command("ping"), timeout=2.0)
    except Exception:
        logger.warning("Health check: MongoDB ping failed", exc_info=True)
        return {"status": "degraded", "database": "unreachable"}
    return {"status": "ok", "database": "ok"}
