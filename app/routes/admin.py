from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import JSONResponse
from passlib.context import CryptContext
from passlib.exc import UnknownHashError
from pydantic import BaseModel, EmailStr
from bson import ObjectId
from bson.errors import InvalidId
import jwt
import secrets
from urllib.parse import urlparse

from app.config import settings
from app.database import get_db
from app.security import limiter
from app.services.instagram import InstagramService
from app.services.email import send_otp_email

router = APIRouter()
admin_bearer = HTTPBearer(auto_error=False)
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
logger = logging.getLogger(__name__)


class AdminLoginRequest(BaseModel):
    email: EmailStr
    password: str


class AdminForgotPasswordRequest(BaseModel):
    email: EmailStr


class AdminResetPasswordRequest(BaseModel):
    email: EmailStr
    otp: str
    new_password: str


class AdminActionPayload(BaseModel):
    reason: str | None = None
    note: str | None = None


_DUMMY_ADMIN_HASH = "$2b$12$e80yVjJ8.VbI8hN8PuhN0.0XU6E.C1L.7lY0w/aR7s2wR1m6B8y1."


def _create_admin_token(email: str, session_version: int = 0) -> str:
    now = datetime.now(timezone.utc)
    expire = now + timedelta(hours=1)
    payload = {
        "sub": email,
        "exp": expire,
        "iat": int(now.timestamp()),
        "jti": secrets.token_hex(16),
        "type": "admin",
        "typ": "session",
        "sv": int(session_version),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)



def _create_admin_password_reset_token(email: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=20)
    payload = {"sub": email, "exp": expire, "type": "admin_password_reset"}
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def _generate_admin_reset_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000:06d}"


def _hash_admin_reset_otp(otp: str) -> str:
    return hmac.new(
        settings.JWT_SECRET.encode("utf-8"), otp.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _admin_display_name(email: str) -> str:
    local_part = email.split("@", 1)[0] if "@" in email else email
    return local_part.replace(".", " ").replace("_", " ").title() or "Admin"


async def _get_effective_admin_password_hash(db) -> str:
    admin_config = getattr(db, "admin_config", None)
    if admin_config is not None:
        try:
            override = await admin_config.find_one({"_id": "admin_credentials"}, {"password_hash": 1})
            override_hash = str((override or {}).get("password_hash", "")).strip()
            if override_hash:
                return override_hash
        except Exception:
            pass
    return settings.ADMIN_PASSWORD_HASH.strip()


async def _write_admin_audit(db, admin_email: str, action: str, target: str):
    await db.admin_audit.insert_one(
        {
            "adminName": _admin_display_name(admin_email),
            "action": action,
            "target": target,
            "createdAt": datetime.now(timezone.utc),
        }
    )


def _to_iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return None


def _to_status(user: dict[str, Any]) -> str:
    if user.get("deleted_at"):
        return "deleted"
    if user.get("is_active") is False or user.get("admin_status") == "suspended":
        return "suspended"
    if user.get("is_flagged") is True:
        return "flagged"
    return "active"


def _to_admin_user(user: dict[str, Any]) -> dict[str, Any]:
    email = str(user.get("email") or "")
    first = str(user.get("first_name") or "").strip()
    last = str(user.get("last_name") or "").strip()
    display_name = (f"{first} {last}".strip() or email.split("@", 1)[0] or "User").strip()

    ig_username = str(user.get("instagram_username") or "").strip()
    if ig_username and not ig_username.startswith("@"):
        ig_username = f"@{ig_username}"

    return {
        "id": str(user.get("_id")),
        "name": display_name,
        "email": email,
        "plan": str(user.get("plan") or "free"),
        "status": _to_status(user),
        "instagramHandle": ig_username or None,
        "createdAt": _to_iso(user.get("created_at")) or datetime.now(timezone.utc).isoformat(),
        "lastSeenAt": _to_iso(user.get("last_seen_at")),
        "dmCount30d": _safe_int(user.get("dm_count_this_month")),
        "spamScore": _safe_int(user.get("spam_score")),
    }


def _safe_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _user_selector(user_id: str) -> dict[str, Any]:
    try:
        return {"_id": ObjectId(user_id)}
    except (InvalidId, TypeError):
        return {"_id": user_id}


def _shared_cookie_domain() -> str | None:
    if settings.ENVIRONMENT.lower() not in {"production", "staging"}:
        return None
    frontend_url = (settings.FRONTEND_URL or "").strip()
    if not frontend_url:
        return None
    host = (urlparse(frontend_url).hostname or "").strip().lower()
    if not host or host in {"localhost", "127.0.0.1"}:
        return None
    host_parts = host.split(".")
    if len(host_parts) < 2:
        return None
    return f".{'.'.join(host_parts[-2:])}"


def _cookie_cleanup_domains() -> list[str | None]:
    domains: set[str] = set()

    shared_domain = _shared_cookie_domain()
    if shared_domain:
        domains.add(shared_domain)
        domains.add(shared_domain.lstrip("."))

    for source in (settings.FRONTEND_URL, settings.BASE_URL):
        host = (urlparse(source or "").hostname or "").strip().lower()
        if not host or host in {"localhost", "127.0.0.1"}:
            continue
        domains.add(host)
        if host.startswith("www."):
            domains.add(host[4:])

    return [None, *sorted(domains)]


def _set_admin_cookie(response: Response, token: str) -> None:
    csrf_token = secrets.token_urlsafe(32)
    cookie_domain = _shared_cookie_domain()
    response.set_cookie(
        key="pg_admin_token",
        value=token,
        httponly=True,
        secure=settings.ENVIRONMENT.lower() in {"production", "staging"},
        samesite="lax",
        max_age=3600,
        path="/",
        domain=cookie_domain,
    )
    response.set_cookie(
        key="pg_admin_csrf",
        value=csrf_token,
        httponly=False,
        secure=settings.ENVIRONMENT.lower() in {"production", "staging"},
        samesite="lax",
        max_age=3600,
        path="/",
        domain=cookie_domain,
    )


def _clear_admin_cookie(response: Response) -> None:
    for domain in _cookie_cleanup_domains():
        response.delete_cookie(key="pg_admin_token", path="/", domain=domain)
        response.delete_cookie(key="pg_admin_csrf", path="/", domain=domain)


async def get_admin_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(admin_bearer),
    db=Depends(get_db),
):
    # Cookie-first (httpOnly) — XSS safe
    token = request.cookies.get("pg_admin_token")

    # Bearer fallback for backward compatibility
    if not token and credentials and credentials.credentials:
        token = credentials.credentials

    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")

    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    if payload.get("type") != "admin":
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    email = payload.get("sub")
    admin_email = settings.ADMIN_EMAIL.strip().lower()
    if not email or email.strip().lower() != admin_email:
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    admin_config = getattr(db, "admin_config", None)
    if admin_config is not None:
        doc = await admin_config.find_one({"_id": "admin_session"})
        expected_sv = _safe_int((doc or {}).get("admin_session_version", 0))
        try:
            token_sv = int(payload.get("sv") or 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=401, detail="Invalid admin credentials")
        if token_sv != expected_sv:
            raise HTTPException(status_code=401, detail="Session expired")

    return {"email": email}



@router.post("/login")
@limiter.limit("5/minute")
async def admin_login(request: Request, data: AdminLoginRequest, response: Response, db=Depends(get_db)):
    email = data.email.strip().lower()
    password = data.password
    admin_email = settings.ADMIN_EMAIL.strip().lower()
    admin_password_hash = await _get_effective_admin_password_hash(db)

    if not admin_email or not admin_password_hash:
        raise HTTPException(status_code=503, detail="Admin credentials are not configured")

    # Per-account lockout (the IP rate limit alone is bypassable by
    # rotating source IPs against this single high-value account).
    admin_config = getattr(db, "admin_config", None)
    lock_doc = None
    if admin_config is not None:
        lock_doc = await admin_config.find_one({"_id": "admin_login_lockout"})
    locked_until = _as_utc((lock_doc or {}).get("locked_until"))
    if locked_until and locked_until > datetime.now(timezone.utc):
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")

    if email != admin_email:
        pwd_ctx.verify(password or "dummy", _DUMMY_ADMIN_HASH)
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    try:
        password_valid = pwd_ctx.verify(password, admin_password_hash)
    except UnknownHashError:
        logger.error("ADMIN_PASSWORD_HASH is not a recognized hash format")
        raise HTTPException(status_code=503, detail="Admin credentials are misconfigured")

    if not password_valid:
        if admin_config is not None:
            failures = _safe_int((lock_doc or {}).get("failures")) + 1
            update = {"failures": failures}
            if failures >= 5:
                update["locked_until"] = datetime.now(timezone.utc) + timedelta(
                    minutes=min(5 * 2 ** (failures - 5), 240)
                )
            await admin_config.update_one(
                {"_id": "admin_login_lockout"}, {"$set": update}, upsert=True
            )
            try:
                await _write_admin_audit(db, email, "Failed admin login", "admin account")
            except Exception:
                pass
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    if admin_config is not None and lock_doc:
        await admin_config.update_one(
            {"_id": "admin_login_lockout"},
            {"$set": {"failures": 0, "locked_until": None}},
            upsert=True,
        )

    admin_config = getattr(db, "admin_config", None)
    admin_sv = 0
    if admin_config is not None:
        doc = await admin_config.find_one({"_id": "admin_session"})
        admin_sv = _safe_int((doc or {}).get("admin_session_version", 0))

    token = _create_admin_token(email, session_version=admin_sv)
    # Set httpOnly cookie — XSS safe, no localStorage exposure
    _set_admin_cookie(response, token)
    return {"ok": True}


@router.post("/auth/login")
@limiter.limit("5/minute")
async def admin_login_alias(request: Request, data: AdminLoginRequest, response: Response, db=Depends(get_db)):
    return await admin_login(request, data, response, db)


@router.post("/logout")
@router.post("/auth/logout")
async def admin_logout_alias(response: Response, admin=Depends(get_admin_user), db=Depends(get_db)):
    # Must be authenticated: this bumps the global admin session version,
    # so an unauthenticated caller could permanently DoS the admin.
    admin_config = getattr(db, "admin_config", None)
    if admin_config is not None:
        await admin_config.update_one(
            {"_id": "admin_session"},
            {"$inc": {"admin_session_version": 1}},
            upsert=True,
        )
    _clear_admin_cookie(response)
    return {"ok": True}



@router.get("/me")
async def admin_me(admin=Depends(get_admin_user)):
    email = str(admin.get("email") or settings.ADMIN_EMAIL).strip().lower()
    return {
        "id": "admin-1",
        "name": _admin_display_name(email),
        "email": email,
        "role": "owner",
    }


@router.post("/auth/forgot-password/request")
@limiter.limit("5/minute")
async def admin_forgot_password_request(request: Request, data: AdminForgotPasswordRequest, db=Depends(get_db)):
    try:
        admin_email = settings.ADMIN_EMAIL.strip().lower()
        if not admin_email:
            raise HTTPException(status_code=503, detail="Admin credentials are not configured")

        recovery_email = settings.ADMIN_RECOVERY_EMAIL.strip().lower()
        if not recovery_email:
            raise HTTPException(status_code=503, detail="Admin recovery email is not configured")

        if str(data.email).strip().lower() == admin_email:
            admin_config_check = getattr(db, "admin_config", None)
            existing = None
            if admin_config_check is not None:
                existing = await admin_config_check.find_one({"_id": "admin_password_reset"})
            requested_at = _as_utc((existing or {}).get("requested_at"))
            if requested_at and (datetime.now(timezone.utc) - requested_at).total_seconds() < 60:
                return {"ok": True, "message": "If the account exists, a reset token has been generated."}
            otp = _generate_admin_reset_otp()
            otp_hash = _hash_admin_reset_otp(otp)
            admin_config = getattr(db, "admin_config", None)
            if admin_config is not None:
                await admin_config.update_one(
                    {"_id": "admin_password_reset"},
                    {"$set": {
                        "email": admin_email,
                        "otp_hash": otp_hash,
                        "expires_at": _as_utc(datetime.now(timezone.utc) + timedelta(minutes=10)),
                        "requested_at": datetime.now(timezone.utc),
                        "attempts": 0,
                    }},
                    upsert=True,
                )
            else:
                raise HTTPException(status_code=503, detail="Password recovery storage is unavailable")

            sent = await send_otp_email(recovery_email, otp)
            if not sent:
                logger.warning("Admin password recovery email could not be sent")

        # Keep response generic to avoid exposing account existence. Never return token/url.
        return {"ok": True, "message": "If the account exists, a reset token has been generated."}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Unexpected error in admin forgot-password request")
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@router.post("/auth/forgot-password/reset")
@limiter.limit("5/minute")
async def admin_forgot_password_reset(request: Request, data: AdminResetPasswordRequest, db=Depends(get_db)):
    try:
        admin_email = settings.ADMIN_EMAIL.strip().lower()
        if not admin_email:
            raise HTTPException(status_code=503, detail="Admin credentials are not configured")

        new_password = data.new_password or ""
        if len(new_password) < 8 or len(new_password) > 128:
            raise HTTPException(status_code=400, detail="Password must be between 8 and 128 characters")
        if not any(ch.isupper() for ch in new_password) or not any(ch.isdigit() for ch in new_password):
            raise HTTPException(
                status_code=400,
                detail="Password must contain at least one uppercase letter and one digit",
            )

        request_email = data.email.strip().lower()
        if request_email != admin_email:
            raise HTTPException(status_code=401, detail="Invalid or expired code")

        otp = "".join(ch for ch in data.otp if ch.isdigit())
        if len(otp) != 6:
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        admin_config = getattr(db, "admin_config", None)
        if admin_config is None:
            raise HTTPException(status_code=503, detail="Password recovery storage is unavailable")
        reset_doc = await admin_config.find_one({"_id": "admin_password_reset"})
        if not reset_doc or reset_doc.get("email") != admin_email:
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        expires_at = _as_utc(reset_doc.get("expires_at"))
        if expires_at is None or expires_at < datetime.now(timezone.utc):
            await admin_config.delete_one({"_id": "admin_password_reset"})
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        # Atomically consume an attempt before comparing so parallel
        # guesses cannot bypass the 5-attempt cap.
        consumed = await admin_config.update_one(
            {"_id": "admin_password_reset", "attempts": {"$lt": 5}},
            {"$inc": {"attempts": 1}},
        )
        if not getattr(consumed, "matched_count", 0):
            await admin_config.delete_one({"_id": "admin_password_reset"})
            raise HTTPException(status_code=429, detail="Too many reset attempts")

        stored_hash = str(reset_doc.get("otp_hash") or "")
        if not stored_hash or not hmac.compare_digest(_hash_admin_reset_otp(otp), stored_hash):
            raise HTTPException(status_code=400, detail="Invalid or expired code")

        new_password_hash = pwd_ctx.hash(new_password)
        await db.admin_config.update_one(
            {"_id": "admin_credentials"},
            {"$set": {"password_hash": new_password_hash, "updated_at": datetime.now(timezone.utc)}},
            upsert=True,
        )
        await db.admin_config.update_one(
            {"_id": "admin_session"},
            {"$inc": {"admin_session_version": 1}},
            upsert=True,
        )
        await admin_config.delete_one({"_id": "admin_password_reset"})
        await _write_admin_audit(db, admin_email, "Reset admin password", "admin account")
        return {"ok": True, "message": "Admin password updated"}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Unexpected error in admin forgot-password reset")
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@router.get("/users")
async def admin_users(
    admin=Depends(get_admin_user),
    db=Depends(get_db),
    page: int = 1,
    limit: int = 500,
):
    page = max(1, min(page, 10000))
    limit = max(1, min(limit, 1000))
    raw_users = await db.users.find({}, {
        "email": 1,
        "first_name": 1,
        "last_name": 1,
        "plan": 1,
        "is_active": 1,
        "is_flagged": 1,
        "admin_status": 1,
        "instagram_username": 1,
        "created_at": 1,
        "last_seen_at": 1,
        "dm_count_this_month": 1,
        "spam_score": 1,
        "deleted_at": 1,
    }).sort("created_at", -1).skip((page - 1) * limit).limit(limit).to_list(limit)
    return [_to_admin_user(user) for user in raw_users]


@router.get("/stats")
async def admin_stats(admin=Depends(get_admin_user), db=Depends(get_db)):
    total_users = await db.users.count_documents({})
    total_dms_sent = await db.dm_logs.count_documents({"status": "sent"})
    active_users = await db.users.count_documents({"is_active": {"$ne": False}, "deleted_at": {"$exists": False}})
    flagged_users = await db.users.count_documents({"$or": [{"is_flagged": True}, {"spam_score": {"$gte": 70}}]})

    pipeline = [
        {"$group": {"_id": "$plan", "count": {"$sum": 1}}}
    ]
    grouped = await db.users.aggregate(pipeline).to_list(100)
    plan_distribution = {str(item.get("_id", "unknown")): item.get("count", 0) for item in grouped}

    summary = {
        "totalUsers": total_users,
        "activeUsers": active_users,
        "flaggedUsers": flagged_users,
        "spamEvents24h": 0,
        "openActions": flagged_users,
    }

    return {
        **summary,
        "total_users": total_users,
        "total_dms_sent": total_dms_sent,
        "plan_distribution": plan_distribution,
    }


@router.get("/dashboard/summary")
async def admin_dashboard_summary(admin=Depends(get_admin_user), db=Depends(get_db)):
    stats = await admin_stats(admin, db)
    return {
        "totalUsers": stats.get("totalUsers", 0),
        "activeUsers": stats.get("activeUsers", 0),
        "flaggedUsers": stats.get("flaggedUsers", 0),
        "spamEvents24h": stats.get("spamEvents24h", 0),
        "openActions": stats.get("openActions", 0),
    }


@router.get("/billing/summary")
async def admin_billing_summary(admin=Depends(get_admin_user), db=Depends(get_db)):
    grouped = await db.users.aggregate([
        {"$group": {"_id": "$plan", "count": {"$sum": 1}}}
    ]).to_list(10)
    distribution = {str(item.get("_id", "free")): int(item.get("count", 0)) for item in grouped}

    free_count = distribution.get("free", 0)
    starter_count = distribution.get("starter", 0)
    pro_count = distribution.get("pro", 0)
    mrr_inr = starter_count * 199 + pro_count * 499

    return {
        "mrrInr": mrr_inr,
        "failedPayments24h": 0,
        "churn30d": 0,
        "atRiskAccounts": 0,
        "planDistribution": {
            "free": free_count,
            "starter": starter_count,
            "pro": pro_count,
        },
    }


@router.get("/activity")
async def admin_activity(admin=Depends(get_admin_user), db=Depends(get_db)):
    logs = await db.dm_logs.find({}, {
        "user_id": 1,
        "status": 1,
        "message_sent": 1,
        "sent_at": 1,
    }).sort("sent_at", -1).limit(100).to_list(100)

    events = []
    for item in logs:
        status = str(item.get("status") or "sent")
        event_type = "dm_sent" if status == "sent" else "spam_flag"
        title = "DM sent" if event_type == "dm_sent" else "DM blocked"
        detail = str(item.get("message_sent") or "No message preview")
        created_at = _to_iso(item.get("sent_at")) or datetime.now(timezone.utc).isoformat()

        events.append(
            {
                "id": str(item.get("_id")),
                "userId": str(item.get("user_id") or ""),
                "type": event_type,
                "title": title,
                "detail": detail,
                "createdAt": created_at,
            }
        )

    return events


@router.get("/audit")
async def admin_audit(admin=Depends(get_admin_user), db=Depends(get_db)):
    logs = await db.admin_audit.find({}, {
        "adminName": 1,
        "action": 1,
        "target": 1,
        "createdAt": 1,
    }).sort("createdAt", -1).limit(200).to_list(200)

    return [
        {
            "id": str(item.get("_id")),
            "adminName": str(item.get("adminName") or "Admin"),
            "action": str(item.get("action") or ""),
            "target": str(item.get("target") or ""),
            "createdAt": _to_iso(item.get("createdAt")) or datetime.now(timezone.utc).isoformat(),
        }
        for item in logs
    ]


ADMIN_ALERT_TYPES = {
    "razorpay_cancel_failed",
    "unmatched_subscription_activation",
    "pending_subscription_unexpected_status",
    "razorpay_plan_id_mismatch",
}


def _serialize_alert(item: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in item.items():
        if key == "_id":
            out["id"] = str(value)
        elif isinstance(value, datetime):
            out[key] = _to_iso(value)
        elif isinstance(value, ObjectId):
            out[key] = str(value)
        else:
            out[key] = value
    return out


@router.get("/alerts")
async def admin_alerts(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    type: str | None = Query(None, max_length=64),
    resolved: bool | None = Query(None),
    admin=Depends(get_admin_user),
    db=Depends(get_db),
):
    query: dict[str, Any] = {}
    if type:
        if type not in ADMIN_ALERT_TYPES:
            raise HTTPException(status_code=400, detail="Unknown alert type")
        query["type"] = type
    if resolved is not None:
        query["resolved"] = resolved
    total = await db.admin_alerts.count_documents(query)
    items = (
        await db.admin_alerts.find(query)
        .sort("created_at", -1)
        .skip((page - 1) * limit)
        .limit(limit)
        .to_list(limit)
    )
    return {
        "alerts": [_serialize_alert(item) for item in items],
        "total": total,
        "page": page,
        "limit": limit,
    }


@router.post("/alerts/{alert_id}/resolve")
async def admin_resolve_alert(alert_id: str, admin=Depends(get_admin_user), db=Depends(get_db)):
    if not ObjectId.is_valid(alert_id):
        raise HTTPException(status_code=404, detail="Alert not found")
    alert_object_id = ObjectId(alert_id)
    alert = await db.admin_alerts.find_one({"_id": alert_object_id})
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert.get("resolved"):
        return {"id": alert_id, "resolved": True, "already_resolved": True}
    now = datetime.now(timezone.utc)
    await db.admin_alerts.update_one(
        {"_id": alert_object_id},
        {"$set": {"resolved": True, "resolved_at": now, "resolved_by": admin["email"]}},
    )
    await _write_admin_audit(db, admin["email"], f"Resolved alert {alert.get('type')}", alert_id)
    return {"id": alert_id, "resolved": True, "already_resolved": False}


@router.get("/users/{user_id}/timeline")
async def admin_user_timeline(user_id: str, admin=Depends(get_admin_user), db=Depends(get_db)):
    selector = _user_selector(user_id)
    log_filter: dict[str, Any] = {"$or": [{"user_id": user_id}]}
    selector_id = selector.get("_id")
    if isinstance(selector_id, ObjectId):
        log_filter["$or"].append({"user_id": selector_id})

    logs = await db.dm_logs.find(log_filter, {
        "status": 1,
        "message_sent": 1,
        "sent_at": 1,
    }).sort("sent_at", -1).limit(100).to_list(100)

    return [
        {
            "id": str(item.get("_id")),
            "userId": user_id,
            "type": "dm_sent" if str(item.get("status") or "") == "sent" else "spam_flag",
            "title": "DM event",
            "detail": str(item.get("message_sent") or "No message preview"),
            "createdAt": _to_iso(item.get("sent_at")) or datetime.now(timezone.utc).isoformat(),
        }
        for item in logs
    ]


@router.post("/users/{user_id}/suspend")
async def admin_suspend_user(user_id: str, payload: AdminActionPayload, admin=Depends(get_admin_user), db=Depends(get_db)):
    reason = (payload.reason or "Suspended by admin").strip()
    selector = _user_selector(user_id)
    result = await db.users.update_one(
        selector,
        {
            "$set": {
                "is_active": False,
                "admin_status": "suspended",
                "suspended_reason": reason,
                "suspended_at": datetime.now(timezone.utc),
            }
        },
    )
    if not getattr(result, "matched_count", 0):
        raise HTTPException(status_code=404, detail="User not found")
    await _write_admin_audit(db, admin["email"], "Suspended account", user_id)
    return {"ok": True}


@router.post("/users/{user_id}/unsuspend")
async def admin_unsuspend_user(user_id: str, admin=Depends(get_admin_user), db=Depends(get_db)):
    selector = _user_selector(user_id)
    existing = await db.users.find_one(selector)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    if existing.get("deleted_at"):
        raise HTTPException(status_code=400, detail="Deleted accounts cannot be unsuspended")
    result = await db.users.update_one(
        selector,
        {
            "$set": {"is_active": True, "admin_status": "active"},
            "$unset": {"suspended_reason": "", "suspended_at": ""},
        },
    )
    if not getattr(result, "matched_count", 0):
        raise HTTPException(status_code=404, detail="User not found")
    await _write_admin_audit(db, admin["email"], "Unsuspended account", user_id)
    return {"ok": True}


@router.post("/users/{user_id}/flag")
async def admin_flag_user(user_id: str, payload: AdminActionPayload, admin=Depends(get_admin_user), db=Depends(get_db)):
    note = (payload.note or "Flagged by admin").strip()
    selector = _user_selector(user_id)
    result = await db.users.update_one(
        selector,
        {
            "$set": {
                "is_flagged": True,
                "flag_note": note,
                "flagged_at": datetime.now(timezone.utc),
            }
        },
    )
    if not getattr(result, "matched_count", 0):
        raise HTTPException(status_code=404, detail="User not found")
    await _write_admin_audit(db, admin["email"], "Flagged account", user_id)
    return {"ok": True}


@router.post("/users/{user_id}/instagram/reset")
async def admin_reset_instagram(user_id: str, admin=Depends(get_admin_user), db=Depends(get_db)):
    selector = _user_selector(user_id)
    result = await db.users.update_one(
        selector,
        {
            "$set": {
                "instagram_access_token": None,
                "instagram_user_id": None,
                "instagram_account_ids": [],
                "ig_token_expires_at": None,
            }
        },
    )
    if not getattr(result, "matched_count", 0):
        raise HTTPException(status_code=404, detail="User not found")
    await _write_admin_audit(db, admin["email"], "Reset Instagram connection", user_id)
    return {"ok": True}


@router.delete("/users/{user_id}")
async def admin_delete_user(user_id: str, admin=Depends(get_admin_user), db=Depends(get_db)):
    selector = _user_selector(user_id)
    existing = await db.users.find_one(selector)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    result = await db.users.update_one(
        selector,
        {
            "$set": {
                "deleted_at": datetime.now(timezone.utc),
                "admin_status": "deleted",
                "is_active": False,
                # Scrub credentials/tokens and revoke sessions so a
                # deleted account cannot keep acting or be revived
                # with its old token/password intact.
                "instagram_access_token": None,
                "instagram_user_id": None,
                "instagram_account_ids": [],
                "ig_token_expires_at": None,
                "password_reset_token_used": True,
                "session_version": _safe_int(existing.get("session_version")) + 1,
            },
            "$unset": {"password_reset_token_hash": ""},
        },
    )
    if not getattr(result, "matched_count", 0):
        raise HTTPException(status_code=404, detail="User not found")
    await _write_admin_audit(db, admin["email"], "Deleted account", user_id)
    return {"ok": True}


@router.post("/refresh-ig-tokens")
async def refresh_instagram_tokens(admin=Depends(get_admin_user), db=Depends(get_db)):
    """
    Refresh long-lived Instagram tokens expiring within 15 days.
    Call daily from a cron job:
      curl -s -X POST https://api.pinguru.me/admin/refresh-ig-tokens \
           -H "Authorization: Bearer <admin_jwt>"
    Safe to call repeatedly — only acts on tokens near expiry.
    """
    now = datetime.now(timezone.utc)
    threshold = now + timedelta(days=15)

    cursor = db.users.find(
        {
            "instagram_user_id": {"$exists": True, "$ne": None, "$ne": ""},
            "instagram_access_token": {"$exists": True, "$ne": None, "$ne": ""},
            "$or": [
                {"ig_token_expires_at": {"$lte": threshold}},
                {"ig_token_expires_at": {"$exists": False}},
                {"ig_token_expires_at": None},
            ],
        },
        {"_id": 1, "instagram_access_token": 1, "instagram_user_id": 1, "ig_token_expires_at": 1},
    )

    users = await cursor.limit(1000).to_list(1000)
    logger.info("Token refresh job: %d users need refresh", len(users))

    refreshed = 0
    skipped = 0
    failed = 0

    for user in users:
        user_id = user["_id"]
        encrypted_token = user.get("instagram_access_token", "")

        if not encrypted_token:
            skipped += 1
            continue

        try:
            result = await InstagramService.refresh_long_lived_token(encrypted_token)
        except Exception:
            logger.exception("Unexpected error refreshing token for user %s", user_id)
            failed += 1
            continue

        new_token = result.get("access_token")
        expires_in = result.get("expires_in")

        if not new_token:
            # Instagram returned an error — token revoked or user removed app access
            error_obj = result.get("error") or {}
            error_code = error_obj.get("code")
            logger.warning("Token refresh failed for user %s — %s", user_id, error_obj)

            # 190 = invalid/expired token, 102 = session invalidated by user
            # Clear so webhook stops sending DMs with a dead token
            if error_code in (190, 102):
                await db.users.update_one(
                    {"_id": user_id},
                    {"$set": {
                        "instagram_access_token": None,
                        "instagram_user_id": None,
                        "instagram_account_ids": [],
                        "ig_token_expires_at": None,
                    }},
                )
                logger.warning("Cleared revoked Instagram token for user %s", user_id)

            failed += 1
            continue

        new_expires_at = now + timedelta(seconds=expires_in) if expires_in else now + timedelta(days=60)
        new_encrypted = InstagramService.encrypt_access_token(new_token)

        await db.users.update_one(
            {"_id": user_id},
            {"$set": {
                "instagram_access_token": new_encrypted,
                "ig_token_expires_at": new_expires_at,
            }},
        )
        refreshed += 1
        logger.info("Refreshed IG token for user %s, expires %s", user_id, new_expires_at.isoformat())

    return {
        "status": "done",
        "users_checked": len(users),
        "refreshed": refreshed,
        "skipped": skipped,
        "failed": failed,
    }