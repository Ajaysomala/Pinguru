"""Sandbox / testing support: test accounts, demo seed, mock payments.

SAFETY MODEL (non-negotiable, see docs/SANDBOX_TESTING.md):
- Every function here that creates accounts, grants plans, or simulates
  events must be reached only when ``sandbox_active()`` is true, i.e.
  ENVIRONMENT in {development, staging, test} AND SANDBOX_MODE=true.
  Production refuses to boot with SANDBOX_MODE set (app/config.py), and
  route handlers additionally 404 when sandbox is inactive.
- Test accounts are marked ``is_test_account=True`` and can never be
  created or used in production (auth rejects them when sandbox is off).
- The sandbox test card is NOT a real Razorpay test card. It is only
  ever compared (constant-time, in memory) against the constants below
  inside the mock provider; the full PAN/CVV are never stored or logged.
- Sandbox payments never call Razorpay and never touch live keys.
"""
from __future__ import annotations

import calendar
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from passlib.context import CryptContext

from app.config import sandbox_active, settings
from app.models.models import PLAN_LIMITS, PlanType, get_plan_type

logger = logging.getLogger(__name__)
_pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ── Test login ────────────────────────────────────────────────────────────────
TEST_EMAIL_DOMAIN = "test1234.com"
TEST_OTP = "1234"

# Local-part → plan. Any other local-part defaults to Free, except the
# documented prefixes below (e.g. pro-alice@test1234.com → Pro) so a
# tester can mint extra isolated accounts per plan.
_PLAN_BY_LOCAL_PART = {
    "free": PlanType.Free,
    "starter": PlanType.Starter,
    "pro": PlanType.Pro,
}
_PLAN_PREFIXES = (
    ("starter-", PlanType.Starter),
    ("starter_", PlanType.Starter),
    ("starter+", PlanType.Starter),
    ("pro-", PlanType.Pro),
    ("pro_", PlanType.Pro),
    ("pro+", PlanType.Pro),
    ("free-", PlanType.Free),
    ("free_", PlanType.Free),
    ("free+", PlanType.Free),
)

# ── Sandbox mock card ─────────────────────────────────────────────────────────
# Requested default test card for the mock sandbox provider only.
# Never sent to Razorpay (it is not a Razorpay test card), never stored,
# never logged. Comparison only.
_SANDBOX_CARD_NUMBER = "7878787878787878"
_SANDBOX_CARD_EXPIRY = "12/34"  # MM/YY; 12/2034 also accepted
_SANDBOX_CARD_CVV = "123"
SANDBOX_CARD_LAST4 = _SANDBOX_CARD_NUMBER[-4:]

# Prefix marking fake Instagram tokens seeded for test accounts. The
# Instagram service short-circuits sends for these tokens in sandbox so
# simulated comment/DM events exercise the real pipeline without ever
# calling Meta. In production sandbox is inactive, so the prefix has no
# special meaning (and test accounts cannot authenticate there anyway).
SANDBOX_IG_TOKEN_PREFIX = "sandbox:"

# Fallback webhook secret used ONLY to sign/verify simulated Razorpay
# events when sandbox is active and no RAZORPAY_WEBHOOK_SECRET is set
# (pure mock mode). It is not a real secret and is never used in prod.
SANDBOX_WEBHOOK_SECRET = "pinguru-sandbox-webhook-secret-not-a-real-secret"


def require_sandbox() -> None:
    """404 (not 403) when sandbox is inactive: don't advertise the surface."""
    if not sandbox_active():
        raise HTTPException(status_code=404, detail="Not found")


def is_test_email(email: str | None) -> bool:
    value = str(email or "").strip().lower()
    return value.endswith("@" + TEST_EMAIL_DOMAIN) and len(value) > len(TEST_EMAIL_DOMAIN) + 1


def plan_for_test_email(email: str) -> PlanType:
    local = str(email or "").strip().lower().split("@", 1)[0]
    if local in _PLAN_BY_LOCAL_PART:
        return _PLAN_BY_LOCAL_PART[local]
    for prefix, plan in _PLAN_PREFIXES:
        if local.startswith(prefix):
            return plan
    return PlanType.Free


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def audit_sandbox(
    db,
    action: str,
    *,
    email: str | None = None,
    user_id: Any = None,
    ip: str | None = None,
    success: bool = True,
    meta: dict[str, Any] | None = None,
) -> None:
    """Append a sandbox audit record. Never include OTP/card values."""
    record = {
        "action": action,
        "email": email,
        "user_id": str(user_id) if user_id is not None else None,
        "ip": ip,
        "environment": str(settings.ENVIRONMENT).strip().lower(),
        "success": bool(success),
        "meta": meta or {},
        "created_at": _utcnow(),
    }
    logger.info(
        "sandbox audit action=%s email=%s success=%s", action, email, success
    )
    col = getattr(db, "sandbox_audit", None)
    if col is None:
        return
    try:
        await col.insert_one(record)
    except Exception:
        logger.exception("Failed to write sandbox audit record action=%s", action)


def _sandbox_ig_id(email: str) -> str:
    local = re.sub(r"[^a-z0-9_]", "_", email.split("@", 1)[0].lower())
    return f"sandbox_ig_{local}"


async def provision_test_user(db, email: str) -> dict[str, Any]:
    """Create or refresh a sandbox test account. Caller checks sandbox.

    The plan is (re)applied from the email on every test login so
    pro@test1234.com always lands on Pro even after a simulated
    cancellation during an earlier test session. Billing fields are
    left alone except that a paid test plan gets a sandbox subscription
    id so billing status reads as an active paid plan.
    """
    if not sandbox_active():
        raise HTTPException(status_code=404, detail="Not found")
    email = str(email).strip().lower()
    if not is_test_email(email):
        raise HTTPException(status_code=400, detail="Not a sandbox test email")
    plan = plan_for_test_email(email)
    now = _utcnow()
    existing = await db.users.find_one({"email": email})

    base_fields: dict[str, Any] = {
        "is_test_account": True,
        "email_verified": True,
        "is_active": True,
        "deleted_at": None,
        "plan": plan.value,
        "dm_limit": PLAN_LIMITS[plan]["dm_limit"],
        "otp_hash": None,
        "otp_expires_at": None,
        "otp_attempts": 0,
        "failed_login_attempts": 0,
        "login_lockout_until": None,
    }
    if plan in (PlanType.Starter, PlanType.Pro):
        # Keep an existing sandbox subscription; otherwise mint one so
        # /billing/status reports an active paid subscription.
        current_sub = str((existing or {}).get("razorpay_subscription_id") or "")
        if not current_sub.startswith("sub_sandbox_"):
            base_fields["razorpay_subscription_id"] = (
                f"sub_sandbox_{secrets.token_hex(8)}"
            )
        base_fields.setdefault("billing_cycle", (existing or {}).get("billing_cycle") or "monthly")
        base_fields["subscription_status"] = "active"
        base_fields["pending_plan"] = None
        base_fields["pending_razorpay_subscription_id"] = None
    else:
        # Free test account: clear any paid subscription left over from
        # a previous sandbox purchase so each login is a clean slate.
        # (To test the upgrade flow, log in as free@ and pay; the plan
        # upgrades until the next test login resets it to Free.)
        base_fields["razorpay_subscription_id"] = None
        base_fields["billing_cycle"] = None
        base_fields["subscription_status"] = None
        base_fields["pending_plan"] = None
        base_fields["pending_razorpay_subscription_id"] = None
        base_fields["pending_plan_billing_cycle"] = None
        base_fields["checkout_initiated_at"] = None

    if existing:
        if not existing.get("is_test_account"):
            # A real account somehow owns this test-domain email (e.g.
            # registered before this feature). Never hijack it.
            raise HTTPException(status_code=409, detail="Account already exists")
        await db.users.update_one({"_id": existing["_id"]}, {"$set": base_fields})
        return await db.users.find_one({"_id": existing["_id"]}) or {**existing, **base_fields}

    local = email.split("@", 1)[0]
    user_doc: dict[str, Any] = {
        "email": email,
        # Unusable random password: test accounts authenticate only via
        # the sandbox OTP path, never via password login.
        "hashed_password": _pwd_ctx.hash(secrets.token_urlsafe(32)),
        "dm_count_this_month": 0,
        "session_version": 0,
        "created_at": now,
        "first_name": "Sandbox",
        "last_name": local.capitalize(),
        "display_name": f"Sandbox {local.capitalize()}",
        "business_category": "Sandbox testing",
        "instagram_username": f"pinguru_{re.sub(r'[^a-z0-9_]', '_', local.lower())}_test",
        "instagram_user_id": _sandbox_ig_id(email),
        "instagram_account_ids": [_sandbox_ig_id(email)],
        "instagram_access_token": _encrypt_sandbox_token(),
        "ig_connection_status": "active",
        "ig_connected_at": now,
        "ig_account_type": "BUSINESS",
        "webhook_subscribed": True,
        "onboarding_complete": True,
        **base_fields,
    }
    result = await db.users.insert_one(user_doc)
    created = await db.users.find_one({"_id": result.inserted_id})
    return created or {**user_doc, "_id": result.inserted_id}


def _encrypt_sandbox_token() -> str:
    # Store encrypted like real tokens so decrypt paths behave normally;
    # fall back to the raw prefixed token if encryption is unavailable
    # in a bare dev setup (decrypt already tolerates raw tokens outside
    # production).
    raw = f"{SANDBOX_IG_TOKEN_PREFIX}fake-token"
    try:
        from app.services.instagram import InstagramService

        return InstagramService.encrypt_access_token(raw)
    except Exception:
        return raw


async def seed_demo_data(db, user: dict[str, Any]) -> dict[str, int]:
    """Idempotently seed sample rules + contacts for a test account."""
    if not sandbox_active():
        raise HTTPException(status_code=404, detail="Not found")
    if not user.get("is_test_account"):
        raise HTTPException(status_code=403, detail="Demo seed is for test accounts only")
    user_id = str(user["_id"])
    now = _utcnow()
    created = {"rules": 0, "contacts": 0}

    sample_rules = [
        {
            "name": "[Sandbox] Comment LINK → DM",
            "trigger_type": "comment",
            "keywords": ["LINK"],
            "match_mode": "contains",
            "reply_message": "Hi! Here is your link: https://pinguru.me (sandbox demo)",
            "any_comment_keyword": False,
            "comment_cooldown_hours": 0,
            "ask_follow_before_dm": False,
        },
        {
            "name": "[Sandbox] DM PRICE → reply",
            "trigger_type": "keyword",
            "keywords": ["PRICE"],
            "match_mode": "contains",
            "reply_message": "Our plans start at ₹0. Starter is ₹199/month, Pro is ₹499/month. (sandbox demo)",
            "any_comment_keyword": False,
            "comment_cooldown_hours": 0,
            "ask_follow_before_dm": False,
        },
    ]
    for rule in sample_rules:
        existing = await db.automation_rules.find_one(
            {"user_id": user_id, "name": rule["name"]}
        )
        if existing:
            continue
        await db.automation_rules.insert_one(
            {
                **rule,
                "user_id": user_id,
                "is_active": True,
                "sent_count": 0,
                "triggers_count": 0,
                "created_at": now,
            }
        )
        created["rules"] += 1

    sample_contacts = [
        {"ig_user_id": "sandbox_fan_1", "ig_username": "sandbox.fan.one", "display_name": "Sandbox Fan One"},
        {"ig_user_id": "sandbox_fan_2", "ig_username": "sandbox.fan.two", "display_name": "Sandbox Fan Two"},
    ]
    for contact in sample_contacts:
        existing = await db.contacts.find_one(
            {"user_id": user_id, "ig_user_id": contact["ig_user_id"]}
        )
        if existing:
            continue
        await db.contacts.insert_one(
            {
                **contact,
                "user_id": user_id,
                "dm_count": 0,
                "tags": ["sandbox"],
                "first_seen_at": now,
                "last_seen_at": now,
            }
        )
        created["contacts"] += 1
    return created


# ── Mock sandbox payments ─────────────────────────────────────────────────────

def sandbox_card_matches(card_number: str, expiry: str, cvv: str) -> bool:
    """Constant-comparison check of the sandbox test card.

    The submitted values are compared in memory only — never stored,
    never logged (not even on failure).
    """
    digits = re.sub(r"[\s-]", "", str(card_number or ""))
    exp = str(expiry or "").strip()
    if re.fullmatch(r"\d{2}/20\d{2}", exp):
        exp = f"{exp[:2]}/{exp[5:]}"
    return (
        hmac.compare_digest(digits, _SANDBOX_CARD_NUMBER)
        and hmac.compare_digest(exp, _SANDBOX_CARD_EXPIRY)
        and hmac.compare_digest(str(cvv or "").strip(), _SANDBOX_CARD_CVV)
    )


def new_sandbox_subscription_id() -> str:
    return f"sub_sandbox_{secrets.token_hex(10)}"


def sandbox_plan_id(plan: PlanType, billing_cycle: str) -> str:
    return f"plan_sandbox_{plan.value}_{billing_cycle}"


def add_months(moment: datetime, months: int) -> datetime:
    """Calendar month addition with day clamping (Jan 31 -> Feb 28,
    Jan 31 2028 -> Feb 29), matching how subscription periods roll."""
    month_index = moment.year * 12 + (moment.month - 1) + months
    year, month = divmod(month_index, 12)
    month += 1
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


_CYCLE_MONTHS = {"monthly": 1, "quarterly": 3, "yearly": 12}


def cycle_period_end(start: datetime, billing_cycle: str) -> datetime:
    months = _CYCLE_MONTHS.get(str(billing_cycle or "monthly").strip().lower(), 1)
    return add_months(start, months)


def build_razorpay_event(
    *,
    event_type: str,
    subscription_id: str,
    user: dict[str, Any],
    plan: PlanType,
    billing_cycle: str,
    plan_id: str = "",
) -> dict[str, Any]:
    """Build a Razorpay-style subscription webhook payload for simulation."""
    status_by_event = {
        "subscription.activated": "active",
        "subscription.charged": "active",
        "subscription.resumed": "active",
        "subscription.halted": "halted",
        "subscription.paused": "paused",
        "subscription.cancelled": "cancelled",
        "subscription.completed": "completed",
        "subscription.expired": "expired",
        "subscription.pending": "pending",
    }
    now = _utcnow()
    # Cycle-aware period (was always +30d): monthly/quarterly/yearly
    # sandbox subscriptions exercise real period boundaries, including
    # month-end and leap-year clamping.
    period_end = cycle_period_end(now, billing_cycle)
    entity: dict[str, Any] = {
        "id": subscription_id,
        "plan_id": plan_id or sandbox_plan_id(plan, billing_cycle),
        "status": status_by_event.get(event_type, "active"),
        "current_start": int(now.timestamp()),
        "current_end": int(period_end.timestamp()),
        "charge_at": int(period_end.timestamp()),
        "notes": {
            "user_id": str(user["_id"]),
            "plan": plan.value,
            "billing_cycle": billing_cycle,
            "email": user.get("email"),
            "sandbox": "true",
        },
    }
    if event_type == "payment.failed":
        return {
            "entity": "event",
            "account_id": "acc_sandbox",
            "event": event_type,
            "contains": ["payment"],
            "payload": {"payment": {"entity": {
                "id": f"pay_sandbox_{secrets.token_hex(6)}",
                "subscription_id": subscription_id,
                "status": "failed",
                "error_code": "BAD_REQUEST_ERROR",
                "notes": entity["notes"],
            }}},
            "created_at": int(now.timestamp()),
        }
    return {
        "entity": "event",
        "account_id": "acc_sandbox",
        "event": event_type,
        "contains": ["subscription"],
        "payload": {"subscription": {"entity": entity}},
        "created_at": int(now.timestamp()),
    }


def effective_razorpay_webhook_secret() -> str:
    """Real secret if configured; sandbox fallback only in sandbox mode."""
    secret = str(settings.RAZORPAY_WEBHOOK_SECRET or "").strip()
    if secret:
        return secret
    if sandbox_active():
        return SANDBOX_WEBHOOK_SECRET
    return ""


def user_plan(user: dict[str, Any]) -> PlanType:
    return get_plan_type(user.get("plan", PlanType.Free))
