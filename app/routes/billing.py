import asyncio
import hashlib
import hmac
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, quote_plus

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from bson import ObjectId
from bson.errors import InvalidId
from pydantic import BaseModel, Field

from app.config import sandbox_active, settings
from app.database import get_db
from app.models.models import PlanType, get_plan_limits, get_plan_type
from app.routes.auth import get_current_user
from app.security import limiter
from app.services.email import send_admin_alert_email, send_subscription_expired_email
from app.services.sandbox import (
    SANDBOX_CARD_LAST4,
    audit_sandbox,
    effective_razorpay_webhook_secret,
    new_sandbox_subscription_id,
)

router = APIRouter()
logger = logging.getLogger(__name__)


class CheckoutRequest(BaseModel):
    plan: str = Field(max_length=64)
    billing_cycle: str = Field(default="monthly", max_length=32)

class RefundRequest(BaseModel):
    reason: str = Field(max_length=1000)
    payment_id: str | None = Field(default=None, max_length=128)


def _frontend_base_url() -> str:
    return settings.FRONTEND_URL or settings.BASE_URL


def _plan_rank(plan: PlanType) -> int:
    return {PlanType.Free: 0, PlanType.Starter: 1, PlanType.Pro: 2}[plan]


def _normalize_requested_plan(plan_value: str) -> PlanType:
    value = (plan_value or "").strip().lower()
    if value in {"starter", "starter_monthly", "starter_quarterly", "starter_annually"}:
        return PlanType.Starter
    if value in {"pro", "pro_monthly", "pro_quarterly", "pro_annually"}:
        return PlanType.Pro
    if value in {"free", "free_monthly", "free_forever"}:
        return PlanType.Free
    return get_plan_type(value)


_BILLING_CYCLE_ALIASES = {
    "month": "monthly",
    "monthly": "monthly",
    "quarter": "quarterly",
    "quarterly": "quarterly",
    "qtr": "quarterly",
    "year": "yearly",
    "yearly": "yearly",
    "annual": "yearly",
    "annually": "yearly",
}


def _valid_billing_cycle(value: Any) -> str | None:
    """Normalized cycle, or None when missing/unrecognized (so callers
    can fall through to the next source instead of assuming monthly)."""
    if not value:
        return None
    return _BILLING_CYCLE_ALIASES.get(str(value).strip().lower())


def _normalize_billing_cycle(value: str | None, *, strict: bool = False) -> str:
    cycle = _valid_billing_cycle(value)
    if cycle is None:
        if strict and value:
            raise HTTPException(status_code=400, detail="Invalid billing cycle")
        return "monthly"
    return cycle


def _resolve_billing_cycle(
    notes_cycle: Any = None, user_doc: dict[str, Any] | None = None
) -> str:
    """Cycle resolution order: webhook notes -> pending checkout cycle
    -> stored current cycle -> last paid cycle (preserved across a
    halted/paused downgrade) -> monthly. Previously a missing notes
    cycle silently defaulted to monthly, breaking quarterly/yearly
    restores."""
    user_doc = user_doc or {}
    for candidate in (
        notes_cycle,
        user_doc.get("pending_plan_billing_cycle"),
        user_doc.get("billing_cycle"),
        user_doc.get("last_billing_cycle"),
    ):
        cycle = _valid_billing_cycle(candidate)
        if cycle:
            return cycle
    return "monthly"


def _is_production_environment() -> bool:
    # Unknown environments fail closed as production (app/config.py);
    # only the named non-production environments are permissive.
    return str(getattr(settings, "ENVIRONMENT", "production") or "production").strip().lower() not in {
        "development", "staging", "test",
    }


def _resolve_razorpay_plan_id(plan: PlanType, billing_cycle: str) -> str:
    cycle = _normalize_billing_cycle(billing_cycle)
    if plan == PlanType.Starter:
        if cycle == "quarterly":
            return (settings.RAZORPAY_PLAN_STARTER_QUARTERLY or "").strip()
        if cycle == "yearly":
            return (settings.RAZORPAY_PLAN_STARTER_YEARLY or "").strip()
        return ((settings.RAZORPAY_PLAN_STARTER_MONTHLY or "").strip() or (settings.RAZORPAY_PLAN_STARTER or "").strip())
    if plan == PlanType.Pro:
        if cycle == "quarterly":
            return (settings.RAZORPAY_PLAN_PRO_QUARTERLY or "").strip()
        if cycle == "yearly":
            return (settings.RAZORPAY_PLAN_PRO_YEARLY or "").strip()
        return ((settings.RAZORPAY_PLAN_PRO_MONTHLY or "").strip() or (settings.RAZORPAY_PLAN_PRO or "").strip())
    return ""


def _is_razorpay_configured() -> bool:
    return bool((settings.RAZORPAY_KEY_ID or "").strip()) and bool(
        (settings.RAZORPAY_KEY_SECRET or "").strip()
    )


def _ensure_razorpay_checkout_ready(target_plan: PlanType, billing_cycle: str) -> None:
    if not _is_razorpay_configured():
        raise HTTPException(status_code=503, detail="Payments are temporarily unavailable")

    resolved_plan_id = _resolve_razorpay_plan_id(target_plan, billing_cycle)
    if not resolved_plan_id:
        cycle = _normalize_billing_cycle(billing_cycle)
        raise HTTPException(status_code=503, detail=f"{target_plan.value.capitalize()} {cycle} plan is not configured")


def _ensure_razorpay_webhook_ready() -> None:
    # In sandbox mock mode (no secret configured) a documented sandbox
    # fallback secret signs/verifies simulated events; outside sandbox
    # an empty secret still fails closed.
    if not effective_razorpay_webhook_secret():
        raise HTTPException(status_code=503, detail="Webhook secret is not configured")


def _normalize_user_plan(user_doc: dict[str, Any]) -> PlanType:
    return get_plan_type(user_doc.get("plan", PlanType.Free))


PENDING_CHECKOUT_TTL_MINUTES = 60
# Shown to paid users before upgrading: the replaced subscription is
# cancelled immediately, with no proration, credit or refund (F6).
UPGRADE_PRORATION_NOTICE = (
    "Upgrading starts your new plan immediately and charges its full price today. "
    "Your current plan is cancelled at the same time, and unused days on it are not "
    "prorated, credited or refunded."
)
_TERMINAL_SUBSCRIPTION_STATES = {"cancelled", "completed", "expired"}
# Razorpay states meaning money actually moved / the subscription is
# live. "authenticated" is mandate-only (no charge yet): it must NOT
# promote a pending checkout to a paid plan or cancel the replaced
# plan; the pending checkout is kept for the next sweep/webhook.
_PAID_SUBSCRIPTION_STATES = {"active", "charged"}
_AUTHENTICATED_SUBSCRIPTION_STATE = "authenticated"
# Grace after current_end before an overdue paid plan is expired
# locally. Razorpay retries a failed renewal charge for several days
# (subscription.pending -> halted); 7 days covers that retry window
# while still bounding entitlement when a terminal webhook is lost.
OVERDUE_GRACE_DAYS = 7
# States meaning the checkout was never paid and can safely be cancelled.
_UNPAID_SUBSCRIPTION_STATES = {"created", "pending", "unpaid"}
_CANCEL_ATTEMPTS = 3
_CANCEL_BACKOFF_SECONDS = 0.5
_backoff_sleep = asyncio.sleep  # patched in tests


def upgrade_notice_for(billing_status: dict[str, Any]) -> str | None:
    """Proration notice when an upgrade would replace an active paid
    (Starter) subscription; None otherwise (Free -> paid replaces
    nothing, Pro has nothing to upgrade to)."""
    if billing_status.get("current_plan") == PlanType.Starter.value and billing_status.get("is_active_paid"):
        return UPGRADE_PRORATION_NOTICE
    return None


EMAILED_ALERT_TYPES = {
    "razorpay_cancel_failed",
    "unmatched_subscription_activation",
    "unknown_subscription_charged",
    "razorpay_plan_id_mismatch",
}


def _coerce_datetime(value: Any) -> datetime | None:
    """Epoch seconds / ISO string / datetime -> aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc)
        except (TypeError, ValueError, OverflowError):
            return None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _entity_period_fields(
    entity: dict[str, Any] | None,
    *,
    event_created_at: datetime | None = None,
    charged: bool = False,
) -> dict[str, Any]:
    """Period dates from a Razorpay subscription entity.

    Always returns all four keys (None when the entity lacks them) so
    a promotion clears stale dates from a replaced subscription
    instead of inheriting its period. last_charged comes from the
    event/payment timestamp, not processing time, when known.
    """
    entity = entity or {}
    last_charged = None
    if charged:
        last_charged = (
            event_created_at
            or _coerce_datetime(entity.get("current_start"))
            or datetime.now(timezone.utc)
        )
    return {
        "subscription_current_start": _coerce_datetime(entity.get("current_start")),
        "subscription_current_end": _coerce_datetime(entity.get("current_end")),
        "subscription_next_charge_at": _coerce_datetime(entity.get("charge_at")),
        "subscription_last_charged_at": last_charged,
    }


def _cleared_period_fields() -> dict[str, Any]:
    """Period dates cleared on downgrade; last_charged_at is kept as
    history (it does not grant entitlement)."""
    return {
        "subscription_current_start": None,
        "subscription_current_end": None,
        "subscription_next_charge_at": None,
    }


async def _write_admin_alert(db, alert_type: str, **fields: Any) -> None:
    """Store an admin alert and, for money alerts, email the admin.

    Deduped on (type, subscription_id) while unresolved so webhook
    retries / repeated sweeps cannot spam rows or inboxes. Email uses
    the existing Resend config (ADMIN_ALERT_EMAIL, falling back to
    ADMIN_EMAIL); a missing recipient or failed send is logged, never
    raised — the stored row is the durable record.
    """
    doc = {"type": alert_type, "resolved": False, "created_at": datetime.now(timezone.utc), **fields}
    collection = getattr(db, "admin_alerts", None)
    if collection is None:
        logger.error("admin_alerts collection unavailable; alert not stored: %s", doc)
    else:
        sub_id = fields.get("subscription_id")
        if sub_id:
            existing = await collection.find_one(
                {"type": alert_type, "subscription_id": sub_id, "resolved": False}
            )
            if existing:
                logger.warning("Admin alert %s for %s already open; not duplicating", alert_type, sub_id)
                return
        await collection.insert_one(dict(doc))
    if alert_type in EMAILED_ALERT_TYPES:
        recipient = (
            str(getattr(settings, "ADMIN_ALERT_EMAIL", "") or "").strip()
            or str(getattr(settings, "ADMIN_EMAIL", "") or "").strip()
        )
        if not recipient:
            logger.error("Admin alert %s not emailed: ADMIN_ALERT_EMAIL/ADMIN_EMAIL not set", alert_type)
            return
        try:
            sent = await send_admin_alert_email(recipient, doc)
        except Exception:
            logger.exception("Admin alert email failed for %s", alert_type)
            return
        if not sent:
            logger.error("Admin alert email for %s was not sent (Resend unavailable)", alert_type)


async def _fetch_razorpay_subscription(sub_id: str) -> dict[str, Any] | None:
    """GET a subscription from Razorpay; None if it could not be fetched."""
    if not sub_id or str(sub_id).startswith("sub_sandbox_") or not _is_razorpay_configured():
        return None
    auth = (settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET)
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=3.0)) as client:
            resp = await client.get(
                f"https://api.razorpay.com/v1/subscriptions/{quote(str(sub_id), safe='')}",
                auth=auth,
            )
    except httpx.RequestError as exc:
        logger.warning("Razorpay fetch of subscription %s failed: %s", sub_id, type(exc).__name__)
        return None
    if resp.status_code != 200:
        # Codes only, never raw provider bodies.
        logger.warning("Razorpay fetch of subscription %s returned %s", sub_id, resp.status_code)
        return None
    try:
        entity = resp.json() or {}
    except ValueError:
        return None
    return entity if isinstance(entity, dict) else None


async def _cancel_razorpay_subscription_detailed(
    sub_id: str, attempts: int = _CANCEL_ATTEMPTS
) -> tuple[bool, str]:
    """Cancel a Razorpay subscription immediately (cancel_at_cycle_end=0).

    Returns (done, detail). Already-terminal / already-gone (404)
    counts as done. Network errors, 429 and 5xx are retried with
    exponential backoff; other 4xx responses are not retried (but a
    terminal status check still counts as done). Sandbox mock
    subscriptions and an unconfigured provider count as done, matching
    the pre-existing behaviour so local state is never orphaned in
    dev/sandbox.
    """
    if not sub_id or str(sub_id).startswith("sub_sandbox_"):
        return True, "sandbox_or_empty"
    if not _is_razorpay_configured():
        return True, "razorpay_not_configured"
    auth = (settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET)
    cancel_url = f"https://api.razorpay.com/v1/subscriptions/{quote(str(sub_id), safe='')}/cancel"
    detail = "unknown_error"
    async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=3.0)) as client:
        for attempt in range(1, max(1, attempts) + 1):
            retryable = True
            try:
                resp = await client.post(cancel_url, json={"cancel_at_cycle_end": 0}, auth=auth)
                if resp.status_code == 200:
                    return True, "cancelled"
                if resp.status_code == 404:
                    return True, "already_gone"
                detail = f"status={resp.status_code}"
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    try:
                        status_resp = await client.get(
                            f"https://api.razorpay.com/v1/subscriptions/{quote(str(sub_id), safe='')}",
                            auth=auth,
                        )
                        status = (
                            str((status_resp.json() or {}).get("status") or "").lower()
                            if status_resp.status_code == 200 else ""
                        )
                    except (httpx.RequestError, ValueError):
                        status = ""
                    if status in _TERMINAL_SUBSCRIPTION_STATES:
                        return True, f"already_{status}"
                    retryable = False
            except httpx.RequestError as exc:
                detail = f"request_error={type(exc).__name__}"
            if not retryable or attempt == attempts:
                break
            await _backoff_sleep(_CANCEL_BACKOFF_SECONDS * (2 ** (attempt - 1)))
    logger.warning("Razorpay cancellation of %s failed: %s", sub_id, detail)
    return False, detail


async def _cancel_razorpay_subscription(sub_id: str, attempts: int = _CANCEL_ATTEMPTS) -> bool:
    """Best-effort provider cancel. True if cancelled/already gone/unconfigured."""
    done, _detail = await _cancel_razorpay_subscription_detailed(sub_id, attempts=attempts)
    return done


def _pending_subscription_id(user_doc: dict[str, Any]) -> str:
    pending = str(user_doc.get("pending_razorpay_subscription_id") or "")
    if pending:
        return pending
    # Legacy: pending checkout id was stored in razorpay_subscription_id
    # while plan was still free.
    if user_doc.get("pending_plan") and _normalize_user_plan(user_doc) == PlanType.Free:
        return str(user_doc.get("razorpay_subscription_id") or "")
    return ""


async def _enforce_rule_limit(db, user_id: Any, plan: PlanType) -> None:
    """Deactivate excess active rules after a downgrade (oldest kept)."""
    limit = get_plan_limits(plan).get("rules")
    rules_col = getattr(db, "automation_rules", None)
    if limit is None or rules_col is None:
        return
    try:
        cursor = rules_col.find({"user_id": str(user_id), "is_active": True})
        try:
            cursor = cursor.sort("created_at", 1)
        except Exception:
            pass
        active = await cursor.to_list(10000)
        excess = active[int(limit):]
        now = datetime.now(timezone.utc)
        for rule in excess:
            await rules_col.update_one(
                {"_id": rule.get("_id")},
                {"$set": {
                    "is_active": False,
                    # Marked so a later upgrade/restore can reactivate
                    # exactly these; manually deactivated rules have
                    # no marker and are never touched.
                    "auto_deactivated_by_billing": True,
                    "auto_deactivated_at": now,
                }},
            )
        if excess:
            logger.info(
                "Deactivated %d excess rules for user=%s after downgrade to %s",
                len(excess), user_id, plan.value,
            )
    except Exception:
        logger.exception("Failed to enforce rule limit for user=%s", user_id)


async def _restore_auto_deactivated_rules(db, user_id: Any, plan: PlanType) -> int:
    """Reactivate billing-deactivated rules up to the new plan limit
    (oldest first), clearing the marker. Returns how many restored."""
    rules_col = getattr(db, "automation_rules", None)
    if rules_col is None:
        return 0
    limit = get_plan_limits(plan).get("rules")
    try:
        active = await rules_col.find(
            {"user_id": str(user_id), "is_active": True}
        ).to_list(10000)
        slots = None if limit is None else max(0, int(limit) - len(active))
        if slots == 0:
            return 0
        cursor = rules_col.find({
            "user_id": str(user_id),
            "is_active": False,
            "auto_deactivated_by_billing": True,
        })
        try:
            cursor = cursor.sort("created_at", 1)
        except Exception:
            pass
        marked = await cursor.to_list(10000)
        to_restore = marked if slots is None else marked[:slots]
        for rule in to_restore:
            await rules_col.update_one(
                {"_id": rule.get("_id")},
                {"$set": {
                    "is_active": True,
                    "auto_deactivated_by_billing": False,
                    "auto_deactivated_at": None,
                }},
            )
        if to_restore:
            logger.info(
                "Restored %d billing-deactivated rules for user=%s on %s",
                len(to_restore), user_id, plan.value,
            )
        return len(to_restore)
    except Exception:
        logger.exception("Failed to restore rules for user=%s", user_id)
        return 0


async def _retry_superseded_cancellations(db, user: dict[str, Any]) -> list[str]:
    """Cancel subscriptions superseded by a newer activation.

    Ids live in ``superseded_razorpay_subscription_ids`` until the
    provider confirms cancellation, so a failed cancel (or a crash
    between promoting the new subscription and cancelling the old one)
    is retried on the next checkout/activation instead of silently
    double-billing. Each cancel gets up to 3 attempts with backoff;
    a still-failing cancel writes one ``razorpay_cancel_failed`` admin
    alert (emailed) per subscription. Returns ids still awaiting
    cancellation.
    """
    pending = [str(x) for x in (user.get("superseded_razorpay_subscription_ids") or []) if x]
    if not pending:
        return []
    still_pending: list[str] = []
    terminal_ids = [str(x) for x in (user.get("terminal_razorpay_subscription_ids") or [])]
    alerted_ids = [str(x) for x in (user.get("superseded_cancel_alerted_ids") or [])]
    last_detail = ""
    for sub_id in pending:
        done, detail = await _cancel_razorpay_subscription_detailed(sub_id)
        last_detail = detail
        if done:
            if sub_id not in terminal_ids:
                terminal_ids.append(sub_id)
            if sub_id in alerted_ids:
                alerted_ids.remove(sub_id)
        else:
            still_pending.append(sub_id)
            logger.error(
                "Failed to cancel replaced Razorpay subscription %s for user=%s: %s",
                sub_id, str(user.get("_id")), detail,
            )
            if sub_id not in alerted_ids:
                alerted_ids.append(sub_id)
                await _write_admin_alert(
                    db,
                    "razorpay_cancel_failed",
                    user_id=str(user.get("_id")),
                    subscription_id=sub_id,
                    new_subscription_id=str(user.get("razorpay_subscription_id") or "") or None,
                    error=detail,
                )
    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {
            "superseded_razorpay_subscription_ids": still_pending,
            "terminal_razorpay_subscription_ids": terminal_ids,
            "superseded_cancel_alerted_ids": alerted_ids,
            "previous_razorpay_subscription_id": pending[-1],
            "previous_subscription_cancelled_at": (
                datetime.now(timezone.utc) if not still_pending else None
            ),
            "previous_subscription_cancel_status": (
                last_detail if not still_pending else "failed"
            ),
        }},
    )
    user["superseded_razorpay_subscription_ids"] = still_pending
    user["terminal_razorpay_subscription_ids"] = terminal_ids
    user["superseded_cancel_alerted_ids"] = alerted_ids
    return still_pending


def _cleared_pending_fields(user: dict[str, Any], pending_sub_id: str) -> dict[str, Any]:
    """Fields dropping an in-flight checkout without touching the current plan."""
    fields: dict[str, Any] = {
        "pending_plan": None,
        "pending_plan_billing_cycle": None,
        "pending_razorpay_subscription_id": None,
        "checkout_initiated_at": None,
        "pending_cancellation_failed_at": None,
        "pending_cancellation_subscription_id": None,
    }
    # Legacy checkout kept its id in razorpay_subscription_id (Free only).
    if (
        pending_sub_id
        and str(user.get("razorpay_subscription_id") or "") == pending_sub_id
        and _normalize_user_plan(user) == PlanType.Free
    ):
        fields["razorpay_subscription_id"] = None
    return fields


async def _drop_pending_checkout(
    db, user: dict[str, Any], pending_sub_id: str, reason: str, *, tombstone: bool = False
) -> bool:
    fields = _cleared_pending_fields(user, pending_sub_id)
    if tombstone and pending_sub_id:
        terminal_ids = [str(x) for x in (user.get("terminal_razorpay_subscription_ids") or [])]
        if pending_sub_id not in terminal_ids:
            terminal_ids.append(pending_sub_id)
        fields["terminal_razorpay_subscription_ids"] = terminal_ids
    result = await db.users.update_one(
        {"_id": user["_id"], "pending_plan": user.get("pending_plan")},
        {"$set": fields},
    )
    if getattr(result, "matched_count", 1) == 0:
        return False
    logger.info(
        "Expired pending checkout %s for user=%s: %s",
        pending_sub_id or None, str(user.get("_id")), reason,
    )
    return True


async def _promote_subscription(
    db,
    user_doc: dict[str, Any],
    plan_enum: PlanType,
    billing_cycle: str,
    sub_id: str,
    entity: dict[str, Any] | None = None,
    *,
    event_created_at: datetime | None = None,
    charged: bool = False,
) -> None:
    """Make ``sub_id`` the user's current subscription, then cancel the
    subscription it replaced (with retries + admin alert on failure).

    Shared by webhook activation/charged and the pending-expiry sweep
    so every promotion path supersedes the previous subscription —
    including a halted/paused one kept while downgraded to Free —
    identically. Promotion is persisted (with the superseded ids)
    before cancelling, so a crash/retry still cancels the old one.
    """
    entity = entity or {}
    active_sub_id = str(user_doc.get("razorpay_subscription_id") or "")
    superseded_ids = [
        str(x) for x in (user_doc.get("superseded_razorpay_subscription_ids") or []) if x
    ]
    if active_sub_id and active_sub_id != sub_id and active_sub_id not in superseded_ids:
        superseded_ids.append(active_sub_id)
    terminal_ids = [str(x) for x in (user_doc.get("terminal_razorpay_subscription_ids") or [])]
    entity_status = str(entity.get("status") or "").lower()
    update_set: dict[str, Any] = {
        "plan": plan_enum.value,
        "dm_limit": get_plan_limits(plan_enum).get("dm_limit"),
        "razorpay_subscription_id": sub_id,
        "pending_plan": None,
        "pending_razorpay_subscription_id": None,
        "billing_cycle": billing_cycle,
        "pending_plan_billing_cycle": None,
        "checkout_initiated_at": None,
        "pending_cancellation_failed_at": None,
        "pending_cancellation_subscription_id": None,
        "subscription_status": entity_status if entity_status in _PAID_SUBSCRIPTION_STATES else "active",
        "superseded_razorpay_subscription_ids": superseded_ids,
        "last_billing_cycle": billing_cycle,
        # Period dates from the new entity; missing ones clear stale
        # dates inherited from the replaced subscription.
        **_entity_period_fields(
            entity, event_created_at=event_created_at, charged=charged
        ),
    }
    await db.users.update_one({"_id": user_doc["_id"]}, {"$set": update_set})
    await _restore_auto_deactivated_rules(db, user_doc["_id"], plan_enum)
    if superseded_ids:
        await _retry_superseded_cancellations(
            db,
            {**user_doc,
             "razorpay_subscription_id": sub_id,
             "superseded_razorpay_subscription_ids": superseded_ids,
             "terminal_razorpay_subscription_ids": terminal_ids},
        )


async def _clear_stale_pending_checkout(db, user: dict[str, Any]) -> bool:
    """Expire a pending checkout older than PENDING_CHECKOUT_TTL_MINUTES.

    Razorpay is checked first (when configured): a paid subscription
    whose webhook was missed is promoted like an activation (and the
    replaced subscription cancelled); an unpaid one is cancelled then
    cleared; a terminal one is cleared; an unexpected state is cleared
    with an admin alert. A fetch/cancel failure keeps the pending
    checkout for the next sweep instead of orphaning a payable
    subscription. Sandbox/unconfigured providers keep the previous
    local-clear behaviour. Returns True when pending state changed
    (cleared or promoted).
    """
    pending_plan = user.get("pending_plan")
    if pending_plan not in {PlanType.Starter.value, PlanType.Pro.value}:
        return False
    # Missing/corrupt checkout_initiated_at (legacy rows, partial
    # writes) is treated as stale and goes through the Razorpay check
    # below; previously it blocked the pending slot forever.
    initiated_at = _coerce_datetime(user.get("checkout_initiated_at"))
    if initiated_at is not None:
        age_minutes = (datetime.now(timezone.utc) - initiated_at).total_seconds() / 60
        if age_minutes <= PENDING_CHECKOUT_TTL_MINUTES:
            return False

    pending_sub_id = _pending_subscription_id(user)
    if not pending_sub_id:
        return await _drop_pending_checkout(db, user, "", "no subscription id")
    if pending_sub_id.startswith("sub_sandbox_") or not _is_razorpay_configured():
        # No provider state to check; cancel is a no-op in these modes.
        if not await _cancel_razorpay_subscription(pending_sub_id):
            await db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {
                    "pending_cancellation_failed_at": datetime.now(timezone.utc),
                    "pending_cancellation_subscription_id": pending_sub_id,
                }},
            )
            return False
        return await _drop_pending_checkout(db, user, pending_sub_id, "sandbox/unconfigured", tombstone=True)

    entity = await _fetch_razorpay_subscription(pending_sub_id)
    if entity is None:
        await db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {
                "pending_cancellation_failed_at": datetime.now(timezone.utc),
                "pending_cancellation_subscription_id": pending_sub_id,
            }},
        )
        logger.warning(
            "Keeping expired pending checkout %s for user=%s: Razorpay fetch "
            "failed; retry next sweep", pending_sub_id, str(user.get("_id")),
        )
        return False
    status = str(entity.get("status") or "").lower()
    if status == _AUTHENTICATED_SUBSCRIPTION_STATE:
        # Mandate authorized but not charged: not paid. Keep the
        # pending checkout (and the current plan) for the next sweep;
        # do not promote and do not cancel the replaced plan.
        logger.info(
            "Pending subscription %s for user=%s is authenticated only; "
            "keeping pending until charged", pending_sub_id, str(user.get("_id")),
        )
        return False
    if status in _PAID_SUBSCRIPTION_STATES:
        return await _promote_paid_pending(db, user, pending_sub_id, entity)
    if status in _UNPAID_SUBSCRIPTION_STATES:
        done, detail = await _cancel_razorpay_subscription_detailed(pending_sub_id, attempts=1)
        if not done:
            await db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {
                    "pending_cancellation_failed_at": datetime.now(timezone.utc),
                    "pending_cancellation_subscription_id": pending_sub_id,
                }},
            )
            logger.warning(
                "Keeping expired pending checkout %s: cancel failed (%s); retry next sweep",
                pending_sub_id, detail,
            )
            return False
        return await _drop_pending_checkout(
            db, user, pending_sub_id, f"unpaid ({status}), {detail}", tombstone=True
        )
    if status in _TERMINAL_SUBSCRIPTION_STATES:
        return await _drop_pending_checkout(
            db, user, pending_sub_id, f"already {status}", tombstone=True
        )
    await _write_admin_alert(
        db,
        "pending_subscription_unexpected_status",
        user_id=str(user["_id"]),
        subscription_id=pending_sub_id,
        status=status or None,
    )
    return await _drop_pending_checkout(
        db, user, pending_sub_id, f"unexpected status {status!r}", tombstone=True
    )


async def _promote_paid_pending(
    db, user: dict[str, Any], sub_id: str, entity: dict[str, Any]
) -> bool:
    """Promote a paid pending subscription found by the sweep.

    The pending record links the subscription to this user; notes and
    plan_id are verified whenever Razorpay provides them. A mismatch
    is alerted as unmatched and the pending checkout dropped without
    promoting (the paid subscription needs a human, not a guess).
    """
    notes = entity.get("notes") if isinstance(entity.get("notes"), dict) else {}
    plan_enum = get_plan_type(user.get("pending_plan") or "")
    if notes.get("plan"):
        plan_enum = get_plan_type(str(notes["plan"]))
    billing_cycle = _resolve_billing_cycle(notes.get("billing_cycle"), user)
    notes_user = str(notes.get("user_id") or "")
    entity_plan_id = str(entity.get("plan_id") or "")
    expected_plan_id = (
        _resolve_razorpay_plan_id(plan_enum, billing_cycle)
        if plan_enum in {PlanType.Starter, PlanType.Pro} else ""
    )
    mismatch = (
        plan_enum not in {PlanType.Starter, PlanType.Pro}
        or (notes_user and notes_user != str(user["_id"]))
        or (entity_plan_id and expected_plan_id and entity_plan_id != expected_plan_id)
        or (expected_plan_id and not entity_plan_id)
        # Production with no configured plan_id cannot verify what was
        # bought; sandbox/dev/test stay permissive (mock plan ids).
        or (not expected_plan_id and _is_production_environment())
    )
    if mismatch:
        logger.error(
            "Paid pending subscription %s does not match user=%s or a configured plan",
            sub_id, str(user.get("_id")),
        )
        await _write_admin_alert(
            db,
            "unmatched_subscription_activation",
            user_id=str(user["_id"]),
            subscription_id=sub_id,
            status=str(entity.get("status") or "") or None,
            reason="found paid by expiry sweep but notes/plan_id do not match",
        )
        # The provider subscription is paid and would keep charging:
        # cancel it and tombstone the id instead of just dropping our
        # pending record. A failed cancel is alerted for manual action.
        done, detail = await _cancel_razorpay_subscription_detailed(sub_id)
        if not done:
            await _write_admin_alert(
                db,
                "razorpay_cancel_failed",
                user_id=str(user["_id"]),
                subscription_id=sub_id,
                error=detail,
                reason="paid but unmatched pending subscription could not be cancelled",
            )
        return await _drop_pending_checkout(
            db, user, sub_id, "paid but unmatched; cancelled + admin alerted",
            tombstone=True,
        )
    logger.warning(
        "Pending subscription %s for user=%s was paid without a processed "
        "webhook; promoting", sub_id, str(user.get("_id")),
    )
    await _promote_subscription(
        db, user, plan_enum, billing_cycle, sub_id, entity,
        charged=str(entity.get("status") or "").lower() == "charged",
    )
    return True


async def expire_stale_pending_checkouts(db) -> int:
    """Background sweep: expire pending checkouts older than the TTL.

    Queried by pending_plan only (oldest checkout first) so rows with
    a missing/corrupt checkout_initiated_at are swept too instead of
    blocking forever; _clear_stale_pending_checkout decides staleness.
    """
    cursor = db.users.find({
        "pending_plan": {"$in": [PlanType.Starter.value, PlanType.Pro.value]},
    })
    try:
        cursor = cursor.sort("checkout_initiated_at", 1)
    except Exception:
        pass
    users = await cursor.to_list(500)
    changed = 0
    for user in users:
        try:
            if await _clear_stale_pending_checkout(db, user):
                changed += 1
        except Exception:
            logger.exception("Pending-checkout sweep failed for user=%s", str(user.get("_id")))
    if changed:
        logger.info("Expired/promoted %d stale pending checkout(s)", changed)
    return changed


async def _expire_overdue_user(db, user: dict[str, Any], now: datetime) -> bool:
    """Downgrade one paid user whose period ended beyond the grace
    window (lost cancelled/halted webhook, past_due retries exhausted
    without a halted event). Keeps the subscription id so a late
    resumed/charged webhook can still restore the plan."""
    if _normalize_user_plan(user) not in {PlanType.Starter, PlanType.Pro}:
        return False
    if str(user.get("subscription_status") or "").lower() in _TERMINAL_SUBSCRIPTION_STATES:
        return False
    current_end = _coerce_datetime(user.get("subscription_current_end"))
    if current_end is None or now <= current_end + timedelta(days=OVERDUE_GRACE_DAYS):
        return False
    previous_plan = str(user.get("plan") or "paid")
    result = await db.users.update_one(
        {"_id": user["_id"], "plan": user.get("plan"),
         "subscription_current_end": user.get("subscription_current_end")},
        {"$set": {
            "plan": PlanType.Free.value,
            "dm_limit": get_plan_limits(PlanType.Free).get("dm_limit"),
            "billing_cycle": None,
            "last_billing_cycle": (
                _valid_billing_cycle(user.get("billing_cycle"))
                or _valid_billing_cycle(user.get("last_billing_cycle"))
            ),
            "subscription_status": "expired",
            **_cleared_period_fields(),
        }},
    )
    if getattr(result, "matched_count", 1) == 0:
        return False
    logger.warning(
        "Expired overdue subscription for user=%s plan=%s current_end=%s "
        "(grace %dd passed)", str(user.get("_id")), previous_plan,
        current_end.isoformat(), OVERDUE_GRACE_DAYS,
    )
    await _enforce_rule_limit(db, user["_id"], PlanType.Free)
    if user.get("email"):
        try:
            await send_subscription_expired_email(user["email"], previous_plan)
        except Exception:
            logger.warning("Failed to send subscription expired email to %s", user.get("email"))
    return True


async def expire_overdue_subscriptions(db) -> int:
    """Reconcile paid entitlements whose current_end + grace passed.

    Bounded batch; safe to run concurrently (guarded update)."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=OVERDUE_GRACE_DAYS)
    users = await db.users.find({
        "plan": {"$in": [PlanType.Starter.value, PlanType.Pro.value]},
        "subscription_current_end": {"$lt": cutoff},
    }).to_list(500)
    changed = 0
    for user in users:
        try:
            if await _expire_overdue_user(db, user, now):
                changed += 1
        except Exception:
            logger.exception("Overdue-expiry sweep failed for user=%s", str(user.get("_id")))
    if changed:
        logger.info("Expired %d overdue subscription(s)", changed)
    return changed


async def retry_superseded_cancellations_sweep(db) -> int:
    """Background retry for superseded-subscription cancels, so a
    failed cancel no longer waits for the user's next checkout or
    promotion (double billing until then). Bounded batch."""
    users = await db.users.find(
        {"superseded_razorpay_subscription_ids.0": {"$exists": True}}
    ).to_list(200)
    retried = 0
    for user in users:
        if not (user.get("superseded_razorpay_subscription_ids") or []):
            continue
        try:
            await _retry_superseded_cancellations(db, user)
            retried += 1
        except Exception:
            logger.exception(
                "Superseded-cancel sweep failed for user=%s", str(user.get("_id"))
            )
    return retried


async def billing_pending_expiry_background_loop(interval_seconds: int = 300) -> None:
    """Lifespan loop for the pending-upgrade expiry sweep.

    Runs in every instance like the DM retry worker; each user's
    transition is guarded by its pending_plan match / promotion write,
    and provider cancels are idempotent, so concurrent sweeps are safe.
    """
    from app.database import get_db

    while True:
        try:
            db = get_db()
            if db is not None:
                # Each sweep isolated: one failing must not starve the
                # others (pending expiry, overdue entitlement expiry,
                # superseded-cancel retries).
                for sweep in (
                    expire_stale_pending_checkouts,
                    expire_overdue_subscriptions,
                    retry_superseded_cancellations_sweep,
                ):
                    try:
                        await sweep(db)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("Error in billing sweep %s", sweep.__name__)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Error in billing pending-expiry loop")
        try:
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            break


async def _claim_pending_checkout(db, user, sub_id, target_plan, billing_cycle) -> bool:
    """Atomically claim the pending-checkout slot. False if already taken."""
    update = {
        "$set": {
            "pending_razorpay_subscription_id": sub_id,
            "pending_plan": target_plan.value,
            "pending_plan_billing_cycle": billing_cycle,
            "checkout_initiated_at": datetime.now(timezone.utc),
        }
    }
    claimed = await db.users.update_one({"_id": user["_id"], "pending_plan": None}, update)
    if getattr(claimed, "matched_count", 0):
        return True
    # Legacy docs may lack pending_plan entirely; retry claim for those.
    claimed = await db.users.update_one(
        {"_id": user["_id"], "pending_plan": {"$exists": False}}, update
    )
    return bool(getattr(claimed, "matched_count", 0))


@router.post("/create-checkout")
@limiter.limit("10/minute")
async def create_checkout_session(
    request: Request,
    payload: CheckoutRequest,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    current_plan = _normalize_user_plan(user)
    target_plan = _normalize_requested_plan(payload.plan)
    billing_cycle = _normalize_billing_cycle(payload.billing_cycle, strict=True)

    if target_plan == PlanType.Free:
        raise HTTPException(status_code=400, detail="Cannot checkout free plan")

    if _plan_rank(target_plan) <= _plan_rank(current_plan):
        raise HTTPException(status_code=400, detail="Only upgrades are allowed")

    # Best-effort: cancel any superseded subscription whose earlier
    # cancellation failed, before creating another payable one.
    await _retry_superseded_cancellations(db, user)

    if await _clear_stale_pending_checkout(db, user):
        user = await db.users.find_one({"_id": user["_id"]}) or user
        # The expired checkout may have turned out to be paid and was
        # just promoted; do not sell the same upgrade twice.
        if _plan_rank(target_plan) <= _plan_rank(_normalize_user_plan(user)):
            raise HTTPException(status_code=400, detail="Only upgrades are allowed")

    pending_plan = user.get("pending_plan")
    if pending_plan in {PlanType.Starter.value, PlanType.Pro.value}:
        raise HTTPException(status_code=409, detail="A checkout is already pending confirmation")

    if sandbox_active() and user.get("is_test_account"):
        # Mock sandbox provider: no Razorpay call, no live/test keys.
        # The frontend collects the sandbox test card and posts it to
        # POST /sandbox/pay, which fires the real webhook handler.
        sub_id = new_sandbox_subscription_id()
        if not await _claim_pending_checkout(db, user, sub_id, target_plan, billing_cycle):
            raise HTTPException(status_code=409, detail="A checkout is already pending confirmation")
        await audit_sandbox(
            db, "sandbox_checkout_created", email=user.get("email"),
            user_id=user["_id"], meta={"plan": target_plan.value, "billing_cycle": billing_cycle},
        )
        return {
            "subscription_id": sub_id,
            "checkout_url": f"{_frontend_base_url()}/billing?provider=sandbox&subscription_id={sub_id}",
            "key_id": "sandbox",
            "prefill_email": user["email"],
            "plan": target_plan.value,
            "billing_cycle": billing_cycle,
            "provider": "sandbox",
            "sandbox": True,
            "test_card_last4": SANDBOX_CARD_LAST4,
            "pay_endpoint": "/sandbox/pay",
        }

    _ensure_razorpay_checkout_ready(target_plan, billing_cycle)

    plan_id = _resolve_razorpay_plan_id(target_plan, billing_cycle)

    auth = (settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET)
    total_count = max(1, int(settings.RAZORPAY_SUBSCRIPTION_TOTAL_COUNT or 1))
    sub_payload = {
        "plan_id": plan_id,
        "total_count": total_count,
        "quantity": 1,
        "customer_notify": 1,
        "notes": {"user_id": str(user["_id"]), "plan": target_plan.value, "email": user["email"]},
    }
    sub_payload["notes"]["billing_cycle"] = billing_cycle

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post("https://api.razorpay.com/v1/subscriptions", json=sub_payload, auth=auth)
    except httpx.RequestError as exc:
        logger.error("Razorpay subscription creation request failed: %s", exc)
        raise HTTPException(status_code=502, detail="Failed to create payment session")

    if resp.status_code != 200:
        logger.error(f"Razorpay subscription creation failed: {resp.text}")
        raise HTTPException(status_code=502, detail="Failed to create payment session")

    try:
        sub = resp.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Invalid response from payment provider")
    if not isinstance(sub, dict):
        raise HTTPException(status_code=502, detail="Invalid response from payment provider")
    sub_id = sub.get("id")
    if not sub_id:
        logger.error("Razorpay response missing subscription id: %s", resp.text)
        raise HTTPException(status_code=502, detail="Invalid response from payment provider")

    # Store as PENDING only: overwriting razorpay_subscription_id here
    # orphaned the still-active subscription on upgrade (double billing,
    # and its later cancellation found nobody). Claim atomically so two
    # concurrent checkouts cannot both proceed.
    if not await _claim_pending_checkout(db, user, sub_id, target_plan, billing_cycle):
        # Lost the race: cancel the subscription we just created.
        await _cancel_razorpay_subscription(str(sub_id))
        raise HTTPException(status_code=409, detail="A checkout is already pending confirmation")

    short_url = str(sub.get("short_url") or "").strip()
    return {
        "subscription_id": sub_id,
        "checkout_url": short_url or f"https://rzp.io/l/{sub_id}",
        "key_id": settings.RAZORPAY_KEY_ID,
        "prefill_email": user["email"],
        "plan": target_plan.value,
        "billing_cycle": billing_cycle,
        "provider": "razorpay",
        "sandbox": False,
    }


@router.post("/portal")
async def get_customer_portal_url(user=Depends(get_current_user)):
    frontend_base = _frontend_base_url()
    sub_id = user.get("razorpay_subscription_id")
    if sub_id and str(sub_id).startswith("sub_sandbox_"):
        return {"portal_url": f"{frontend_base}/billing?portal=sandbox&message={quote('Sandbox subscription: manage it from the sandbox testing panel')}"}
    if not sub_id or not _is_razorpay_configured():
        return {"portal_url": f"{frontend_base}/billing?portal=unavailable&message={quote('No active subscription found')}"}
    return {"portal_url": f"https://razorpay.com/subscription/{quote(str(sub_id), safe='')}"}


@router.post("/cancel-pending")
@limiter.limit("10/minute")
async def cancel_pending_checkout(
    request: Request,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    pending_plan = user.get("pending_plan")
    if not pending_plan:
        return {"cancelled": False, "message": "No pending checkout found"}

    # Pending is distinct from active now, so a paid user can cancel a
    # pending UPGRADE without touching their active subscription.
    pending_sub_id = _pending_subscription_id(user)
    active_sub_id = str(user.get("razorpay_subscription_id") or "")
    if pending_sub_id and pending_sub_id == active_sub_id and _normalize_user_plan(user) != PlanType.Free:
        raise HTTPException(status_code=409, detail="Cannot cancel an active paid subscription")

    if pending_sub_id and not await _cancel_razorpay_subscription(pending_sub_id):
        # Keep the pending state so the user can retry instead of
        # orphaning a payable subscription at the provider.
        raise HTTPException(status_code=502, detail="Could not cancel checkout with payment provider; try again")

    result = await db.users.update_one(
        {
            "_id": user["_id"],
            "pending_plan": {"$in": [PlanType.Starter.value, PlanType.Pro.value]},
        },
        {
            "$set": {
                "pending_plan": None,
                "pending_plan_billing_cycle": None,
                "pending_razorpay_subscription_id": None,
                "checkout_initiated_at": None,
            }
        },
    )

    if result.matched_count == 0:
        logger.info("cancel-pending skipped because checkout already changed for user=%s", str(user.get("_id")))
        return {"cancelled": False, "message": "Subscription already changed or activated"}

    # Legacy pending id lived in razorpay_subscription_id (free plan only).
    if pending_sub_id and _normalize_user_plan(user) == PlanType.Free:
        await db.users.update_one(
            {"_id": user["_id"], "razorpay_subscription_id": pending_sub_id, "plan": PlanType.Free.value},
            {"$set": {"razorpay_subscription_id": None}},
        )

    return {"cancelled": True, "message": "Pending checkout cancelled"}


def _header(request: Request, name: str) -> str:
    headers = getattr(request, "headers", {}) or {}
    try:
        value = headers.get(name)
    except Exception:
        value = None
    if value:
        return str(value)
    lowered = name.lower()
    try:
        for key, val in dict(headers).items():
            if str(key).lower() == lowered:
                return str(val)
    except Exception:
        pass
    return ""


# A claim left in "processing" longer than this is assumed to belong to
# a crashed worker and may be reclaimed by a Razorpay retry. Processing
# itself is a handful of DB writes + at most one provider cancel call
# (15s timeout), so 5 minutes is generous.
_RAZORPAY_CLAIM_STALE_AFTER = timedelta(minutes=5)


async def _claim_razorpay_event(db, event_id: str, event_type: str) -> bool:
    """Atomically claim a Razorpay event for processing.

    Same claim/status pattern as the Instagram webhook (_claim_event):
    True when the caller owns processing — the event is new, a previous
    attempt marked it "failed", or a previous claim went stale (worker
    crashed mid-processing). False when it is already "processing"
    (concurrent duplicate) or "done" (including legacy records written
    before the status field existed, which count as done). The event is
    only marked "done" by _finish_razorpay_event after processing
    succeeds, so a crash no longer loses the payment event: Razorpay's
    retry reclaims and reprocesses it.
    """
    if not event_id:
        return True
    col = getattr(db, "webhook_events", None)
    if col is None:
        return True
    key = f"rzp:{event_id}"
    now = datetime.now(timezone.utc)
    try:
        try:
            result = await col.update_one(
                {"_id": key},
                {"$setOnInsert": {
                    "source": "razorpay",
                    "event": event_type,
                    "status": "processing",
                    "attempts": 1,
                    "received_at": now,
                    "created_at": now,
                }},
                upsert=True,
            )
            if getattr(result, "upserted_id", None) is not None:
                return True
        except Exception as exc:
            # Concurrent deliveries racing the upsert: one wins the
            # insert, the other gets DuplicateKeyError and must fall
            # through to the reclaim checks (which will dedupe it).
            if exc.__class__.__name__ != "DuplicateKeyError":
                raise

        # Event exists. Reclaim only a failed attempt, or a processing
        # claim stale enough that its worker must have died. The status
        # filter makes this atomic: concurrent retries cannot both win.
        reclaimed = await col.update_one(
            {"_id": key, "status": "failed"},
            {"$set": {"status": "processing", "received_at": now},
             "$inc": {"attempts": 1}},
        )
        if getattr(reclaimed, "matched_count", 0):
            return True
        reclaimed = await col.update_one(
            {"_id": key, "status": "processing",
             "received_at": {"$lt": now - _RAZORPAY_CLAIM_STALE_AFTER}},
            {"$set": {"status": "processing", "received_at": now},
             "$inc": {"attempts": 1}},
        )
        return bool(getattr(reclaimed, "matched_count", 0))
    except Exception:
        # Ledger unavailable: process rather than drop a payment event.
        # Processing below is idempotent (pending/active match checks,
        # terminal tombstones), so a duplicate is safer than a loss.
        logger.exception("Razorpay event ledger failed for %s", event_id)
        return True


async def _finish_razorpay_event(db, event_id: str, *, success: bool) -> None:
    """Mark a claimed event done, or failed so a retry can reclaim it."""
    if not event_id:
        return
    col = getattr(db, "webhook_events", None)
    if col is None:
        return
    try:
        await col.update_one(
            {"_id": f"rzp:{event_id}"},
            {"$set": {
                "status": "done" if success else "failed",
                "finished_at": datetime.now(timezone.utc),
            }},
        )
    except Exception:
        logger.exception("Failed to update Razorpay event status: %s", event_id)


@router.post("/razorpay-webhook")
async def razorpay_webhook(request: Request, db=Depends(get_db)):
    _ensure_razorpay_webhook_ready()

    raw_body = await request.body()
    if len(raw_body or b"") > 1_000_000:
        raise HTTPException(status_code=413, detail="Payload too large")
    signature = _header(request, "X-Razorpay-Signature")

    if not signature:
        raise HTTPException(status_code=400, detail="Missing signature")

    expected = hmac.new(effective_razorpay_webhook_secret().encode(), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=400, detail="Invalid webhook signature")

    try:
        event = json.loads(raw_body)
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")
    if not isinstance(event, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")
    event_type = str(event.get("event") or "")
    logger.info(f"Razorpay webhook: {event_type}")

    event_id = _header(request, "x-razorpay-event-id")
    if not event_id:
        # No provider event id: dedupe on the exact payload instead of
        # bypassing the ledger (a redelivery of the same bytes is the
        # same event; distinct events differ in payload/created_at).
        event_id = "synthetic:" + hashlib.sha256(raw_body or b"").hexdigest()
    if not await _claim_razorpay_event(db, event_id, event_type):
        return {"status": "ok", "deduped": True}

    try:
        result = await _process_razorpay_event(db, event, event_type)
    except Exception:
        # Mark failed (not done) and surface a 500 so Razorpay retries;
        # the retry reclaims the event instead of being deduped.
        await _finish_razorpay_event(db, event_id, success=False)
        logger.exception("Failed to process Razorpay event %s (%s)", event_id, event_type)
        raise HTTPException(status_code=500, detail="Webhook processing failed; retry")
    await _finish_razorpay_event(db, event_id, success=True)
    return result


async def _reject_plan_id_mismatch(
    db, entity: dict[str, Any], plan_enum: PlanType, billing_cycle: str, user_id: Any = None
) -> bool:
    """True (and alerted) when the entity plan_id is not our configured plan.

    Only enforced when a plan id is configured for the claimed
    plan/cycle: sandbox mock mode and unconfigured dev have no real
    plan ids to compare (sandbox events carry plan_sandbox_*), and
    production guidance is that every sold RAZORPAY_PLAN_* is set.
    A missing entity plan_id counts as a mismatch when one is
    configured — an activation must prove which plan was bought.
    """
    expected_plan_id = _resolve_razorpay_plan_id(plan_enum, billing_cycle)
    if not expected_plan_id:
        if not _is_production_environment():
            return False
        # Production must be able to prove which plan was bought; a
        # missing RAZORPAY_PLAN_* config is a misconfiguration, not a
        # reason to grant the plan unverified.
        logger.error(
            "Rejecting Razorpay event in production: no plan_id configured "
            "for plan=%s cycle=%s subscription=%s",
            plan_enum.value, billing_cycle, entity.get("id"),
        )
        await _write_admin_alert(
            db,
            "razorpay_plan_id_mismatch",
            user_id=str(user_id) if user_id else None,
            subscription_id=str(entity.get("id") or "") or None,
            plan=plan_enum.value,
            billing_cycle=billing_cycle,
            reason="expected plan_id not configured in production",
        )
        return True
    entity_plan_id = str(entity.get("plan_id") or "")
    if hmac.compare_digest(entity_plan_id, expected_plan_id):
        return False
    logger.error(
        "Ignoring Razorpay event: plan_id mismatch subscription=%s notes plan=%s "
        "cycle=%s incoming plan_id=%s",
        entity.get("id"), plan_enum.value, billing_cycle, entity_plan_id or None,
    )
    await _write_admin_alert(
        db,
        "razorpay_plan_id_mismatch",
        user_id=str(user_id) if user_id else None,
        subscription_id=str(entity.get("id") or "") or None,
        plan=plan_enum.value,
        billing_cycle=billing_cycle,
        incoming_plan_id=entity_plan_id or None,
    )
    return True


def _razorpay_event_time(event: dict[str, Any]) -> tuple[datetime | None, str]:
    """(event timestamp, subscription id) for ordering.

    Timestamp: top-level created_at, else payment/subscription entity
    timestamps. None when the payload carries none (no ordering
    possible; processing stays idempotent via match/tombstone checks).
    """
    payload_root = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    sub_root = payload_root.get("subscription") if isinstance(payload_root.get("subscription"), dict) else {}
    entity = sub_root.get("entity") if isinstance(sub_root.get("entity"), dict) else {}
    pay_root = payload_root.get("payment") if isinstance(payload_root.get("payment"), dict) else {}
    payment = pay_root.get("entity") if isinstance(pay_root.get("entity"), dict) else {}
    sub_id = str(entity.get("id") or payment.get("subscription_id") or "")
    for candidate in (
        event.get("created_at"),
        payment.get("created_at"),
        entity.get("updated_at"),
        entity.get("created_at"),
    ):
        parsed = _coerce_datetime(candidate)
        if parsed is not None:
            return parsed, sub_id
    return None, sub_id


async def _find_billing_event_user(db, event: dict[str, Any], sub_id: str):
    payload_root = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    sub_root = payload_root.get("subscription") if isinstance(payload_root.get("subscription"), dict) else {}
    entity = sub_root.get("entity") if isinstance(sub_root.get("entity"), dict) else {}
    notes = entity.get("notes") if isinstance(entity.get("notes"), dict) else {}
    if notes.get("user_id"):
        try:
            user = await db.users.find_one({"_id": ObjectId(str(notes["user_id"]))})
        except (InvalidId, TypeError):
            user = None
        if user is not None:
            return user
    if not sub_id:
        return None
    for query in (
        {"razorpay_subscription_id": sub_id},
        {"pending_razorpay_subscription_id": sub_id},
        {"superseded_razorpay_subscription_ids": sub_id},
    ):
        user = await db.users.find_one(query)
        if user is not None:
            return user
    return None


async def _process_razorpay_event(db, event: dict[str, Any], event_type: str) -> dict[str, Any]:
    """Ordering guard around _process_razorpay_event_inner.

    Razorpay does not guarantee delivery order: a delayed halted /
    pending / payment.failed from before a renewal must not downgrade
    or past-due a renewed user, and a replayed old charged/resumed
    must not resurrect a halted one. Events for the same subscription
    older than the last successfully processed event are ignored.
    The marker is written only after success, so a failed attempt's
    retry (same event) is never blocked by its own marker.
    """
    event_time, sub_id = _razorpay_event_time(event)
    user = None
    if event_time is not None and sub_id:
        user = await _find_billing_event_user(db, event, sub_id)
        if user is not None:
            last_at = _coerce_datetime(user.get("last_billing_event_at"))
            last_sub = str(user.get("last_billing_event_subscription_id") or "")
            relevant_subs = {
                last_sub,
                str(user.get("razorpay_subscription_id") or ""),
                str(user.get("pending_razorpay_subscription_id") or ""),
            }
            if last_at is not None and sub_id in relevant_subs and event_time < last_at:
                logger.warning(
                    "Ignoring stale Razorpay event %s for subscription %s "
                    "user=%s: event_at=%s last_processed_at=%s",
                    event_type, sub_id, str(user.get("_id")),
                    event_time.isoformat(), last_at.isoformat(),
                )
                return {"status": "ignored", "stale": True}
    result = await _process_razorpay_event_inner(db, event, event_type)
    # Only applied events advance the marker; an ignored event (e.g.
    # authenticated-only activation) must not block the real charge
    # that follows it.
    if event_time is not None and sub_id and result.get("status") == "ok":
        # Re-find: processing may have promoted/created the linkage.
        user = await _find_billing_event_user(db, event, sub_id) or user
        if user is not None:
            last_at = _coerce_datetime(user.get("last_billing_event_at"))
            last_sub = str(user.get("last_billing_event_subscription_id") or "")
            # Never move the marker backwards: a delayed event for a
            # superseded subscription must not erase the ordering
            # protection of a newer event for the current one.
            if last_at is None or event_time >= last_at:
                await db.users.update_one(
                    {"_id": user["_id"]},
                    {"$set": {
                        "last_billing_event_at": event_time,
                        "last_billing_event_subscription_id": sub_id,
                    }},
                )
    return result


async def _process_razorpay_event_inner(db, event: dict[str, Any], event_type: str) -> dict[str, Any]:
    """Apply one claimed Razorpay event. Must stay idempotent: a retry
    after a mid-processing crash re-runs this from the top."""
    payload_root = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    sub_root = payload_root.get("subscription") if isinstance(payload_root.get("subscription"), dict) else {}
    entity = sub_root.get("entity") if isinstance(sub_root.get("entity"), dict) else {}
    notes = entity.get("notes") if isinstance(entity.get("notes"), dict) else {}
    incoming_sub_id = str(entity.get("id") or "")
    event_created_at, _ = _razorpay_event_time(event)

    if event_type in ("subscription.activated", "subscription.resumed"):
        user_id = notes.get("user_id")
        plan_str = notes.get("plan")
        if not (user_id and plan_str and incoming_sub_id):
            return {"status": "ignored"}
        plan_enum = get_plan_type(plan_str)
        if plan_enum not in {PlanType.Starter, PlanType.Pro}:
            logger.warning("Ignoring unsupported plan in webhook notes: %s", plan_str)
            return {"status": "ignored"}
        # Entity must look like a live, charged subscription for the
        # claimed plan. "authenticated" is mandate-only: keep the
        # pending checkout, grant nothing, cancel nothing.
        entity_status = str(entity.get("status") or "").lower()
        if entity_status == _AUTHENTICATED_SUBSCRIPTION_STATE:
            logger.info(
                "Activation for %s is authenticated only (not charged); "
                "keeping pending", incoming_sub_id,
            )
            return {"status": "ignored"}
        if entity_status and entity_status not in _PAID_SUBSCRIPTION_STATES:
            logger.warning("Ignoring activation with entity status=%s", entity_status)
            return {"status": "ignored"}
        try:
            user_object_id = ObjectId(user_id)
        except (InvalidId, TypeError):
            logger.warning("Ignoring webhook with invalid user id: %s", user_id)
            return {"status": "ignored"}
        user_doc = await db.users.find_one({"_id": user_object_id})
        if not user_doc:
            logger.warning("Webhook for unknown user id: %s", user_id)
            await _write_admin_alert(
                db,
                "unmatched_subscription_activation",
                user_id=str(user_id),
                subscription_id=incoming_sub_id,
                reason="notes user_id not found",
            )
            return {"status": "ignored"}

        terminal_ids = [str(x) for x in (user_doc.get("terminal_razorpay_subscription_ids") or [])]
        if incoming_sub_id in terminal_ids:
            logger.warning("Ignoring activation for terminal subscription %s", incoming_sub_id)
            return {"status": "ignored"}

        pending_sub_id = _pending_subscription_id(user_doc)
        active_sub_id = str(user_doc.get("razorpay_subscription_id") or "")
        current_plan = _normalize_user_plan(user_doc)
        is_pending_match = bool(pending_sub_id) and incoming_sub_id == pending_sub_id
        is_active_match = (
            bool(active_sub_id)
            and incoming_sub_id == active_sub_id
            and (current_plan == plan_enum or current_plan == PlanType.Free)
        )
        # Require a match: previously an empty stored id (after
        # cancellation cleared it) let a replayed activation resurrect
        # a cancelled plan forever.
        if not (is_pending_match or is_active_match):
            logger.error(
                "Ignoring activation with no pending/active match user=%s incoming=%s",
                user_id, incoming_sub_id,
            )
            # A customer may have paid an expired/replaced checkout
            # link: money was taken, so a human must reconcile it.
            await _write_admin_alert(
                db,
                "unmatched_subscription_activation",
                user_id=str(user_id),
                subscription_id=incoming_sub_id,
                stored_subscription_id=active_sub_id or None,
                pending_subscription_id=pending_sub_id or None,
            )
            return {"status": "ignored"}

        billing_cycle = _resolve_billing_cycle(notes.get("billing_cycle"), user_doc)
        if await _reject_plan_id_mismatch(db, entity, plan_enum, billing_cycle, user_id):
            return {"status": "ignored"}
        await _promote_subscription(
            db, user_doc, plan_enum, billing_cycle, incoming_sub_id, entity,
            event_created_at=event_created_at,
            charged=entity_status == "charged",
        )

    elif event_type == "subscription.charged":
        # A successful charge: promotes a pending upgrade on first
        # charge (cancelling the replaced subscription), restores a
        # halted/paused subscription whose payment finally succeeded,
        # or marks the active subscription renewed. Notes/plan_id are
        # verified whenever a plan transition is involved.
        if not incoming_sub_id:
            return {"status": "ok"}
        user_doc = await db.users.find_one({"razorpay_subscription_id": incoming_sub_id})
        matched_active = user_doc is not None
        if user_doc is None:
            user_doc = await db.users.find_one({"pending_razorpay_subscription_id": incoming_sub_id})
        if user_doc is None:
            # Superseded/tombstoned ids are known-dead: a late charge
            # event for one is logged, not alerted. Anything else is
            # money taken for a subscription we cannot attribute.
            known_dead = await db.users.find_one(
                {"superseded_razorpay_subscription_ids": incoming_sub_id}
            ) or await db.users.find_one(
                {"terminal_razorpay_subscription_ids": incoming_sub_id}
            )
            if known_dead is not None:
                logger.warning(
                    "Ignoring charged event for superseded/terminal "
                    "subscription %s", incoming_sub_id,
                )
                return {"status": "ok"}
            logger.error("Charged event for unknown subscription %s", incoming_sub_id)
            await _write_admin_alert(
                db,
                "unknown_subscription_charged",
                subscription_id=incoming_sub_id,
                reason="subscription.charged for a subscription with no owner",
            )
            return {"status": "ok"}
        if incoming_sub_id in [str(x) for x in (user_doc.get("terminal_razorpay_subscription_ids") or [])]:
            logger.warning("Ignoring charged event for terminal subscription %s", incoming_sub_id)
            return {"status": "ok"}
        current_plan = _normalize_user_plan(user_doc)
        if matched_active and current_plan in {PlanType.Starter, PlanType.Pro}:
            cycle = _resolve_billing_cycle(notes.get("billing_cycle"), user_doc)
            if await _reject_plan_id_mismatch(db, entity, current_plan, cycle, user_doc["_id"]):
                return {"status": "ignored"}
            # Renewal of the same subscription: update period dates
            # the entity carries; keep stored ones it omits (clearing
            # current_end here would disable overdue reconciliation).
            period = _entity_period_fields(
                entity, event_created_at=event_created_at, charged=True
            )
            update_set: dict[str, Any] = {
                "subscription_status": "active",
                "billing_cycle": cycle,
                "last_billing_cycle": cycle,
                "subscription_last_charged_at": period["subscription_last_charged_at"],
            }
            for key in (
                "subscription_current_start",
                "subscription_current_end",
                "subscription_next_charge_at",
            ):
                if period[key] is not None:
                    update_set[key] = period[key]
            await db.users.update_one({"_id": user_doc["_id"]}, {"$set": update_set})
            await _restore_auto_deactivated_rules(db, user_doc["_id"], current_plan)
            return {"status": "ok"}
        # Pending first charge, or halted/paused restore: need the plan.
        notes_user = str(notes.get("user_id") or "")
        if notes_user and notes_user != str(user_doc["_id"]):
            logger.warning("Charged event notes.user_id does not match owner of %s", incoming_sub_id)
            return {"status": "ignored"}
        plan_value = (
            notes.get("plan")
            or (user_doc.get("pending_plan") if not matched_active else None)
            # Halted/paused restore with no notes plan: the plan the
            # user was on before downgrade is not stored separately;
            # notes normally carry it. Nothing safe to guess here.
        )
        plan_enum = get_plan_type(str(plan_value or ""))
        if plan_enum not in {PlanType.Starter, PlanType.Pro}:
            logger.warning("Charged event for inactive subscription %s without a paid plan", incoming_sub_id)
            return {"status": "ok"}
        billing_cycle = _resolve_billing_cycle(notes.get("billing_cycle"), user_doc)
        if await _reject_plan_id_mismatch(db, entity, plan_enum, billing_cycle, user_doc["_id"]):
            return {"status": "ignored"}
        await _promote_subscription(
            db, user_doc, plan_enum, billing_cycle, incoming_sub_id, entity,
            event_created_at=event_created_at, charged=True,
        )

    elif event_type == "subscription.pending":
        # Renewal payment failed; Razorpay keeps retrying. Keep paid
        # access during retries, marked past_due.
        if incoming_sub_id:
            result = await db.users.update_one(
                {"razorpay_subscription_id": incoming_sub_id},
                {"$set": {
                    "subscription_status": "past_due",
                    "subscription_status_at": datetime.now(timezone.utc),
                }},
            )
            if not getattr(result, "matched_count", 0):
                logger.warning("Pending (past_due) event for unknown subscription %s", incoming_sub_id)
        return {"status": "ok"}

    elif event_type == "payment.failed":
        payment_root = payload_root.get("payment") if isinstance(payload_root.get("payment"), dict) else {}
        payment = payment_root.get("entity") if isinstance(payment_root.get("entity"), dict) else {}
        failed_sub_id = str(payment.get("subscription_id") or "").strip()
        logger.warning(
            "Razorpay payment failed: payment_id=%s subscription_id=%s error_code=%s",
            payment.get("id"), failed_sub_id or None, payment.get("error_code"),
        )
        if failed_sub_id:
            # Only the active subscription goes past_due; a failed
            # first payment on a pending checkout must not mark the
            # still-current plan past due (pending id is not matched).
            await db.users.update_one(
                {"razorpay_subscription_id": failed_sub_id},
                {"$set": {
                    "subscription_status": "past_due",
                    "subscription_status_at": datetime.now(timezone.utc),
                    "last_payment_failed_at": datetime.now(timezone.utc),
                }},
            )
        return {"status": "ok"}

    elif event_type in (
        "subscription.cancelled",
        "subscription.expired",
        "subscription.completed",
        "subscription.halted",
        "subscription.paused",
    ):
        if not incoming_sub_id:
            return {"status": "ok"}
        user_doc = await db.users.find_one({"razorpay_subscription_id": incoming_sub_id})
        matched_active = user_doc is not None
        if user_doc is None:
            user_doc = await db.users.find_one({"pending_razorpay_subscription_id": incoming_sub_id})
        if user_doc is None:
            # A superseded subscription reaching a terminal state is
            # exactly what we wanted: drop it from the retry list and
            # tombstone it, without touching the current plan.
            owner = await db.users.find_one(
                {"superseded_razorpay_subscription_ids": incoming_sub_id}
            )
            if owner is not None:
                remaining = [
                    str(x) for x in (owner.get("superseded_razorpay_subscription_ids") or [])
                    if str(x) != incoming_sub_id
                ]
                owner_terminal = [
                    str(x) for x in (owner.get("terminal_razorpay_subscription_ids") or [])
                ]
                if incoming_sub_id not in owner_terminal:
                    owner_terminal.append(incoming_sub_id)
                await db.users.update_one(
                    {"_id": owner["_id"]},
                    {"$set": {
                        "superseded_razorpay_subscription_ids": remaining,
                        "terminal_razorpay_subscription_ids": owner_terminal,
                    }},
                )
                return {"status": "ok"}
            logger.warning("Terminal event for unknown subscription %s", incoming_sub_id)
            return {"status": "ok"}

        previous_plan = str(user_doc.get("plan") or "paid")
        terminal_ids = [str(x) for x in (user_doc.get("terminal_razorpay_subscription_ids") or [])]
        if incoming_sub_id not in terminal_ids:
            terminal_ids.append(incoming_sub_id)

        pending_sub_id = _pending_subscription_id(user_doc)
        is_pending_only = (
            not matched_active
            or (pending_sub_id == incoming_sub_id and _normalize_user_plan(user_doc) != PlanType.Free
                and str(user_doc.get("razorpay_subscription_id") or "") != incoming_sub_id)
        )
        if is_pending_only:
            # Cancelling a pending upgrade must not downgrade the
            # still-active plan.
            await db.users.update_one(
                {"_id": user_doc["_id"]},
                {"$set": {
                    "pending_plan": None,
                    "pending_plan_billing_cycle": None,
                    "pending_razorpay_subscription_id": None,
                    "checkout_initiated_at": None,
                    "terminal_razorpay_subscription_ids": terminal_ids,
                }},
            )
            return {"status": "ok"}

        # Active subscription ended/paused/halted: downgrade now.
        # paused/halted keep the subscription id so a later
        # subscription.resumed can restore the plan; terminal events
        # clear it and tombstone against replayed activations.
        keep_id = event_type in ("subscription.paused", "subscription.halted")
        downgrade_set: dict[str, Any] = {
            "plan": PlanType.Free.value,
            "dm_limit": get_plan_limits(PlanType.Free).get("dm_limit"),
            "razorpay_subscription_id": incoming_sub_id if keep_id else None,
            "billing_cycle": None,
            # Preserved so a resumed/charged restore (or a notes-less
            # webhook) keeps quarterly/yearly instead of monthly.
            "last_billing_cycle": (
                _valid_billing_cycle(user_doc.get("billing_cycle"))
                or _valid_billing_cycle(user_doc.get("last_billing_cycle"))
            ),
            "subscription_status": event_type.split(".")[-1],
            "terminal_razorpay_subscription_ids": terminal_ids if not keep_id else user_doc.get("terminal_razorpay_subscription_ids") or [],
            **_cleared_period_fields(),
        }
        # A distinct pending checkout (e.g. re-purchase after a halt)
        # must survive the old subscription's terminal event.
        if not pending_sub_id or pending_sub_id == incoming_sub_id:
            downgrade_set.update({
                "pending_plan": None,
                "pending_razorpay_subscription_id": None,
                "pending_plan_billing_cycle": None,
                "checkout_initiated_at": None,
            })
        await db.users.update_one(
            {"_id": user_doc["_id"]},
            {"$set": downgrade_set},
        )
        await _enforce_rule_limit(db, user_doc["_id"], PlanType.Free)

        if user_doc.get("email"):
            try:
                await send_subscription_expired_email(user_doc["email"], previous_plan)
            except Exception:
                logger.warning("Failed to send subscription expired email to %s", user_doc.get("email"))

    return {"status": "ok"}


def _iso_or_none(value: Any) -> str | None:
    parsed = _coerce_datetime(value)
    return parsed.isoformat() if parsed is not None else None


@router.get("/status")
async def get_billing_status(user=Depends(get_current_user), db=Depends(get_db)):
    # On-read expiry (60 min, Razorpay-checked): a paid-but-unwebhooked
    # upgrade is promoted here even if the background sweep has not run.
    # On-read overdue reconciliation likewise expires a paid plan whose
    # period + grace passed without a terminal webhook.
    if db is not None and hasattr(db, "users"):
        try:
            changed = await _clear_stale_pending_checkout(db, user)
            if await _expire_overdue_user(db, user, datetime.now(timezone.utc)):
                changed = True
            if changed:
                user = await db.users.find_one({"_id": user["_id"]}) or user
        except Exception:
            logger.exception("On-read pending expiry failed for user=%s", str(user.get("_id")))
    current_plan = _normalize_user_plan(user)
    pending_value = user.get("pending_plan")
    pending_plan = pending_value if pending_value in {PlanType.Starter.value, PlanType.Pro.value} else None
    current_billing_cycle = _normalize_billing_cycle(user.get("billing_cycle")) if user.get("billing_cycle") else None
    pending_billing_cycle = _normalize_billing_cycle(user.get("pending_plan_billing_cycle")) if user.get("pending_plan_billing_cycle") else None
    sub_id = user.get("razorpay_subscription_id") if current_plan != PlanType.Free else None
    is_active_paid = current_plan in {PlanType.Starter, PlanType.Pro} and bool(sub_id)

    is_sandbox = sandbox_active()
    return {
        "current_plan": current_plan.value,
        "pending_plan": pending_plan,
        "subscription_id": sub_id,
        "payment_provider": "sandbox" if (is_sandbox and user.get("is_test_account")) else "razorpay",
        "sandbox": is_sandbox,
        "is_test_account": bool(user.get("is_test_account", False)),
        "subscription_status": user.get("subscription_status"),
        "is_active_paid": is_active_paid,
        "is_checkout_pending": pending_plan is not None,
        "current_billing_cycle": current_billing_cycle,
        "pending_billing_cycle": pending_billing_cycle,
        "current_period_start": _iso_or_none(user.get("subscription_current_start")),
        "current_period_end": _iso_or_none(user.get("subscription_current_end")),
        "next_charge_at": _iso_or_none(user.get("subscription_next_charge_at")),
        "last_charged_at": _iso_or_none(user.get("subscription_last_charged_at")),
        "upgrade_notice": upgrade_notice_for({
            "current_plan": current_plan.value,
            "is_active_paid": is_active_paid,
        }),
    }


_PAYMENT_ID_RE = re.compile(r"^pay_[A-Za-z0-9]{6,40}$")


async def _payment_belongs_to_subscription(payment_id: str, sub_id: str) -> bool:
    """True if payment_id paid one of this subscription's invoices
    (checked with Razorpay, paginated)."""
    if not _is_razorpay_configured():
        raise HTTPException(status_code=503, detail="Payments are temporarily unavailable")
    auth = (settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET)
    skip = 0
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            while True:
                resp = await client.get(
                    "https://api.razorpay.com/v1/invoices",
                    params={"subscription_id": sub_id, "count": 100, "skip": skip},
                    auth=auth,
                )
                if resp.status_code != 200:
                    logger.warning("Razorpay invoice lookup for %s returned %s", sub_id, resp.status_code)
                    raise HTTPException(status_code=502, detail="Could not verify payment. Please try again later.")
                items = (resp.json() or {}).get("items") or []
                if any(str(item.get("payment_id") or "") == payment_id for item in items):
                    return True
                if len(items) < 100 or skip >= 1000:
                    return False
                skip += 100
    except httpx.RequestError as exc:
        logger.warning("Razorpay invoice lookup for %s failed: %s", sub_id, type(exc).__name__)
        raise HTTPException(status_code=502, detail="Could not verify payment. Please try again later.")


@router.post("/refund")
@limiter.limit("5/minute")
async def request_refund(
    request: Request,
    data: RefundRequest,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    current_plan = _normalize_user_plan(user)

    # Free plan users have nothing to refund
    if current_plan == PlanType.Free:
        raise HTTPException(status_code=400, detail="No active paid subscription found to refund.")

    # Require a reason
    reason = data.reason.strip()[:500]
    if not reason:
        raise HTTPException(status_code=400, detail="Please provide a reason for your refund request.")

    payment_id = (data.payment_id or "").strip() or None
    if payment_id:
        sub_id = str(user.get("razorpay_subscription_id") or "").strip()
        if not _PAYMENT_ID_RE.match(payment_id) or not sub_id:
            raise HTTPException(status_code=400, detail="Payment not found for your subscription.")
        # Sandbox mock subscriptions have no Razorpay invoices; the
        # ownership check is a no-op there (non-prod, fail-closed).
        if not sub_id.startswith("sub_sandbox_"):
            if not await _payment_belongs_to_subscription(payment_id, sub_id):
                raise HTTPException(status_code=400, detail="Payment not found for your subscription.")
    existing = await db.refund_requests.find_one(
        {"user_id": str(user["_id"]), "payment_id": payment_id, "status": "pending"}
    )
    if existing:
        return {"message": "Refund request already submitted. We will review and respond within 5 business days."}

    await db.refund_requests.insert_one({
        "user_id": str(user["_id"]),
        "email": user.get("email"),
        "plan": user.get("plan"),
        "reason": reason,
        "payment_id": payment_id,
        "subscription_id": user.get("razorpay_subscription_id"),
        "status": "pending",
        "created_at": datetime.now(timezone.utc),
    })
    return {"message": "Refund request submitted. We will review and respond within 5 business days."}