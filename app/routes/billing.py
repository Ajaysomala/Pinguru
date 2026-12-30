import hashlib
import hmac
import json
import logging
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
from app.services.email import send_subscription_expired_email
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


def _normalize_billing_cycle(value: str | None, *, strict: bool = False) -> str:
    normalized = (value or "monthly").strip().lower()
    aliases = {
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
    if normalized not in aliases:
        if strict:
            raise HTTPException(status_code=400, detail="Invalid billing cycle")
        return "monthly"
    return aliases[normalized]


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


async def _cancel_razorpay_subscription(sub_id: str) -> bool:
    """Best-effort provider cancel. True if cancelled/already gone/unconfigured."""
    if not sub_id or str(sub_id).startswith("sub_sandbox_"):
        # Sandbox mock subscriptions exist only in our database; never
        # send them to Razorpay.
        return True
    if not _is_razorpay_configured():
        return True
    auth = (settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET)
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.razorpay.com/v1/subscriptions/{quote(str(sub_id), safe='')}/cancel",
                auth=auth,
            )
    except httpx.RequestError as exc:
        logger.warning("Failed to cancel Razorpay subscription %s: %s", sub_id, exc)
        return False
    if resp.status_code >= 400 and resp.status_code != 404:
        logger.warning("Razorpay cancellation returned %s: %s", resp.status_code, resp.text)
        return False
    return True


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
        for rule in excess:
            await rules_col.update_one(
                {"_id": rule.get("_id")}, {"$set": {"is_active": False}}
            )
        if excess:
            logger.info(
                "Deactivated %d excess rules for user=%s after downgrade to %s",
                len(excess), user_id, plan.value,
            )
    except Exception:
        logger.exception("Failed to enforce rule limit for user=%s", user_id)


async def _retry_superseded_cancellations(db, user: dict[str, Any]) -> list[str]:
    """Cancel subscriptions superseded by a newer activation.

    Ids live in ``superseded_razorpay_subscription_ids`` until the
    provider confirms cancellation, so a failed cancel (or a crash
    between promoting the new subscription and cancelling the old one)
    is retried on the next checkout/activation instead of silently
    double-billing. Returns the ids still awaiting cancellation.
    """
    pending = [str(x) for x in (user.get("superseded_razorpay_subscription_ids") or []) if x]
    if not pending:
        return []
    still_pending: list[str] = []
    terminal_ids = [str(x) for x in (user.get("terminal_razorpay_subscription_ids") or [])]
    for sub_id in pending:
        if await _cancel_razorpay_subscription(sub_id):
            if sub_id not in terminal_ids:
                terminal_ids.append(sub_id)
        else:
            still_pending.append(sub_id)
            logger.warning(
                "Superseded Razorpay subscription %s for user=%s still "
                "not cancelled; will retry", sub_id, str(user.get("_id")),
            )
    if still_pending != pending or terminal_ids != [
        str(x) for x in (user.get("terminal_razorpay_subscription_ids") or [])
    ]:
        await db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {
                "superseded_razorpay_subscription_ids": still_pending,
                "terminal_razorpay_subscription_ids": terminal_ids,
            }},
        )
        user["superseded_razorpay_subscription_ids"] = still_pending
        user["terminal_razorpay_subscription_ids"] = terminal_ids
    return still_pending


async def _clear_stale_pending_checkout(db, user: dict[str, Any]) -> bool:
    pending_plan = user.get("pending_plan")
    if pending_plan not in {PlanType.Starter.value, PlanType.Pro.value}:
        return False

    initiated_at = user.get("checkout_initiated_at")
    if not initiated_at:
        return False

    if isinstance(initiated_at, str):
        try:
            initiated_at = datetime.fromisoformat(initiated_at)
        except ValueError:
            return False
    if initiated_at.tzinfo is None:
        initiated_at = initiated_at.replace(tzinfo=timezone.utc)

    age_minutes = (datetime.now(timezone.utc) - initiated_at).total_seconds() / 60
    if age_minutes <= 30:
        return False

    pending_sub_id = _pending_subscription_id(user)
    if pending_sub_id and not await _cancel_razorpay_subscription(pending_sub_id):
        # Do not orphan a still-payable subscription at the provider:
        # keep the pending checkout recorded (with the failed
        # cancellation noted) so the next checkout attempt retries the
        # cancel instead of clearing local state while Razorpay can
        # still charge the stale subscription.
        await db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {
                "pending_cancellation_failed_at": datetime.now(timezone.utc),
                "pending_cancellation_subscription_id": pending_sub_id,
            }},
        )
        logger.warning(
            "Stale pending checkout NOT cleared for user=%s: Razorpay "
            "cancellation of %s failed; will retry",
            str(user.get("_id")), pending_sub_id,
        )
        return False
    await db.users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "pending_plan": None,
                "pending_plan_billing_cycle": None,
                "pending_razorpay_subscription_id": None,
                "checkout_initiated_at": None,
                "pending_cancellation_failed_at": None,
                "pending_cancellation_subscription_id": None,
            }
        },
    )
    if pending_sub_id and _normalize_user_plan(user) == PlanType.Free:
        await db.users.update_one(
            {"_id": user["_id"], "razorpay_subscription_id": pending_sub_id, "plan": PlanType.Free.value},
            {"$set": {"razorpay_subscription_id": None}},
        )
    logger.info("Auto-cleared stale pending checkout for user=%s", str(user.get("_id")))
    return True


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


async def _process_razorpay_event(db, event: dict[str, Any], event_type: str) -> dict[str, Any]:
    """Apply one claimed Razorpay event. Must stay idempotent: a retry
    after a mid-processing crash re-runs this from the top."""
    payload_root = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    sub_root = payload_root.get("subscription") if isinstance(payload_root.get("subscription"), dict) else {}
    entity = sub_root.get("entity") if isinstance(sub_root.get("entity"), dict) else {}
    notes = entity.get("notes") if isinstance(entity.get("notes"), dict) else {}
    incoming_sub_id = str(entity.get("id") or "")

    if event_type in ("subscription.activated", "subscription.resumed"):
        user_id = notes.get("user_id")
        plan_str = notes.get("plan")
        billing_cycle = _normalize_billing_cycle(notes.get("billing_cycle"))
        if not (user_id and plan_str and incoming_sub_id):
            return {"status": "ignored"}
        plan_enum = get_plan_type(plan_str)
        if plan_enum not in {PlanType.Starter, PlanType.Pro}:
            logger.warning("Ignoring unsupported plan in webhook notes: %s", plan_str)
            return {"status": "ignored"}
        # Entity must look like a live subscription for the claimed plan.
        entity_status = str(entity.get("status") or "").lower()
        if entity_status and entity_status not in {"active", "authenticated"}:
            logger.warning("Ignoring activation with entity status=%s", entity_status)
            return {"status": "ignored"}
        entity_plan_id = str(entity.get("plan_id") or "")
        expected_plan_id = _resolve_razorpay_plan_id(plan_enum, billing_cycle)
        if entity_plan_id and expected_plan_id and entity_plan_id != expected_plan_id:
            logger.warning("Ignoring activation: plan_id mismatch entity=%s expected=%s", entity_plan_id, expected_plan_id)
            return {"status": "ignored"}
        try:
            user_object_id = ObjectId(user_id)
        except (InvalidId, TypeError):
            logger.warning("Ignoring webhook with invalid user id: %s", user_id)
            return {"status": "ignored"}
        user_doc = await db.users.find_one({"_id": user_object_id})
        if not user_doc:
            logger.warning("Webhook for unknown user id: %s", user_id)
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
            logger.warning(
                "Ignoring activation with no pending/active match user=%s incoming=%s",
                user_id, incoming_sub_id,
            )
            return {"status": "ignored"}

        # Any previous subscription distinct from the incoming one is
        # superseded — including a halted/paused one kept in
        # razorpay_subscription_id while the plan was downgraded to
        # free. Previously the free-plan case skipped cancellation, so
        # buying again after a halt left the old subscription payable
        # (double billing if it later resumed/charged).
        superseded_ids = [
            str(x) for x in (user_doc.get("superseded_razorpay_subscription_ids") or []) if x
        ]
        if active_sub_id and active_sub_id != incoming_sub_id and active_sub_id not in superseded_ids:
            superseded_ids.append(active_sub_id)

        update_set = {
            "plan": plan_enum.value,
            "dm_limit": get_plan_limits(plan_enum).get("dm_limit"),
            "razorpay_subscription_id": incoming_sub_id,
            "pending_plan": None,
            "pending_razorpay_subscription_id": None,
            "billing_cycle": billing_cycle,
            "pending_plan_billing_cycle": None,
            "checkout_initiated_at": None,
            "pending_cancellation_failed_at": None,
            "pending_cancellation_subscription_id": None,
            "subscription_status": entity_status or "active",
            # Persisted in the same write as promotion: if we crash
            # before cancelling, the retry (active-match) still sees
            # the superseded ids and cancels them.
            "superseded_razorpay_subscription_ids": superseded_ids,
        }
        if entity.get("current_end"):
            try:
                update_set["subscription_current_end"] = datetime.fromtimestamp(
                    int(entity["current_end"]), tz=timezone.utc
                )
            except (TypeError, ValueError, OverflowError):
                pass
        await db.users.update_one({"_id": user_object_id}, {"$set": update_set})

        if superseded_ids:
            await _retry_superseded_cancellations(
                db,
                {**user_doc,
                 "superseded_razorpay_subscription_ids": superseded_ids,
                 "terminal_razorpay_subscription_ids": terminal_ids},
            )

    elif event_type == "subscription.charged":
        # Renewal charge succeeded. Only the active subscription may be
        # marked charged; a halted/paused plan is restored by
        # subscription.resumed, not by a stray charged event.
        if not incoming_sub_id:
            return {"status": "ok"}
        user_doc = await db.users.find_one({"razorpay_subscription_id": incoming_sub_id})
        if user_doc is None or _normalize_user_plan(user_doc) == PlanType.Free:
            logger.warning("Charged event for unknown/inactive subscription %s", incoming_sub_id)
            return {"status": "ok"}
        update_set = {
            "subscription_status": "active",
            "subscription_last_charged_at": datetime.now(timezone.utc),
        }
        if entity.get("current_end"):
            try:
                update_set["subscription_current_end"] = datetime.fromtimestamp(
                    int(entity["current_end"]), tz=timezone.utc
                )
            except (TypeError, ValueError, OverflowError):
                pass
        await db.users.update_one({"_id": user_doc["_id"]}, {"$set": update_set})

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
            "subscription_status": event_type.split(".")[-1],
            "terminal_razorpay_subscription_ids": terminal_ids if not keep_id else user_doc.get("terminal_razorpay_subscription_ids") or [],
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


@router.get("/status")
async def get_billing_status(user=Depends(get_current_user)):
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
    }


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
        "status": "pending",
        "created_at": datetime.now(timezone.utc),
    })
    return {"message": "Refund request submitted. We will review and respond within 5 business days."}