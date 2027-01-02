"""Sandbox-only testing endpoints.

Every endpoint 404s unless sandbox_active() (ENVIRONMENT in
{development, staging, test} AND SANDBOX_MODE=true). Production also
refuses to boot with SANDBOX_MODE set, so this surface cannot exist
there. See docs/SANDBOX_TESTING.md and docs/INSTAGRAM_TESTING.md.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.requests import Request as StarletteRequest

from app.config import sandbox_active, settings
from app.database import get_db
from app.models.models import PlanType, get_plan_type
from app.routes.auth import (
    _client_ip,
    _is_login_locked_for_email_ip,
    _record_failed_login_attempt,
    get_current_user,
    sandbox_test_login_response,
)
from app.security import limiter
from app.services.sandbox import (
    TEST_EMAIL_DOMAIN,
    TEST_OTP,
    audit_sandbox,
    build_razorpay_event,
    effective_razorpay_webhook_secret,
    is_test_email,
    plan_for_test_email,
    provision_test_user,
    require_sandbox,
    sandbox_card_matches,
    seed_demo_data,
)

router = APIRouter()
logger = logging.getLogger(__name__)

SIMULATABLE_BILLING_EVENTS = {
    "subscription.activated",
    "subscription.charged",
    "subscription.halted",
    "subscription.paused",
    "subscription.resumed",
    "subscription.cancelled",
    "subscription.completed",
    "subscription.expired",
    "subscription.pending",
    "payment.failed",
}


class TestLoginRequest(BaseModel):
    email: str = Field(max_length=320)
    otp: str = Field(max_length=16)


class SandboxPayRequest(BaseModel):
    subscription_id: str | None = Field(default=None, max_length=128)
    card_number: str = Field(max_length=32)
    expiry: str = Field(max_length=16)
    cvv: str = Field(max_length=8)
    cardholder_name: str | None = Field(default=None, max_length=100)


class BillingSimulateRequest(BaseModel):
    event_type: str = Field(max_length=64)
    # Only used for subscription.activated when there is no pending
    # checkout (defaults to the pending plan, else Starter).
    plan: str | None = Field(default=None, max_length=32)
    billing_cycle: str | None = Field(default=None, max_length=32)


class InstagramSimulateRequest(BaseModel):
    event_type: str = Field(default="comment", max_length=32)  # comment | dm | story_reply
    text: str = Field(default="LINK", max_length=1000)
    commenter_username: str = Field(default="sandbox.fan.one", max_length=100)
    commenter_id: str = Field(default="sandbox_fan_1", max_length=100)
    media_id: str = Field(default="sandbox_media_1", max_length=200)


def _require_test_user(user: dict[str, Any]) -> None:
    require_sandbox()
    if not user.get("is_test_account"):
        raise HTTPException(status_code=403, detail="Sandbox endpoints are for test accounts only")


async def _dispatch_razorpay_event(db, event: dict[str, Any]) -> dict[str, Any]:
    """Run a simulated event through the REAL Razorpay webhook handler.

    The payload is signed exactly like Razorpay would sign it, so the
    handler's signature check, dedup ledger, pending/active matching,
    tombstones, and plan transitions all execute for real.
    """
    from app.routes.billing import razorpay_webhook

    raw_body = json.dumps(event, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(
        effective_razorpay_webhook_secret().encode(), raw_body, hashlib.sha256
    ).hexdigest()
    headers = [
        (b"x-razorpay-signature", signature.encode()),
        (b"x-razorpay-event-id", f"evt_sandbox_{secrets.token_hex(8)}".encode()),
        (b"content-type", b"application/json"),
    ]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/billing/razorpay-webhook",
        "headers": headers,
        "query_string": b"",
    }

    async def receive():
        return {"type": "http.request", "body": raw_body, "more_body": False}

    request = StarletteRequest(scope, receive)
    return await razorpay_webhook(request=request, db=db)


@router.get("/status")
async def sandbox_status():
    """Frontend banner/panel discovery. 404 outside sandbox mode."""
    require_sandbox()
    return {
        "sandbox": True,
        "environment": str(settings.ENVIRONMENT).strip().lower(),
        "test_email_domain": TEST_EMAIL_DOMAIN,
        "test_accounts": [
            {"email": f"free@{TEST_EMAIL_DOMAIN}", "plan": "free"},
            {"email": f"starter@{TEST_EMAIL_DOMAIN}", "plan": "starter"},
            {"email": f"pro@{TEST_EMAIL_DOMAIN}", "plan": "pro"},
        ],
        "payment_provider": "sandbox",
        "test_card_last4": "7878",
    }


@router.post("/test-login")
@limiter.limit("5/minute")
async def test_login(request: Request, data: TestLoginRequest, db=Depends(get_db)):
    require_sandbox()
    email = str(data.email or "").strip().lower()
    client_ip = _client_ip(request)
    if not is_test_email(email):
        raise HTTPException(status_code=400, detail="Use a sandbox test email")
    if await _is_login_locked_for_email_ip(db, email, client_ip):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    if not hmac.compare_digest(str(data.otp or "").strip(), TEST_OTP):
        await _record_failed_login_attempt(db, email, client_ip)
        await audit_sandbox(db, "test_login_failed", email=email, ip=client_ip, success=False)
        raise HTTPException(status_code=400, detail="Invalid verification code")
    return await sandbox_test_login_response(db, email, client_ip)


@router.post("/seed")
@limiter.limit("10/minute")
async def seed(request: Request, user=Depends(get_current_user), db=Depends(get_db)):
    _require_test_user(user)
    created = await seed_demo_data(db, user)
    await audit_sandbox(db, "seed_demo", email=user.get("email"), user_id=user["_id"], meta=created)
    return {"seeded": created}


@router.post("/reset")
@limiter.limit("10/minute")
async def reset(request: Request, user=Depends(get_current_user), db=Depends(get_db)):
    """Reset the test account to the plan implied by its email + reseed."""
    _require_test_user(user)
    refreshed = await provision_test_user(db, user["email"])
    created = await seed_demo_data(db, refreshed)
    await audit_sandbox(db, "reset_test_account", email=user.get("email"), user_id=user["_id"])
    return {
        "plan": get_plan_type(refreshed.get("plan", PlanType.Free)).value,
        "seeded": created,
    }


@router.post("/pay")
@limiter.limit("10/minute")
async def sandbox_pay(
    request: Request,
    data: SandboxPayRequest,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Complete a pending sandbox checkout with the sandbox test card.

    Card values are compared in memory only — never stored or logged.
    On success the real billing webhook handler processes
    subscription.activated + subscription.charged, so plan activation
    follows exactly the production code path.
    """
    _require_test_user(user)
    pending_sub_id = str(user.get("pending_razorpay_subscription_id") or "")
    requested_sub_id = str(data.subscription_id or "").strip()
    if requested_sub_id and pending_sub_id and requested_sub_id != pending_sub_id:
        raise HTTPException(status_code=409, detail="Subscription does not match the pending checkout")
    sub_id = pending_sub_id or requested_sub_id
    if not sub_id or not sub_id.startswith("sub_sandbox_"):
        raise HTTPException(status_code=400, detail="No pending sandbox checkout. Start checkout first.")
    pending_plan = get_plan_type(user.get("pending_plan") or "")
    if pending_plan not in (PlanType.Starter, PlanType.Pro):
        raise HTTPException(status_code=400, detail="No pending sandbox checkout. Start checkout first.")
    billing_cycle = str(user.get("pending_plan_billing_cycle") or "monthly")

    if not sandbox_card_matches(data.card_number, data.expiry, data.cvv):
        await audit_sandbox(
            db, "sandbox_payment_declined", email=user.get("email"),
            user_id=user["_id"], ip=_client_ip(request), success=False,
            meta={"plan": pending_plan.value},
        )
        raise HTTPException(
            status_code=402,
            detail="Card declined. Use the sandbox test card (see docs/SANDBOX_TESTING.md).",
        )

    from app.routes.billing import _resolve_razorpay_plan_id, get_billing_status

    plan_id = _resolve_razorpay_plan_id(pending_plan, billing_cycle)
    for event_type in ("subscription.activated", "subscription.charged"):
        event = build_razorpay_event(
            event_type=event_type,
            subscription_id=sub_id,
            user=user,
            plan=pending_plan,
            billing_cycle=billing_cycle,
            plan_id=plan_id,
        )
        await _dispatch_razorpay_event(db, event)

    refreshed = await db.users.find_one({"_id": user["_id"]}) or user
    await audit_sandbox(
        db, "sandbox_payment_succeeded", email=user.get("email"),
        user_id=user["_id"], ip=_client_ip(request),
        meta={"plan": pending_plan.value, "billing_cycle": billing_cycle},
    )
    status = await get_billing_status(user=refreshed, db=db)
    return {"status": "paid", "provider": "sandbox", "billing": status}


@router.post("/billing/simulate-webhook")
@limiter.limit("20/minute")
async def simulate_billing_webhook(
    request: Request,
    data: BillingSimulateRequest,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Fire a Razorpay-style subscription event through the real handler."""
    _require_test_user(user)
    event_type = str(data.event_type or "").strip().lower()
    if event_type not in SIMULATABLE_BILLING_EVENTS:
        raise HTTPException(
            status_code=400,
            detail=f"event_type must be one of {sorted(SIMULATABLE_BILLING_EVENTS)}",
        )

    pending_sub_id = str(user.get("pending_razorpay_subscription_id") or "")
    active_sub_id = str(user.get("razorpay_subscription_id") or "")
    if event_type == "subscription.activated":
        sub_id = pending_sub_id or active_sub_id
        plan = get_plan_type(data.plan or user.get("pending_plan") or PlanType.Starter.value)
        if plan not in (PlanType.Starter, PlanType.Pro):
            plan = PlanType.Starter
        billing_cycle = str(data.billing_cycle or user.get("pending_plan_billing_cycle") or "monthly")
        if not sub_id:
            # No checkout in flight: mint a pending sandbox checkout so
            # activation still goes through pending-match validation.
            from app.routes.billing import _claim_pending_checkout
            from app.services.sandbox import new_sandbox_subscription_id

            sub_id = new_sandbox_subscription_id()
            await _claim_pending_checkout(db, user, sub_id, plan, billing_cycle)
            user = await db.users.find_one({"_id": user["_id"]}) or user
    else:
        sub_id = active_sub_id or pending_sub_id
        plan = get_plan_type(user.get("plan") or user.get("pending_plan") or "")
        if plan not in (PlanType.Starter, PlanType.Pro):
            # e.g. resumed after halted downgraded the account: restore
            # the plan the test email implies.
            plan = plan_for_test_email(user.get("email") or "")
        if plan not in (PlanType.Starter, PlanType.Pro):
            plan = PlanType.Starter
        billing_cycle = str(
            data.billing_cycle
            or user.get("billing_cycle")
            or user.get("last_billing_cycle")
            or "monthly"
        )
    if not sub_id:
        raise HTTPException(status_code=400, detail="No subscription to simulate against. Start checkout or log in as starter@/pro@ first.")

    from app.routes.billing import _resolve_razorpay_plan_id, get_billing_status

    event = build_razorpay_event(
        event_type=event_type,
        subscription_id=sub_id,
        user=user,
        plan=plan,
        billing_cycle=billing_cycle,
        plan_id=_resolve_razorpay_plan_id(plan, billing_cycle),
    )
    result = await _dispatch_razorpay_event(db, event)
    refreshed = await db.users.find_one({"_id": user["_id"]}) or user
    await audit_sandbox(
        db, "simulate_billing_webhook", email=user.get("email"),
        user_id=user["_id"], ip=_client_ip(request), meta={"event_type": event_type},
    )
    return {
        "status": "simulated",
        "event_type": event_type,
        "handler_result": result,
        "billing": await get_billing_status(user=refreshed, db=db),
    }


@router.post("/instagram/simulate")
@limiter.limit("20/minute")
async def simulate_instagram_event(
    request: Request,
    data: InstagramSimulateRequest,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Fire a fake Instagram comment/DM into the real webhook pipeline.

    Scoped to the caller's own (test) Instagram account id, processed
    synchronously through _process_webhook_payload (dedup, rule
    matching, follow-gate, lead capture, DM logging all real). Sends
    are short-circuited for sandbox tokens, so no Meta call is made.
    """
    _require_test_user(user)
    ig_account_id = str(user.get("instagram_user_id") or "")
    if not ig_account_id:
        raise HTTPException(status_code=400, detail="Test account has no sandbox Instagram id; re-login to reseed")
    event_type = str(data.event_type or "comment").strip().lower()
    now = int(time.time())
    unique = secrets.token_hex(6)

    if event_type == "comment":
        payload = {
            "object": "instagram",
            "entry": [{
                "id": ig_account_id,
                "time": now,
                "changes": [{
                    "field": "comments",
                    "value": {
                        "from": {"id": data.commenter_id, "username": data.commenter_username},
                        "text": data.text,
                        "comment_id": f"sandbox_comment_{unique}",
                        "media": {"id": data.media_id, "media_product_type": "FEED"},
                    },
                }],
            }],
        }
    elif event_type in ("dm", "story_reply"):
        message: dict[str, Any] = {"mid": f"sandbox_mid_{unique}", "text": data.text}
        if event_type == "story_reply":
            message["is_story_reply"] = True
        payload = {
            "object": "instagram",
            "entry": [{
                "id": ig_account_id,
                "time": now,
                "messaging": [{
                    "sender": {"id": data.commenter_id},
                    "recipient": {"id": ig_account_id},
                    "timestamp": now,
                    "message": message,
                }],
            }],
        }
    else:
        raise HTTPException(status_code=400, detail="event_type must be comment, dm, or story_reply")

    from app.routes.webhook import _compute_signature, _process_webhook_payload

    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    # Signed like a real Meta delivery (header returned for inspection);
    # processing itself is the identical pipeline the webhook route runs.
    signature_header = f"sha256={_compute_signature(raw_body)}"
    result = await _process_webhook_payload(db, payload, raw_body)

    recent_logs = []
    try:
        cursor = db.dm_logs.find({"user_id": str(user["_id"])})
        try:
            cursor = cursor.sort("sent_at", -1)
        except Exception:
            pass
        for log in await cursor.to_list(5):
            recent_logs.append({
                "recipient_ig_id": log.get("recipient_ig_id"),
                "message_sent": log.get("message_sent"),
                "status": log.get("status"),
                "trigger_type": str(log.get("trigger_type") or ""),
            })
    except Exception:
        logger.exception("Failed to read recent dm_logs for sandbox simulator")

    await audit_sandbox(
        db, "simulate_instagram_event", email=user.get("email"),
        user_id=user["_id"], ip=_client_ip(request),
        meta={"event_type": event_type, **result},
    )
    return {
        "status": "simulated",
        "event_type": event_type,
        "signature_header": signature_header,
        "payload": payload,
        "recent_dm_logs": recent_logs,
        **result,
    }
