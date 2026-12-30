"""WhatsApp handoff API.

Lets a creator continue a conversation on WhatsApp with leads whose phone
number was captured in Instagram DMs (Starter/Pro, same gating as phone
capture). Delivery uses the WhatsApp Cloud API when configured and falls
back to wa.me deep links otherwise — see app/services/whatsapp.py.

Only contacts who provided their number through lead capture (opt-in) can
be messaged through these endpoints.
"""

import hashlib
import hmac
import logging
import re
from datetime import datetime, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from app.config import settings
from app.database import get_db
from app.models.models import get_plan_limits, get_plan_type
from app.routes.auth import get_current_user
from app.services.whatsapp import (
    WhatsAppNotConfiguredError,
    WhatsAppSendError,
    build_wa_link,
    cloud_api_configured,
    normalize_phone,
    send_whatsapp_message,
)

router = APIRouter()
logger = logging.getLogger(__name__)

DEFAULT_MESSAGE_TEMPLATE = (
    "Hi {{name}}! Thanks for your interest. "
    "Continuing our chat here on WhatsApp."
)
_SEND_COOLDOWN_SECONDS = 60


class WhatsAppSettingsUpdate(BaseModel):
    enabled: bool | None = None
    business_number: str | None = None
    default_message_template: str | None = None
    auto_handoff_enabled: bool | None = None


class WhatsAppSendRequest(BaseModel):
    message: str | None = None


def _require_whatsapp_plan(user: dict) -> None:
    plan_limits = get_plan_limits(get_plan_type(user.get("plan", "free")))
    if not plan_limits.get("whatsapp_handoff"):
        raise HTTPException(
            status_code=403,
            detail="WhatsApp handoff is available on Starter and Pro plans. Upgrade your plan.",
        )


def _user_settings(user: dict) -> dict:
    stored = user.get("whatsapp_settings") or {}
    if not isinstance(stored, dict):
        stored = {}
    return {
        "enabled": bool(stored.get("enabled", True)),
        "business_number": stored.get("business_number") or None,
        "default_message_template": (
            stored.get("default_message_template") or DEFAULT_MESSAGE_TEMPLATE
        ),
        "auto_handoff_enabled": bool(stored.get("auto_handoff_enabled", False)),
        "cloud_api_configured": cloud_api_configured(),
    }


def _contact_whatsapp_number(contact: dict) -> str | None:
    """Normalized WhatsApp number, deriving from legacy captured_phone."""
    return normalize_phone(contact.get("whatsapp_number")) or normalize_phone(
        contact.get("captured_phone")
    )


def _contact_opted_in(contact: dict) -> bool:
    # New captures set whatsapp_opt_in explicitly. Legacy contacts who gave
    # their number through phone capture are treated as opted in too.
    if contact.get("whatsapp_opt_in"):
        return True
    return bool(contact.get("captured_phone"))


def _render_message(template: str, contact: dict) -> str:
    name = (
        str(contact.get("display_name") or "").strip()
        or str(contact.get("ig_username") or "").strip()
        or "there"
    )
    username = str(contact.get("ig_username") or "").strip()
    return (
        template.replace("{{name}}", name)
        .replace("{name}", name)
        .replace("{{username}}", username)
        .replace("{username}", username)
        .strip()
    )


def _serialize_lead(contact: dict, user_settings: dict) -> dict:
    number = _contact_whatsapp_number(contact)
    message = _render_message(user_settings["default_message_template"], contact)
    return {
        "id": str(contact.get("_id")),
        "ig_user_id": contact.get("ig_user_id"),
        "ig_username": contact.get("ig_username"),
        "display_name": contact.get("display_name"),
        "captured_phone": contact.get("captured_phone"),
        "whatsapp_number": number,
        "whatsapp_opt_in": _contact_opted_in(contact),
        "whatsapp_handoff_status": contact.get("whatsapp_handoff_status")
        or ("ready" if number else None),
        "whatsapp_handoff_at": contact.get("whatsapp_handoff_at"),
        "whatsapp_last_message_at": contact.get("whatsapp_last_message_at"),
        "whatsapp_last_inbound_at": contact.get("whatsapp_last_inbound_at"),
        "phone_captured_at": contact.get("phone_captured_at"),
        "tags": contact.get("tags") or [],
        "wa_link": build_wa_link(number, message) if number else None,
    }


async def _get_owned_contact(db, user: dict, contact_id: str) -> dict:
    if not ObjectId.is_valid(contact_id):
        raise HTTPException(status_code=400, detail="Invalid contact ID")
    contact = await db.contacts.find_one(
        {"_id": ObjectId(contact_id), "user_id": str(user["_id"])}
    )
    if not contact:
        raise HTTPException(status_code=404, detail="Contact not found")
    return contact


def _require_opted_in_lead(contact: dict) -> str:
    number = _contact_whatsapp_number(contact)
    if not number:
        raise HTTPException(
            status_code=422,
            detail="This contact has no captured phone/WhatsApp number yet",
        )
    if not _contact_opted_in(contact):
        raise HTTPException(
            status_code=403,
            detail="This contact has not opted in to WhatsApp messages",
        )
    return number


# ── Settings ──────────────────────────────────────────────────────────────────


@router.get("/settings")
async def get_whatsapp_settings(user=Depends(get_current_user)):
    _require_whatsapp_plan(user)
    return {"settings": _user_settings(user)}


@router.put("/settings")
async def update_whatsapp_settings(
    data: WhatsAppSettingsUpdate,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    _require_whatsapp_plan(user)
    current = _user_settings(user)
    updated = {
        "enabled": current["enabled"],
        "business_number": current["business_number"],
        "default_message_template": current["default_message_template"],
        "auto_handoff_enabled": current["auto_handoff_enabled"],
    }
    if data.enabled is not None:
        updated["enabled"] = bool(data.enabled)
    if data.auto_handoff_enabled is not None:
        updated["auto_handoff_enabled"] = bool(data.auto_handoff_enabled)
    if data.business_number is not None:
        raw_number = data.business_number.strip()
        if raw_number:
            normalized = normalize_phone(raw_number)
            if not normalized:
                raise HTTPException(status_code=422, detail="Invalid WhatsApp business number")
            updated["business_number"] = normalized
        else:
            updated["business_number"] = None
    if data.default_message_template is not None:
        template = re.sub(r"<[^>]+>", "", data.default_message_template).strip()
        if not template:
            raise HTTPException(status_code=422, detail="default_message_template must not be empty")
        if len(template) > 1000:
            raise HTTPException(
                status_code=422,
                detail="default_message_template must be 1000 characters or fewer",
            )
        updated["default_message_template"] = template

    await db.users.update_one(
        {"_id": user["_id"]}, {"$set": {"whatsapp_settings": updated}}
    )
    return {"settings": {**updated, "cloud_api_configured": cloud_api_configured()}}


# ── Leads ─────────────────────────────────────────────────────────────────────


@router.get("/leads")
async def list_whatsapp_leads(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Contacts with a captured number, ready for WhatsApp handoff."""
    _require_whatsapp_plan(user)
    page = page if isinstance(page, int) and page >= 1 else 1
    limit = limit if isinstance(limit, int) and 1 <= limit <= 100 else 20
    user_id = str(user["_id"])
    query = {
        "user_id": user_id,
        "$or": [
            {"whatsapp_number": {"$nin": [None, ""]}},
            {"captured_phone": {"$nin": [None, ""]}},
        ],
    }
    total = await db.contacts.count_documents(query)
    cursor = (
        db.contacts.find(query)
        .sort("phone_captured_at", -1)
        .skip((page - 1) * limit)
        .limit(limit)
    )
    user_settings = _user_settings(user)
    leads = []
    async for contact in cursor:
        if _contact_whatsapp_number(contact):
            leads.append(_serialize_lead(contact, user_settings))
    return {"leads": leads, "total": total, "page": page, "limit": limit}


@router.get("/contacts/{contact_id}/handoff-link")
@router.post("/contacts/{contact_id}/handoff-link")
async def get_handoff_link(
    contact_id: str,
    message: str | None = Query(None),
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Generate a wa.me link to continue this lead's chat on WhatsApp."""
    _require_whatsapp_plan(user)
    contact = await _get_owned_contact(db, user, contact_id)
    number = _require_opted_in_lead(contact)
    user_settings = _user_settings(user)
    text = (message.strip() if isinstance(message, str) else "") or _render_message(
        user_settings["default_message_template"], contact
    )
    now = datetime.now(timezone.utc)
    await db.contacts.update_one(
        {"_id": contact["_id"]},
        {
            "$set": {
                "whatsapp_number": number,
                "whatsapp_opt_in": True,
                "whatsapp_handoff_status": "link_generated",
                "whatsapp_handoff_at": now,
            }
        },
    )
    return {
        "contact_id": str(contact["_id"]),
        "whatsapp_number": number,
        "message": text,
        "wa_link": build_wa_link(number, text),
        "cloud_api_configured": cloud_api_configured(),
    }


@router.post("/contacts/{contact_id}/send")
async def send_whatsapp_to_lead(
    contact_id: str,
    data: WhatsAppSendRequest | None = None,
    user=Depends(get_current_user),
    db=Depends(get_db),
):
    """Send a WhatsApp message to a captured lead.

    Uses the Cloud API when configured; otherwise (or if the API call
    fails) returns a wa.me link the creator can tap to send manually.
    """
    _require_whatsapp_plan(user)
    user_settings = _user_settings(user)
    if not user_settings["enabled"]:
        raise HTTPException(status_code=409, detail="WhatsApp handoff is disabled in settings")

    contact = await _get_owned_contact(db, user, contact_id)
    number = _require_opted_in_lead(contact)

    last_sent = contact.get("whatsapp_last_message_at")
    if last_sent is not None:
        if getattr(last_sent, "tzinfo", None) is None:
            last_sent = last_sent.replace(tzinfo=timezone.utc)
        elapsed = (datetime.now(timezone.utc) - last_sent).total_seconds()
        if elapsed < _SEND_COOLDOWN_SECONDS:
            raise HTTPException(
                status_code=429,
                detail="Please wait a minute before messaging this lead again",
            )

    text = ((data.message if data else None) or "").strip() or _render_message(
        user_settings["default_message_template"], contact
    )
    if len(text) > 4096:
        raise HTTPException(status_code=422, detail="Message must be 4096 characters or fewer")

    wa_link = build_wa_link(number, text)
    now = datetime.now(timezone.utc)
    result: dict = {
        "contact_id": str(contact["_id"]),
        "whatsapp_number": number,
        "message": text,
        "wa_link": wa_link,
    }

    try:
        sent = await send_whatsapp_message(number, text)
    except WhatsAppNotConfiguredError:
        result.update({"sent": False, "channel": "wa_me_link"})
        status = "link_generated"
    except WhatsAppSendError:
        logger.warning("WhatsApp Cloud API send failed; returning wa.me fallback")
        result.update(
            {"sent": False, "channel": "wa_me_link", "cloud_error": "send_failed"}
        )
        status = "link_generated"
    else:
        result.update(
            {"sent": True, "channel": "cloud_api", "message_id": sent.get("message_id")}
        )
        status = "sent"

    update = {
        "whatsapp_number": number,
        "whatsapp_opt_in": True,
        "whatsapp_handoff_status": status,
        "whatsapp_handoff_at": now,
    }
    if status == "sent":
        update["whatsapp_last_message_at"] = now
    await db.contacts.update_one({"_id": contact["_id"]}, {"$set": update})
    result["whatsapp_handoff_status"] = status
    return result


# ── WhatsApp Cloud API webhook ────────────────────────────────────────────────


@router.get("/webhook")
async def verify_whatsapp_webhook(
    hub_mode: str = Query(None, alias="hub.mode"),
    hub_verify_token: str = Query(None, alias="hub.verify_token"),
    hub_challenge: str = Query(None, alias="hub.challenge"),
):
    expected = (settings.WHATSAPP_WEBHOOK_VERIFY_TOKEN or "").strip()
    if (
        expected
        and hub_mode == "subscribe"
        and hub_verify_token
        and hmac.compare_digest(hub_verify_token, expected)
    ):
        logger.info("WhatsApp webhook verified by Meta")
        return PlainTextResponse(hub_challenge or "")
    raise HTTPException(status_code=403, detail="Verification failed")


@router.post("/webhook")
async def handle_whatsapp_webhook(request: Request, db=Depends(get_db)):
    """Receive WhatsApp Cloud API events (inbound messages, statuses).

    Verifies the Meta signature (same posture as the Instagram webhook),
    records the event, and marks the owning account's contact as replied.

    Owner scoping: the same lead phone number can exist as a contact under
    several Pinguru accounts, so an inbound reply must never update contacts
    across accounts. The owner is resolved from the receiving business
    number in the webhook metadata (matched against each user's configured
    ``whatsapp_settings.business_number``); without metadata it is resolved
    only when exactly one account has a contact with that number. If the
    owner is ambiguous or unknown, NO contact is updated.
    """
    raw_body = await request.body()

    if settings.ENVIRONMENT.lower() == "production" and settings.DISABLE_WEBHOOK_SIGNATURE:
        raise HTTPException(
            status_code=503,
            detail="Webhook signature verification cannot be disabled in production",
        )
    if not settings.DISABLE_WEBHOOK_SIGNATURE:
        signature = request.headers.get("X-Hub-Signature-256") or ""
        if not signature.startswith("sha256="):
            raise HTTPException(status_code=403, detail="Missing signature")
        expected = hmac.new(
            settings.META_APP_SECRET.encode("utf-8"), raw_body, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature.removeprefix("sha256="), expected):
            raise HTTPException(status_code=403, detail="Invalid signature")

    try:
        body = await request.json()
    except Exception:
        body = {}

    now = datetime.now(timezone.utc)
    # (sender number, receiving business number or None) per inbound message.
    inbound: list[tuple[str, str | None]] = []
    for entry in body.get("entry") or []:
        for change in entry.get("changes") or []:
            value = change.get("value") or {}
            metadata = value.get("metadata") or {}
            business_number = normalize_phone(
                str(metadata.get("display_phone_number") or "")
            )
            for message in value.get("messages") or []:
                sender = normalize_phone(str(message.get("from") or ""))
                if sender:
                    inbound.append((sender, business_number))
    logger.info("WhatsApp webhook received: inbound_messages=%d", len(inbound))

    database = db if db is not None else get_db()
    try:
        await database.whatsapp_events.insert_one(
            {
                "payload": body,
                "received_at": now,
                "inbound_numbers": [number for number, _ in inbound],
            }
        )
    except Exception:
        logger.exception("Failed to record WhatsApp webhook event")

    for number, business_number in set(inbound):
        try:
            owner_id = await _resolve_inbound_owner(database, number, business_number)
            if owner_id is None:
                # Ambiguous or unknown owner: update nothing rather than
                # touching another account's contact.
                logger.info(
                    "WhatsApp inbound reply not attributed: owner ambiguous/unknown"
                )
                continue
            await database.contacts.update_many(
                {"user_id": owner_id, "whatsapp_number": number},
                {
                    "$set": {
                        "whatsapp_handoff_status": "replied",
                        "whatsapp_last_inbound_at": now,
                    }
                },
            )
        except Exception:
            logger.exception("Failed to mark WhatsApp contact as replied")

    return {"status": "ok", "inbound_messages": len(inbound)}


async def _resolve_inbound_owner(db, number: str, business_number: str | None):
    """Return the single owning user_id for an inbound reply, else None.

    Candidates are the accounts holding a contact with this number. When the
    webhook names the receiving business number, candidates narrow to
    accounts that configured that number as their WhatsApp business number.
    Exactly one remaining candidate resolves the owner; zero or several
    means the reply cannot be attributed safely.
    """
    candidate_owners: set[str] = set()
    async for contact in db.contacts.find({"whatsapp_number": number}):
        owner = contact.get("user_id")
        if owner is not None:
            candidate_owners.add(str(owner))
    if not candidate_owners:
        return None

    if business_number:
        matched: set[str] = set()
        async for user in db.users.find(
            {"whatsapp_settings.business_number": business_number}
        ):
            if str(user.get("_id")) in candidate_owners:
                matched.add(str(user.get("_id")))
        candidate_owners = matched

    if len(candidate_owners) == 1:
        return next(iter(candidate_owners))
    return None
