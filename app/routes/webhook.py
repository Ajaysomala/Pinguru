import asyncio
import hashlib
import hmac
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from app.config import sandbox_active, settings
from app.database import get_db
from app.models.models import PlanType, TriggerType, get_plan_limits, get_plan_type
from app.services.dm_delivery import (
    dm_log_fields,
    event_context,
    is_opt_out_message,
    mark_opted_out,
    parse_event_time,
    record_inbound,
    send_dm_with_policy,
)
from app.services.instagram import InstagramService, is_permanent_meta_auth_error
from app.services.language_matching import matched_keyword as _multilingual_matched_keyword
from app.services.language_matching import multilingual_keyword_match
from app.services.contact_limits import count_contacts_this_month
from app.services.whatsapp import normalize_phone as _normalize_whatsapp_phone
from bson import ObjectId

router = APIRouter()
logger = logging.getLogger(__name__)

FREE_BRAND_FOOTER = "\n\n© PinGuru"
FOLLOW_CONFIRMATION_TOKENS = {
    "followed",
    "done",
    "i followed",
    "following",
    "yes followed",
    "im following",
    "i am following",
    "i m following",
}


class WebhookSimulateRequest(BaseModel):
    payload: dict[str, Any]
    sign_with_app_secret: bool = True
    process_payload: bool = True


def _normalize_text(value: str) -> str:
    value = value.lower()
    value = re.sub(r"[^a-z0-9\s]", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def hinglish_keyword_match(message: str, keywords: list[str]) -> bool:
    """Backward-compatible alias.

    The original Hinglish-only matcher now delegates to the multilingual
    matcher (Telugu, Tamil, Kannada, Malayalam, Hindi/Hinglish, English).
    """
    return multilingual_keyword_match(message, keywords)


def _evaluate_keyword_match(
    message_text: str,
    keywords: list[str],
    match_mode: str = "contains",
    user_plan: PlanType = PlanType.Free,
) -> tuple[bool, str]:
    if not message_text or not keywords:
        return False, ""

    cleaned_msg = message_text.strip().lower()
    norm_mode = (match_mode or "contains").strip().lower()

    if norm_mode in {"hinglish", "multilingual"} and user_plan == PlanType.Pro:
        matched_kw = _multilingual_matched_keyword(message_text, keywords)
        if matched_kw:
            return True, matched_kw
        return False, ""

    for raw_kw in keywords:
        kw = str(raw_kw or "").strip().lower()
        if not kw:
            continue
        if norm_mode == "exact":
            if cleaned_msg == kw or cleaned_msg.strip("!?. ,#") == kw:
                return True, raw_kw
        elif norm_mode == "starts_with":
            if cleaned_msg.startswith(kw):
                return True, raw_kw
        else:
            # "contains" or default: word boundary match first
            pattern = rf"(?:\b|^){re.escape(kw)}(?:\b|$)"
            if re.search(pattern, cleaned_msg):
                return True, raw_kw
            elif kw in cleaned_msg:
                return True, raw_kw

    return False, ""



def _compute_signature(raw_body: bytes) -> str:
    return hmac.new(
        settings.META_APP_SECRET.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()


def _validate_signature(signature_header: str | None, raw_body: bytes) -> None:
    if not signature_header or not signature_header.startswith("sha256="):
        raise HTTPException(status_code=403, detail="Missing signature")

    expected_signature = _compute_signature(raw_body)
    provided_signature = signature_header.removeprefix("sha256=")
    if not hmac.compare_digest(expected_signature, provided_signature):
        raise HTTPException(status_code=403, detail="Invalid signature")


def _safe_event_hash(payload: dict[str, Any]) -> str:
    compact = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def _event_key_for_messaging(ig_id: str, messaging: dict[str, Any]) -> str:
    message_obj = messaging.get("message") or {}
    postback_obj = messaging.get("postback") or {}
    mid = (
        message_obj.get("mid")
        or message_obj.get("id")
        or postback_obj.get("mid")
    )
    sender_id = (messaging.get("sender") or {}).get("id", "unknown")
    if not mid:
        # No native id: hash the whole payload so distinct messages from
        # the same sender in the same second do not collide/dedupe.
        mid = _safe_event_hash(messaging)
    return f"msg:{ig_id}:{sender_id}:{mid}"


def _event_key_for_change(ig_id: str, change: dict[str, Any]) -> str:
    field = str(change.get("field") or "unknown")
    value = change.get("value") or {}
    native_id = value.get("comment_id") or value.get("id")
    sender_id = ((value.get("from") or {}).get("id") if isinstance(value.get("from"), dict) else "") or "unknown"
    if native_id:
        return f"chg:{ig_id}:{field}:{sender_id}:{native_id}"
    # Mentions etc. without a comment id: media_id alone collides across
    # senders, so hash the full value (includes sender).
    return f"chg:{ig_id}:{field}:{sender_id}:{_safe_event_hash(value)}"


def _normalize_comment_target_type(value: Any) -> str:
    normalized = str(value or "any").strip().lower()
    if normalized in {"specific", "any"}:
        return normalized
    return "any"


def _normalize_comment_media_filter(value: Any, trigger_type: str) -> str:
    normalized = str(value or "").strip().lower()
    if normalized in {"post", "reel", "all"}:
        return normalized
    if trigger_type == TriggerType.POST_COMMENT.value:
        return "post"
    if trigger_type == TriggerType.REEL_COMMENT.value:
        return "reel"
    return "all"


def _extract_comment_media_context(value: dict[str, Any]) -> tuple[str, str | None]:
    media_obj = value.get("media") if isinstance(value.get("media"), dict) else {}
    media_id = str(value.get("media_id") or media_obj.get("id") or value.get("id") or "").strip()

    media_product_type = str(
        media_obj.get("media_product_type")
        or value.get("media_product_type")
        or value.get("product_type")
        or ""
    ).strip().upper()

    if media_product_type == "STORY":
        return media_id, None
    elif media_product_type == "FEED":
        return media_id, "post"
    elif media_product_type == "REELS":
        return media_id, "reel"

    media_type_raw = str(
        value.get("media_type")
        or media_obj.get("media_type")
        or ""
    ).strip().lower()

    media_kind: str | None = None
    if media_type_raw in {"image", "photo", "carousel_album", "post", "feed"}:
        media_kind = "post"
    elif media_type_raw in {"video", "reel", "reels"}:
        media_kind = "reel"

    return media_id, media_kind


def _comment_rule_matches(rule: dict[str, Any], media_id: str, media_kind: str | None) -> bool:
    trigger_type = str(rule.get("trigger_type") or TriggerType.POST_COMMENT.value)
    target_type = _normalize_comment_target_type(rule.get("comment_target_type"))
    media_filter = _normalize_comment_media_filter(rule.get("comment_media_filter"), trigger_type)
    rule_media_id = str(rule.get("comment_media_id") or "").strip()

    if target_type == "specific":
        if not rule_media_id:
            return False
        if not media_id or media_id != rule_media_id:
            return False

    if media_filter == "post" and media_kind == "reel":
        return False
    if media_filter == "reel" and media_kind == "post":
        return False

    return True


def _render_comment_template(template: str, commenter_id: str, comment_text: str) -> str:
    rendered = (
        template
        .replace("{{username}}", commenter_id)
        .replace("{{name}}", commenter_id)
        .replace("{username}", commenter_id)
        .replace("{name}", commenter_id)
        .replace("{{comment}}", comment_text)
        .replace("{comment}", comment_text)
    )
    return rendered.strip()


def _apply_plan_footer(message: str, user_plan: PlanType) -> str:
    base = (message or "").strip()
    if user_plan == PlanType.Free and FREE_BRAND_FOOTER.strip().lower() not in base.lower():
        return f"{base}{FREE_BRAND_FOOTER}".strip()
    return base


async def _ensure_contact_create_allowed(db, user: dict[str, Any], ig_user_id: str) -> bool:
    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    if user_plan != PlanType.Free:
        return True

    existing = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": ig_user_id})
    if existing:
        return True

    contact_limit = int(get_plan_limits(PlanType.Free).get("contacts_limit") or 0)
    # Monthly, not lifetime: plans sell 500 contacts/month, so only
    # contacts first seen this calendar month count (legacy
    # timestamp-less rows count as current month; see contact_limits).
    # Existing contacts were returned True above and stay DM-able.
    total_contacts = await count_contacts_this_month(db, user["_id"])
    if contact_limit and total_contacts >= contact_limit:
        logger.warning(
            "Free plan monthly contact limit reached (%d/%d) for user %s; skipping new contact %s",
            total_contacts,
            contact_limit,
            user.get("_id"),
            ig_user_id,
        )
        return False

    return True


def _is_follow_confirmation_message(message_text: str) -> bool:
    normalized = _normalize_text(message_text or "")
    if not normalized:
        return False
    words = normalized.split()
    if len(words) > 4 or len(normalized) > 30:
        return False
    return normalized in FOLLOW_CONFIRMATION_TOKENS


def _build_follow_buttons(user: dict[str, Any]) -> list[dict[str, str]]:
    username = str(user.get("instagram_username") or "").strip().lstrip("@")
    profile_url = f"https://www.instagram.com/{username}/" if username else "https://www.instagram.com/"
    return [
        {
            "type": "web_url",
            "url": profile_url,
            "title": "Visit Profile",
        },
        {
            "type": "postback",
            "title": "I'm following ✅",
            "payload": "FOLLOWED",
        },
    ]


def _build_follow_prompt(user: dict[str, Any]) -> str:
    return (
        "Oh no! It seems you're not following me 😭 It would really mean a lot if you visit my profile and hit the follow button 🥺 . "
        "Once you have done that, click on the 'I'm following' button below and you will get the link ✨ ."
    )


def _build_follow_not_followed_reminder(user: dict[str, Any]) -> str:
    username = str(user.get("instagram_username") or "").strip().lstrip("@")
    handle_str = f"@{username} " if username else "our account "
    return (
        f"Oops! We checked and you're not following {handle_str}yet 🥺\n\n"
        "Please tap 'Visit Profile' below to follow, then tap 'I'm following ✅' again to unlock your message! ✨"
    )


# Internal retry for failed Instagram events. This layer replays whole
# events only when handling raised an unexpected exception. Known
# rate-limit outcomes (429/613, hourly private-reply cap) never raise:
# dm_delivery queues them in dm_retry_queue and reports success, so the
# event completes here and is not replayed (no double-retry / double
# send). See app/services/dm_delivery.py module docstring.
#
# Meta already received a
# 200 (processing runs in a background task), so it will not retry on
# its own — marking an event "failed" alone loses it. The event payload
# is therefore stored on the webhook_events record (48h TTL index on
# received_at bounds retention) and due failures are reprocessed by
# _retry_due_failed_events, swept on every webhook receipt. Attempts
# are bounded; after _MAX_EVENT_ATTEMPTS the event is "dead".
_MAX_EVENT_ATTEMPTS = 5
_EVENT_RETRY_BASE_SECONDS = 60
_EVENT_RETRY_MAX_SECONDS = 3600


def _event_retry_delay_seconds(attempts: int) -> int:
    return min(
        _EVENT_RETRY_BASE_SECONDS * (2 ** max(0, attempts - 1)),
        _EVENT_RETRY_MAX_SECONDS,
    )


async def _claim_event(
    db,
    event_key: str,
    source: str,
    payload: dict[str, Any] | None = None,
) -> bool:
    """Atomically claim a webhook event for processing.

    Returns True when the caller owns processing: either the event is new,
    or a previous attempt marked it "failed" (so a Meta retry — or the
    internal retry sweep — can reclaim it instead of being deduped into
    oblivion). Returns False when the event is already "processing",
    "done" or "dead" — including legacy records written before the
    status field existed, which count as done.

    ``payload`` ({"ig_id": ..., "messaging"|"change": {...}}) is stored
    on the record so a failed event can be replayed internally without
    Meta redelivering it.
    """
    now = datetime.now(timezone.utc)
    set_on_insert: dict[str, Any] = {
        "source": source,
        "received_at": now,
        "status": "processing",
        "attempts": 1,
    }
    if payload is not None:
        set_on_insert["payload"] = payload
    try:
        result = await db.webhook_events.update_one(
            {"_id": event_key},
            {"$setOnInsert": set_on_insert},
            upsert=True,
        )
        if result.upserted_id is not None:
            return True
    except Exception as exc:
        # Concurrent deliveries racing the upsert: fall through to the
        # reclaim check, which dedupes the loser.
        if exc.__class__.__name__ != "DuplicateKeyError":
            raise

    # Event exists. Reclaim only if a previous attempt failed. The
    # status filter makes this atomic: concurrent retries cannot both win.
    reclaim_set: dict[str, Any] = {"status": "processing", "received_at": now}
    if payload is not None:
        reclaim_set["payload"] = payload
    reclaimed = await db.webhook_events.update_one(
        {"_id": event_key, "status": "failed"},
        {
            "$set": reclaim_set,
            "$inc": {"attempts": 1},
        },
    )
    return bool(getattr(reclaimed, "matched_count", 0))


async def _finish_event(db, event_key: str, *, success: bool) -> None:
    """Mark a claimed event done, or failed with a bounded internal retry.

    On failure, next_retry_at is set with exponential backoff so the
    sweep on a later webhook receipt reprocesses the stored payload;
    once attempts are exhausted the event becomes "dead" and is no
    longer retried (by us or by a Meta redelivery).
    """
    now = datetime.now(timezone.utc)
    try:
        if success:
            await db.webhook_events.update_one(
                {"_id": event_key},
                {"$set": {"status": "done", "finished_at": now,
                          "next_retry_at": None}},
            )
            return
        attempts = 1
        find_one = getattr(db.webhook_events, "find_one", None)
        if find_one is not None:
            doc = await find_one({"_id": event_key})
            if doc:
                attempts = int(doc.get("attempts") or 1)
        if attempts >= _MAX_EVENT_ATTEMPTS:
            await db.webhook_events.update_one(
                {"_id": event_key},
                {"$set": {"status": "dead", "finished_at": now,
                          "next_retry_at": None}},
            )
            logger.error(
                "Webhook event %s dead after %d attempts", event_key, attempts
            )
        else:
            await db.webhook_events.update_one(
                {"_id": event_key},
                {"$set": {
                    "status": "failed",
                    "finished_at": now,
                    "next_retry_at": now + timedelta(
                        seconds=_event_retry_delay_seconds(attempts)
                    ),
                }},
            )
    except Exception:
        logger.exception("Failed to update webhook event status: %s", event_key)


async def _mark_event_if_new(
    db, event_key: str, source: str, payload: dict[str, Any] | None = None
) -> bool:
    # Backwards-compatible alias: claiming is the new dedup primitive.
    return await _claim_event(db, event_key, source, payload)


async def _ensure_monthly_dm_count_current(db, user: dict[str, Any]) -> dict[str, Any]:
    """Ensure that the user's dm_count_this_month is reset to 0 if a new calendar month has started."""
    now = datetime.now(timezone.utc)
    reset_at = user.get("dm_count_reset_at")
    should_reset = False
    if reset_at is None:
        created_at = user.get("created_at")
        if created_at:
            if getattr(created_at, "tzinfo", None) is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            if (created_at.year, created_at.month) != (now.year, now.month):
                should_reset = True
        else:
            should_reset = True
    else:
        if isinstance(reset_at, str):
            try:
                reset_at = datetime.fromisoformat(reset_at.replace("Z", "+00:00"))
            except Exception:
                reset_at = None
        if reset_at:
            if getattr(reset_at, "tzinfo", None) is None:
                reset_at = reset_at.replace(tzinfo=timezone.utc)
            if (reset_at.year, reset_at.month) != (now.year, now.month):
                should_reset = True

    if should_reset:
        await db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {"dm_count_this_month": 0, "dm_count_reset_at": now}},
        )
        user["dm_count_this_month"] = 0
        user["dm_count_reset_at"] = now
    return user


_unknown_ig_account_cache: dict[str, datetime] = {}


async def _find_user_for_ig_account(db, ig_account_id: str) -> dict[str, Any] | None:
    # Step 1: Direct match in database
    user = await db.users.find_one(
        {
            "$or": [
                {"instagram_user_id": ig_account_id},
                {"instagram_account_ids": ig_account_id},
            ]
        }
    )
    if user:
        current_primary = str(user.get("instagram_user_id") or "").strip()
        account_ids = user.get("instagram_account_ids") or []
        if current_primary != ig_account_id or ig_account_id not in account_ids:
            await db.users.update_one(
                {"_id": user["_id"]},
                {
                    "$set": {"instagram_user_id": ig_account_id},
                    "$addToSet": {"instagram_account_ids": ig_account_id},
                },
            )
            user["instagram_user_id"] = ig_account_id
            if "instagram_account_ids" not in user:
                user["instagram_account_ids"] = []
            if ig_account_id not in user["instagram_account_ids"]:
                user["instagram_account_ids"].append(ig_account_id)
            logger.info(
                "Aligned instagram_user_id to webhook ig_account_id=%s for user_id=%s",
                ig_account_id,
                str(user.get("_id")),
            )
        return await _ensure_monthly_dm_count_current(db, user)

    # Negative cache: unknown account ids must not trigger a candidate
    # sweep (and Graph API calls) on every webhook delivery.
    cached_until = _unknown_ig_account_cache.get(str(ig_account_id))
    if cached_until and cached_until > datetime.now(timezone.utc):
        return None

    # Step 2: Fetch candidate users who have an Instagram access token (newest users first)
    candidates = await db.users.find(
        {
            "instagram_access_token": {"$exists": True, "$nin": [None, ""]},
            "$or": [
                {"instagram_user_id": {"$exists": True, "$nin": [None, ""]}},
                {"instagram_account_ids": {"$exists": True, "$ne": []}},
            ],
        }
    ).sort("created_at", -1).to_list(10)

    if not candidates:
        logger.warning("No candidate users with Instagram tokens found for ig_account_id=%s", ig_account_id)
        _unknown_ig_account_cache[str(ig_account_id)] = datetime.now(timezone.utc) + timedelta(minutes=10)
        return None

    # Step 3: Try active verification via Instagram Graph API
    for candidate in candidates:
        try:
            token = candidate.get("instagram_access_token")
            if not token:
                continue
            ownership = await InstagramService.verify_account_ownership(token, ig_account_id)
            if ownership:
                returned_id = str(ownership.get("id") or "").strip()
                returned_username = str(ownership.get("username") or "").strip().lower()
                cand_ig_id = str(candidate.get("instagram_user_id") or "").strip()
                cand_account_ids = [str(x).strip() for x in (candidate.get("instagram_account_ids") or [])]
                cand_username = str(candidate.get("instagram_username") or "").strip().lower()

                if (
                    (returned_id and (returned_id == cand_ig_id or returned_id in cand_account_ids))
                    or (returned_username and returned_username == cand_username)
                ):
                    await db.users.update_one(
                        {"_id": candidate["_id"]},
                        {
                            "$set": {"instagram_user_id": ig_account_id},
                            "$addToSet": {"instagram_account_ids": ig_account_id},
                        },
                    )
                    candidate["instagram_user_id"] = ig_account_id
                    candidate.setdefault("instagram_account_ids", []).append(ig_account_id)
                    logger.info(
                        "Verified and auto-mapped ig_account_id=%s to user_id=%s (%s) via Graph API",
                        ig_account_id,
                        str(candidate["_id"]),
                        candidate.get("email"),
                    )
                    return await _ensure_monthly_dm_count_current(db, candidate)
        except Exception:
            logger.exception("Error checking account ownership for candidate user %s", candidate.get("_id"))

    # No unverified fallback: mapping an unknown ig_account_id to the
    # sole candidate without Graph API proof can hand one tenant's
    # events (and DMs) to another tenant.
    logger.warning(
        "No user found for webhook ig_account_id=%s; connected_candidates=%s; active_candidates=%s",
        ig_account_id,
        len(candidates),
        0,
    )
    _unknown_ig_account_cache[str(ig_account_id)] = datetime.now(timezone.utc) + timedelta(minutes=10)
    return None


def _is_story_reply(messaging: dict[str, Any]) -> bool:
    message_obj = messaging.get("message") or {}
    referral = messaging.get("referral") or {}
    source = str(referral.get("source") or "").lower()
    if source in {"story", "mention", "story_mention"}:
        return True
    if message_obj.get("is_story_reply"):
        return True
    if isinstance(message_obj.get("reply_to"), dict):
        return True
    return False


async def _render_template(db, user: dict, recipient_id: str, rule: dict, matched_keyword: str = "") -> str:
    """Replace {{name}}, {{username}}, {{keyword}} with real values."""
    template = str(rule.get("reply_message") or "").strip()
    if not template:
        return template

    # Try to get stored contact info for this recipient
    contact = await db.contacts.find_one(
        {"user_id": str(user["_id"]), "ig_user_id": recipient_id}
    )
    ig_name = str((contact or {}).get("display_name") or (contact or {}).get("ig_name") or "")
    ig_username = str((contact or {}).get("ig_username") or "")
    if not ig_name or not ig_username:
        profile = await InstagramService.get_messaging_user_profile(
            user["instagram_access_token"], recipient_id
        )
        fetched_name = str(profile.get("name") or "").strip()
        fetched_username = str(profile.get("username") or "").strip()

        new_info_fetched = False
        if not ig_name and fetched_name:
            ig_name = fetched_name
            new_info_fetched = True
        if not ig_username and fetched_username:
            ig_username = fetched_username
            new_info_fetched = True

        # Fallback display_name to username if display_name is not set
        if not ig_name and ig_username:
            ig_name = ig_username

        if new_info_fetched or isinstance(profile.get("is_user_follow_business"), bool):
            update_fields = {}
            if ig_name:
                update_fields["display_name"] = ig_name
            if ig_username:
                update_fields["ig_username"] = ig_username
            if isinstance(profile.get("is_user_follow_business"), bool):
                update_fields["is_following"] = profile["is_user_follow_business"]
            if update_fields:
                now = datetime.now(timezone.utc)
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
                    {
                        "$set": update_fields,
                        "$setOnInsert": {
                            "user_id": str(user["_id"]),
                            "ig_user_id": recipient_id,
                            "first_seen_at": now,
                        },
                    },
                    upsert=True,
                )

    keyword_val = matched_keyword or (rule.get("keywords") or [""])[0]
    contact_email = str((contact or {}).get("captured_email") or "")
    contact_phone = str((contact or {}).get("captured_phone") or "")

    return (
        template
        .replace("{{name}}",     ig_name)
        .replace("{{username}}", ig_username)
        .replace("{{keyword}}",  keyword_val)
        .replace("{{email}}",    contact_email)
        .replace("{{phone}}",    contact_phone)
        # also handle single-brace variants (legacy)
        .replace("{name}",       ig_name)
        .replace("{username}",   ig_username)
        .replace("{keyword}",    keyword_val)
        .replace("{email}",      contact_email)
        .replace("{phone}",      contact_phone)
    )


async def _send_rule_reply(
    db,
    user: dict[str, Any],
    recipient_id: str,
    rule: dict[str, Any],
    trigger_type: TriggerType,
    matched_keyword: str = "",
    comment_id: str | None = None,
    skip_follow_gate: bool = False,
    skip_email_capture: bool = False,
    skip_phone_capture: bool = False,
) -> bool:
    # Check contact creation limit BEFORE sending any DM
    if not await _ensure_contact_create_allowed(db, user, recipient_id):
        logger.warning(
            "Contact creation limit reached for user %s; skipping reply to %s",
            user.get("_id"),
            recipient_id,
        )
        return False

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    base_reply = await _render_template(db, user, recipient_id, rule, matched_keyword)
    reply = _apply_plan_footer(base_reply, user_plan)

    allowed_follow_gate_triggers = {
        TriggerType.COMMENT,
        TriggerType.POST_COMMENT,
        TriggerType.REEL_COMMENT,
        TriggerType.KEYWORD,
        TriggerType.NEW_DM,
        TriggerType.STORY_REPLY,
        TriggerType.STORY_MENTION,
    }

    follow_gate_requested = bool(rule.get("ask_follow_before_dm", False))
    if (
        not skip_follow_gate
        and follow_gate_requested
        and user_plan in {PlanType.Starter, PlanType.Pro}
        and trigger_type in allowed_follow_gate_triggers
    ):
        contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": recipient_id})
        rule_id_str = str(rule.get("_id"))
        completed_rules: set[str] = set()
        if contact:
            completed_rules = set(contact.get("completed_follow_gate_rule_ids") or [])
            if str(contact.get("follow_gate_status") or "") == "completed":
                saved_rule_id = str(contact.get("follow_gate_rule_id") or "").strip()
                if saved_rule_id:
                    completed_rules.add(saved_rule_id)

        is_completed = rule_id_str in completed_rules
        is_awaiting_for_rule = (
            bool(contact)
            and str(contact.get("follow_gate_status") or "") == "awaiting"
            and str(contact.get("follow_gate_rule_id") or "") == rule_id_str
        )

        if is_awaiting_for_rule and not is_completed:
            # Re-trigger while awaiting follow confirmation must NOT
            # fall through to full reply delivery.
            logger.info("Follow gate still awaiting for recipient %s; not delivering", recipient_id)
            return False
        if not is_completed:
            # Check if recipient already follows the business account
            is_already_following = False
            if contact and contact.get("is_following") is True:
                is_already_following = True
            else:
                profile = await InstagramService.get_messaging_user_profile(
                    user["instagram_access_token"], recipient_id
                )
                if profile and profile.get("is_user_follow_business") is True:
                    is_already_following = True

            if is_already_following:
                logger.info(
                    "Recipient %s is already following %s. Completing follow gate without prompt.",
                    recipient_id,
                    user.get("instagram_username"),
                )
                now = datetime.now(timezone.utc)
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
                    {
                        "$set": {
                            "is_following": True,
                            "follow_gate_status": "completed",
                            "follow_gate_completed_at": now,
                            "last_seen_at": now,
                        },
                        "$addToSet": {"completed_follow_gate_rule_ids": rule_id_str},
                        "$setOnInsert": {
                            "user_id": str(user["_id"]),
                            "ig_user_id": recipient_id,
                            "first_seen_at": now,
                        },
                    },
                    upsert=True,
                )
                is_completed = True
            else:
                prompt_message = _build_follow_prompt(user)
                follow_buttons = _build_follow_buttons(user)
                prompt_result = await send_dm_with_policy(
                    db,
                    user,
                    recipient_ig_id=recipient_id,
                    message=prompt_message,
                    comment_id=comment_id,
                    buttons=follow_buttons,
                    rule_id=rule.get("_id"),
                    trigger_type=trigger_type,
                )

                await db.dm_logs.insert_one(
                    {
                        "user_id": str(user["_id"]),
                        "rule_id": str(rule["_id"]),
                        "recipient_ig_id": recipient_id,
                        "message_sent": prompt_message,
                        "trigger_type": trigger_type,
                        **dm_log_fields(prompt_result),
                        "sent_at": datetime.now(timezone.utc),
                    }
                )

                if prompt_result["success"]:
                    now = datetime.now(timezone.utc)
                    await db.contacts.update_one(
                        {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
                        {
                            "$set": {
                                "last_seen_at": now,
                                "last_triggered_rule_id": str(rule["_id"]),
                                "trigger_type": trigger_type,
                                "follow_gate_status": "awaiting",
                                "follow_gate_rule_id": str(rule["_id"]),
                                "follow_gate_trigger_type": trigger_type.value,
                                "follow_gate_prompted_at": now,
                                "is_following": False,
                            },
                            "$inc": {"dm_count": 1},
                            "$setOnInsert": {"user_id": str(user["_id"]), "ig_user_id": recipient_id, "first_seen_at": now},
                        },
                        upsert=True,
                    )
                    await db.users.update_one({"_id": user["_id"]}, {"$inc": {"dm_count_this_month": 1}})
                return bool(prompt_result.get("success"))

    # Check In-DM Email Capture (if enabled and not skipped)
    email_capture_requested = bool(rule.get("capture_email_enabled", False))
    if (
        not skip_email_capture
        and email_capture_requested
        and user_plan in {PlanType.Starter, PlanType.Pro}
    ):
        contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": recipient_id})
        has_email = bool(contact and contact.get("captured_email"))
        is_awaiting_email = (
            bool(contact)
            and str(contact.get("email_capture_status") or "") == "awaiting"
            and str(contact.get("email_capture_rule_id") or "") == str(rule.get("_id"))
        )

        if is_awaiting_email and not has_email:
            logger.info("Email capture still awaiting for recipient %s; not delivering", recipient_id)
            return False
        if not has_email:
            prompt_message = str(rule.get("email_capture_prompt") or "What's the best email address to send your link to? 📩").strip()
            prompt_message = _apply_plan_footer(prompt_message, user_plan)
            prompt_result = await send_dm_with_policy(
                db,
                user,
                recipient_ig_id=recipient_id,
                message=prompt_message,
                comment_id=comment_id,
                rule_id=rule.get("_id"),
                trigger_type=trigger_type,
            )

            await db.dm_logs.insert_one(
                {
                    "user_id": str(user["_id"]),
                    "rule_id": str(rule["_id"]),
                    "recipient_ig_id": recipient_id,
                    "message_sent": prompt_message,
                    "trigger_type": trigger_type,
                    **dm_log_fields(prompt_result),
                    "sent_at": datetime.now(timezone.utc),
                }
            )

            if prompt_result["success"]:
                now = datetime.now(timezone.utc)
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
                    {
                        "$set": {
                            "last_seen_at": now,
                            "last_triggered_rule_id": str(rule["_id"]),
                            "trigger_type": trigger_type,
                            "email_capture_status": "awaiting",
                            "email_capture_rule_id": str(rule["_id"]),
                            "email_capture_trigger_type": trigger_type.value,
                            "email_capture_prompted_at": now,
                        },
                        "$inc": {"dm_count": 1},
                        "$setOnInsert": {"user_id": str(user["_id"]), "ig_user_id": recipient_id, "first_seen_at": now},
                    },
                    upsert=True,
                )
                await db.users.update_one({"_id": user["_id"]}, {"$inc": {"dm_count_this_month": 1}})
            return bool(prompt_result.get("success"))

    # Check In-DM Phone Capture (if enabled and not skipped)
    phone_capture_requested = bool(rule.get("capture_phone_enabled", False))
    if (
        not skip_phone_capture
        and phone_capture_requested
        and user_plan in {PlanType.Starter, PlanType.Pro}
    ):
        contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": recipient_id})
        has_phone = bool(contact and contact.get("captured_phone"))
        is_awaiting_phone = (
            bool(contact)
            and str(contact.get("phone_capture_status") or "") == "awaiting"
            and str(contact.get("phone_capture_rule_id") or "") == str(rule.get("_id"))
        )

        if is_awaiting_phone and not has_phone:
            logger.info("Phone capture still awaiting for recipient %s; not delivering", recipient_id)
            return False
        if not has_phone:
            prompt_message = str(rule.get("capture_phone_prompt") or "What's your WhatsApp or phone number so we can text you the details? 📱").strip()
            prompt_message = _apply_plan_footer(prompt_message, user_plan)
            prompt_result = await send_dm_with_policy(
                db,
                user,
                recipient_ig_id=recipient_id,
                message=prompt_message,
                comment_id=comment_id,
                rule_id=rule.get("_id"),
                trigger_type=trigger_type,
            )

            await db.dm_logs.insert_one(
                {
                    "user_id": str(user["_id"]),
                    "rule_id": str(rule["_id"]),
                    "recipient_ig_id": recipient_id,
                    "message_sent": prompt_message,
                    "trigger_type": trigger_type,
                    **dm_log_fields(prompt_result),
                    "sent_at": datetime.now(timezone.utc),
                }
            )

            if prompt_result["success"]:
                now = datetime.now(timezone.utc)
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
                    {
                        "$set": {
                            "last_seen_at": now,
                            "last_triggered_rule_id": str(rule["_id"]),
                            "trigger_type": trigger_type,
                            "phone_capture_status": "awaiting",
                            "phone_capture_rule_id": str(rule["_id"]),
                            "phone_capture_trigger_type": trigger_type.value,
                            "phone_capture_prompted_at": now,
                        },
                        "$inc": {"dm_count": 1},
                        "$setOnInsert": {"user_id": str(user["_id"]), "ig_user_id": recipient_id, "first_seen_at": now},
                    },
                    upsert=True,
                )
                await db.users.update_one({"_id": user["_id"]}, {"$inc": {"dm_count_this_month": 1}})
            return bool(prompt_result.get("success"))

    # Optional simulated human jitter delay
    try:
        delay_secs = int(rule.get("reply_delay_seconds") or 0)
    except (TypeError, ValueError):
        delay_secs = 0
    if delay_secs > 0:
        await asyncio.sleep(min(delay_secs, 15))

    # Format DM buttons if configured
    dm_buttons = None
    if rule.get("dm_buttons") and get_plan_limits(user_plan).get("interactive_dm_buttons"):
        dm_buttons = []
        for btn in rule.get("dm_buttons", []):
            b_type = str(btn.get("type") or "web_url").strip().lower()
            if b_type == "web_url" and btn.get("url"):
                dm_buttons.append({"type": "web_url", "url": btn["url"], "title": str(btn.get("title") or "Open Link")[:20]})
            elif b_type == "postback":
                dm_buttons.append({"type": "postback", "title": str(btn.get("title") or "Select")[:20], "payload": str(btn.get("payload") or btn.get("title") or "Select")[:100]})

    # Re-check plan at send time for dm_attachment_url
    raw_attachment_url = str(rule.get("dm_attachment_url") or "").strip() or None
    attachment_type = str(rule.get("dm_attachment_type") or "image").strip().lower() or "image"
    attachment_url = None

    if raw_attachment_url and user_plan == PlanType.Pro:
        current_hash = hashlib.sha256(raw_attachment_url.encode("utf-8")).hexdigest()
        cached_hash = rule.get("attachment_url_hash")
        cached_at = rule.get("attachment_validated_at")

        if cached_hash == current_hash and cached_at:
            # Cache hit: URL was already validated and hash unchanged. Do not re-fetch on every send.
            attachment_url = raw_attachment_url
        else:
            # Cache miss or hash changed: revalidate
            is_valid, val_err = await InstagramService.validate_attachment_url(raw_attachment_url)
            if is_valid:
                attachment_url = raw_attachment_url
                validated_at = datetime.now(timezone.utc)
                rule["attachment_url_hash"] = current_hash
                rule["attachment_validated_at"] = validated_at
                rule_id = rule.get("_id")
                if rule_id:
                    try:
                        filter_id = ObjectId(rule_id) if isinstance(rule_id, str) and ObjectId.is_valid(rule_id) else rule_id
                        await db.automation_rules.update_one(
                            {"_id": filter_id},
                            {"$set": {
                                "attachment_url_hash": current_hash,
                                "attachment_validated_at": validated_at,
                            }}
                        )
                    except Exception as cache_err:
                        logger.warning("Failed to cache rule attachment validation in db: %s", cache_err)
            else:
                logger.warning(
                    "Attachment URL validation failed at send time for user %s: %s (url=%s)",
                    user.get("_id"),
                    val_err,
                    raw_attachment_url,
                )

    if attachment_url:
        # Send image first, then text sequentially
        img_result = await send_dm_with_policy(
            db,
            user,
            recipient_ig_id=recipient_id,
            message="",
            attachment_url=attachment_url,
            attachment_type=attachment_type,
            comment_id=comment_id,
            rule_id=rule.get("_id"),
            trigger_type=trigger_type,
        )

        img_status_code = img_result.get("status_code")
        img_error_code = img_result.get("error_code")
        # Transient Meta errors (rate limit / outage, often typed
        # OAuthException) must not flag the account for reconnect.
        img_token_expired = is_permanent_meta_auth_error(
            {"code": img_error_code, "type": img_result.get("error_type"),
             "error_subcode": img_result.get("error_subcode")},
            img_status_code,
            str(img_result.get("error") or ""),
        )
        if not img_result.get("success") and img_token_expired:
            logger.warning(
                "Image DM failed with token expiration/invalid error (status=%s, code=%s) for user %s (%s). Flagging token as needing reauth.",
                img_status_code,
                img_error_code,
                user.get("_id"),
                img_result.get("error"),
            )
            await db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {"ig_connection_status": "needs_reauth"}},
            )
            return False

        # If image succeeded with comment_id, subsequent text message goes to recipient_id directly
        text_comment_id = None if img_result.get("success") else comment_id

        text_result = await send_dm_with_policy(
            db,
            user,
            recipient_ig_id=recipient_id,
            message=reply,
            comment_id=text_comment_id,
            buttons=dm_buttons,
            rule_id=rule.get("_id"),
            trigger_type=trigger_type,
        )

        if text_result.get("skipped") and img_result.get("success"):
            # The image was (or is queued as) the one private reply; the
            # follow-up text needs the 24h window, which a comment alone
            # does not open. Log the skip instead of silently dropping it.
            await db.dm_logs.insert_one(
                {
                    "user_id": str(user["_id"]),
                    "rule_id": str(rule["_id"]),
                    "recipient_ig_id": recipient_id,
                    "message_sent": reply,
                    "trigger_type": trigger_type,
                    **dm_log_fields(text_result),
                    "sent_at": datetime.now(timezone.utc),
                }
            )

        result = text_result if text_result.get("success") else (img_result if img_result.get("success") else text_result)
    else:
        result = await send_dm_with_policy(
            db,
            user,
            recipient_ig_id=recipient_id,
            message=reply,
            comment_id=comment_id,
            buttons=dm_buttons,
            rule_id=rule.get("_id"),
            trigger_type=trigger_type,
        )

    await db.dm_logs.insert_one(
        {
            "user_id": str(user["_id"]),
            "rule_id": str(rule["_id"]),
            "recipient_ig_id": recipient_id,
            "message_sent": reply,
            "trigger_type": trigger_type,
            **dm_log_fields(result),
            "sent_at": datetime.now(timezone.utc),
        }
    )

    # Assign contact tags if configured on rule
    rule_tags = [str(t).strip().lower() for t in (rule.get("add_contact_tags") or []) if str(t).strip()]
    if rule_tags and get_plan_limits(user_plan).get("contact_tags"):
        await db.contacts.update_one(
            {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
            {"$addToSet": {"tags": {"$each": rule_tags}}},
            upsert=True,
        )

    status_code = result.get("status_code")
    error_code = result.get("error_code")
    is_token_expired = is_permanent_meta_auth_error(
        {"code": error_code, "type": result.get("error_type"),
         "error_subcode": result.get("error_subcode")},
        status_code,
        str(result.get("error") or ""),
    )
    if not result["success"] and is_token_expired:
        logger.warning(
            "DM failed with token expiration/invalid error (status=%s, code=%s) for user %s (%s). Flagging token as needing reauth.",
            status_code,
            error_code,
            user.get("_id"),
            result.get("error"),
        )
        await db.users.update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "ig_connection_status": "needs_reauth",
                }
            },
        )

    if result["success"]:
        await db.users.update_one({"_id": user["_id"]}, {"$inc": {"dm_count_this_month": 1}})
        await db.automation_rules.update_one({"_id": rule["_id"]}, {"$inc": {"sent_count": 1}})
        now = datetime.now(timezone.utc)
        await db.contacts.update_one(
            {"user_id": str(user["_id"]), "ig_user_id": recipient_id},
            {
                "$set": {"last_seen_at": now, "last_triggered_rule_id": str(rule["_id"]), "trigger_type": trigger_type},
                "$inc": {"dm_count": 1},
                "$setOnInsert": {"user_id": str(user["_id"]), "ig_user_id": recipient_id, "first_seen_at": now},
            },
            upsert=True,
        )

    return bool(result.get("success"))


async def _process_webhook_payload(db, body: dict[str, Any], raw_body: bytes) -> dict[str, int]:
    # NOTE ON SCALING & DURABILITY:
    # When dispatched via FastAPI BackgroundTasks, this runs in-process on the active asyncio event loop.
    # This is non-durable (if the process restarts mid-task, that task is lost).
    # If PinGuru scales past a few hundred DMs/day, this should graduate to a real queue
    # (e.g. a simple Mongo-backed job collection polled by a worker loop, or Redis+arq if budget allows).
    try:
        entries = body.get("entry", []) if isinstance(body, dict) else []
        if not isinstance(entries, list):
            entries = []
        logger.info(f"Webhook received: {len(raw_body)} bytes, {len(entries)} entries")

        processed_events = 0
        deduped_events = 0

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            ig_id = entry.get("id")
            messaging_events = entry.get("messaging") or []
            change_events = entry.get("changes") or []
            if not isinstance(messaging_events, list):
                messaging_events = []
            if not isinstance(change_events, list):
                change_events = []

            for messaging in messaging_events:
                if not isinstance(messaging, dict):
                    continue
                event_key = _event_key_for_messaging(ig_id, messaging)
                if not await _mark_event_if_new(
                    db, event_key, "messaging",
                    {"ig_id": ig_id, "messaging": messaging},
                ):
                    deduped_events += 1
                    continue

                sender_id = (messaging.get("sender") or {}).get("id")
                recipient_id = (messaging.get("recipient") or {}).get("id") or ig_id
                message_text = (messaging.get("message") or {}).get("text")
                logger.info("Messaging webhook event received: sender_id=%s, recipient_id=%s", sender_id, recipient_id)

                try:
                    await handle_messaging_event(db, str(recipient_id or ig_id), messaging)
                    processed_events += 1
                    await _finish_event(db, event_key, success=True)
                except Exception:
                    # Mark failed (not done) with backoff: the stored
                    # payload is reprocessed by the internal retry
                    # sweep (Meta already got a 200 and will not retry),
                    # and a Meta redelivery can also reclaim it.
                    await _finish_event(db, event_key, success=False)
                    logger.exception(
                        "Failed to process messaging event in webhook: sender_id=%s, recipient_id=%s",
                        sender_id,
                        recipient_id,
                    )

            for change in change_events:
                if not isinstance(change, dict):
                    continue
                # Comment age for Meta's 7-day private-reply rule comes
                # from the comment's created_time, else the entry time.
                # Stored on the event payload so an internal-retry replay
                # judges age from the original delivery, not retry time.
                change = {**change, "_entry_time": entry.get("time")}
                event_key = _event_key_for_change(ig_id, change)
                if not await _mark_event_if_new(
                    db, event_key, "change",
                    {"ig_id": ig_id, "change": change},
                ):
                    deduped_events += 1
                    continue
                try:
                    await handle_change_event(db, ig_id, change)
                    processed_events += 1
                    await _finish_event(db, event_key, success=True)
                except Exception:
                    await _finish_event(db, event_key, success=False)
                    logger.exception("Failed to process change event in webhook: ig_id=%s", ig_id)

        return {"processed_events": processed_events, "deduped_events": deduped_events}
    except Exception:
        logger.exception("Failed to process webhook payload")
        return {"processed_events": 0, "deduped_events": 0}


async def _retry_due_failed_events(
    db, *, now: datetime | None = None, limit: int = 20
) -> dict[str, int]:
    """Reprocess failed events whose backoff has elapsed.

    Swept on every webhook receipt (background task) — no new infra.
    Each event is re-claimed atomically (failed -> processing), so
    concurrent sweeps/redeliveries cannot double-process. Bounded by
    _MAX_EVENT_ATTEMPTS via _finish_event ("dead" thereafter).
    """
    now = now or datetime.now(timezone.utc)
    try:
        cursor = db.webhook_events.find(
            {
                "status": "failed",
                "next_retry_at": {"$lte": now},
                "payload": {"$exists": True},
            }
        )
        docs = await cursor.to_list(limit)
    except Exception:
        logger.exception("Failed-event retry sweep could not query webhook_events")
        return {"retried": 0, "succeeded": 0}

    retried = 0
    succeeded = 0
    for doc in docs or []:
        payload = doc.get("payload") if isinstance(doc, dict) else None
        if not isinstance(payload, dict) or not payload:
            continue
        event_key = doc.get("_id")
        if not event_key:
            continue
        if not await _claim_event(
            db, event_key, str(doc.get("source") or "retry"), payload
        ):
            continue
        retried += 1
        try:
            if isinstance(payload.get("messaging"), dict):
                messaging = payload["messaging"]
                recipient_id = (messaging.get("recipient") or {}).get("id") or payload.get("ig_id")
                await handle_messaging_event(db, str(recipient_id or ""), messaging)
            elif isinstance(payload.get("change"), dict):
                await handle_change_event(db, payload.get("ig_id"), payload["change"])
            else:
                raise ValueError(f"Stored payload for {event_key} has no messaging/change")
        except Exception:
            await _finish_event(db, event_key, success=False)
            logger.exception("Internal retry failed for webhook event %s", event_key)
        else:
            await _finish_event(db, event_key, success=True)
            succeeded += 1
    if retried:
        logger.info("Internal webhook retry sweep: retried=%d succeeded=%d", retried, succeeded)
    return {"retried": retried, "succeeded": succeeded}


@router.get("/instagram")
async def verify_webhook(
    hub_mode: str = Query(None, alias="hub.mode"),
    hub_verify_token: str = Query(None, alias="hub.verify_token"),
    hub_challenge: str = Query(None, alias="hub.challenge"),
):
    expected_token = settings.META_WEBHOOK_VERIFY_TOKEN or ""
    if (
        hub_mode == "subscribe"
        and hub_verify_token
        and expected_token
        and hmac.compare_digest(hub_verify_token, expected_token)
    ):
        logger.info("Webhook verified by Meta")
        return PlainTextResponse(hub_challenge)
    raise HTTPException(status_code=403, detail="Verification failed")


@router.post("/instagram")
async def handle_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    db=Depends(get_db),
):
    raw_body = await request.body()
    if len(raw_body or b"") > 1_000_000:
        raise HTTPException(status_code=413, detail="Payload too large")

    # Signature bypass is only ever allowed in development/test, never
    # merely because ENVIRONMENT is some other non-production string.
    signature_disabled = bool(settings.DISABLE_WEBHOOK_SIGNATURE) and settings.ENVIRONMENT.lower() in {
        "development", "test",
    }
    if settings.DISABLE_WEBHOOK_SIGNATURE and not signature_disabled:
        raise HTTPException(status_code=503, detail="Webhook signature verification cannot be disabled in production")

    if not signature_disabled:
        signature = request.headers.get("X-Hub-Signature-256")
        _validate_signature(signature, raw_body)
    else:
        logger.warning("Webhook signature verification disabled in development")

    try:
        body = json.loads(raw_body) if raw_body else {}
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")
    database = db if db is not None else get_db()
    background_tasks.add_task(_process_webhook_payload, database, body, raw_body)
    background_tasks.add_task(_retry_due_failed_events, database)
    return {"status": "ok"}


@router.post("/dev/simulate")
async def simulate_webhook(data: WebhookSimulateRequest, db=Depends(get_db)):
    # Sandbox-only (development/staging/test + SANDBOX_MODE=true).
    # 404 outside sandbox so the surface is not advertised in prod.
    # Prefer POST /sandbox/instagram/simulate, which is authenticated
    # and scoped to the caller's test account.
    if not sandbox_active():
        raise HTTPException(status_code=404, detail="Not found")

    payload_json = json.dumps(data.payload, separators=(",", ":"))
    raw_body = payload_json.encode("utf-8")
    signature_header = None
    if data.sign_with_app_secret:
        signature_header = f"sha256={_compute_signature(raw_body)}"

    result = {"processed_events": 0, "deduped_events": 0}
    if data.process_payload:
        result = await _process_webhook_payload(db, data.payload, raw_body)

    return {
        "status": "simulated",
        "signature_header": signature_header,
        "payload": data.payload,
        **result,
    }


@router.get("/dev/sample-payload")
async def sample_payloads():
    if not sandbox_active():
        raise HTTPException(status_code=404, detail="Not found")
    # Current timestamps so simulated DMs fall inside Meta's 24h window.
    now_s = int(datetime.now(timezone.utc).timestamp())
    return {
        "dm_keyword": {
            "entry": [
                {
                    "id": "<instagram_business_id>",
                    "messaging": [
                        {
                            "sender": {"id": "<customer_ig_id>"},
                            "message": {"mid": "m_1", "text": "link bhejo"},
                            "timestamp": now_s,
                        }
                    ],
                }
            ]
        },
        "comment": {
            "entry": [
                {
                    "id": "<instagram_business_id>",
                    "changes": [
                        {
                            "field": "comments",
                            "value": {
                                "from": {"id": "<customer_ig_id>", "username": "<customer_ig_username>"},
                                "text": "price?",
                                "comment_id": "1789",
                            },
                        }
                    ],
                }
            ]
        },
        "story_reply": {
            "entry": [
                {
                    "id": "<instagram_business_id>",
                    "messaging": [
                        {
                            "sender": {"id": "<customer_ig_id>"},
                            "message": {"mid": "m_2", "text": "interested", "is_story_reply": True},
                            "timestamp": now_s + 1,
                        }
                    ],
                }
            ]
        },
    }


async def handle_messaging_event(db, ig_account_id: str, messaging: dict):
    message_obj = messaging.get("message") or {}
    postback_obj = messaging.get("postback") or {}
    has_content = bool(
        message_obj.get("text")
        or postback_obj.get("payload")
        or postback_obj.get("title")
        or (message_obj.get("quick_reply") or {}).get("payload")
    )

    sender_id = str((messaging.get("sender") or {}).get("id") or "")
    if message_obj.get("is_echo") or not sender_id or sender_id == str(ig_account_id):
        return
    if not message_obj and not postback_obj:
        # Read/delivery receipts etc. are not inbound messages: they
        # must not open the 24h window or trigger automation.
        return

    user = await _find_user_for_ig_account(db, ig_account_id)
    if not user:
        return
    user_id = str(user["_id"])
    now = datetime.now(timezone.utc)
    # An inbound message opens Meta's 24h messaging window for this
    # person. Recorded on an existing contact only: creating a contact
    # here would bypass the Free-plan contact limit checked later.
    # (Contacts created while handling this event are stamped below.)
    inbound_at = min(parse_event_time(messaging.get("timestamp")) or now, now)
    await record_inbound(db, user_id, sender_id, inbound_at)

    inbound_text = (
        postback_obj.get("payload")
        or (message_obj.get("quick_reply") or {}).get("payload")
        or message_obj.get("text")
        or postback_obj.get("title")
        or ""
    )
    if is_opt_out_message(inbound_text):
        await mark_opted_out(db, user_id, sender_id, inbound_at)
        logger.info("Contact %s opted out of automation for user %s", sender_id, user_id)
        return

    contact = await db.contacts.find_one({"user_id": user_id, "ig_user_id": sender_id})
    if contact and contact.get("opted_out"):
        logger.info("Skipping automation for opted-out contact %s", sender_id)
        return

    with event_context(user_id=user_id, sender_id=sender_id, inbound_at=inbound_at):
        if _is_story_reply(messaging):
            # Exclusive: a story reply must not also fire DM keyword
            # rules (duplicate DMs for one message).
            await handle_story_reply_event(db, ig_account_id, messaging)
        elif has_content:
            await handle_dm_event(db, ig_account_id, messaging)

    # Stamp last_inbound_at on a contact created while handling this
    # event, so later follow-ups see the open 24h window too.
    await record_inbound(db, user_id, sender_id, inbound_at)


async def handle_change_event(db, ig_account_id: str, change: dict):
    field = str(change.get("field") or "")
    value = change.get("value") or {}
    # Comment time for the 7-day private-reply rule: the comment's own
    # created_time, else the webhook entry time.
    created_at = parse_event_time(value.get("created_time")) or parse_event_time(change.get("_entry_time"))
    comment_id = str(value.get("comment_id") or value.get("id") or "").strip() or None

    with event_context(comment_id=comment_id, comment_created_at=created_at):
        if field == "comments":
            await handle_comment_event(db, ig_account_id, value)
        elif field == "mentions":
            await handle_story_mention_event(db, ig_account_id, value)


async def handle_dm_event(db, ig_account_id: str, messaging: dict):
    message_obj = messaging.get("message", {})
    postback_obj = messaging.get("postback", {})

    # Ignore echoes of our own sent messages
    if message_obj.get("is_echo"):
        logger.info("Ignoring echo message")
        return

    sender_id = messaging.get("sender", {}).get("id")
    raw_text = (
        postback_obj.get("payload")
        or (message_obj.get("quick_reply") or {}).get("payload")
        or message_obj.get("text")
        or postback_obj.get("title")
        or ""
    )
    message_text = str(raw_text or "").strip().lower()

    if not sender_id or not message_text:
        return

    logger.info("DM processing started: sender_id=%s", sender_id)

    if sender_id == ig_account_id:
        return

    user = await _find_user_for_ig_account(db, ig_account_id)
    if not user:
        return

    if not user.get("instagram_access_token") or not user.get("instagram_user_id"):
        logger.warning("Skipping DM automation due to missing Instagram credentials")
        return

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    plan_limits = get_plan_limits(user_plan)
    dm_limit = plan_limits.get("dm_limit")
    if dm_limit is not None and user.get("dm_count_this_month", 0) >= dm_limit:
        logger.warning("DM limit reached")
        return

    contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": sender_id})
    if contact and str(contact.get("follow_gate_status") or "") == "awaiting" and _is_follow_confirmation_message(message_text):
        pending_rule_id = str(contact.get("follow_gate_rule_id") or "").strip()
        pending_trigger_raw = str(contact.get("follow_gate_trigger_type") or TriggerType.COMMENT.value)
        pending_trigger = TriggerType(pending_trigger_raw) if pending_trigger_raw in {t.value for t in TriggerType} else TriggerType.COMMENT

        # Fetch profile and verify real follower status from Instagram Graph API
        profile = await InstagramService.get_messaging_user_profile(
            user["instagram_access_token"], sender_id
        )
        is_following = profile.get("is_user_follow_business") if profile else None

        update_fields: dict[str, Any] = {"last_seen_at": datetime.now(timezone.utc)}
        if profile.get("username"):
            update_fields["ig_username"] = profile["username"]
        if profile.get("name"):
            update_fields["display_name"] = profile["name"]
        if isinstance(is_following, bool):
            update_fields["is_following"] = is_following

        now = datetime.now(timezone.utc)
        reprompt_count = int(contact.get("follow_gate_reprompt_count") or 0)
        reprompt_at = contact.get("follow_gate_reprompt_at")
        if reprompt_at:
            if reprompt_at.tzinfo is None:
                reprompt_at = reprompt_at.replace(tzinfo=timezone.utc)
            if (now - reprompt_at).total_seconds() >= 86400:
                reprompt_count = 0

        # released_unverified: Meta could not confirm follow status
        # after the reprompt cap, so deliver this rule once without
        # granting a permanent completion.
        released_unverified = False
        if is_following is not True:
            if reprompt_count >= 2:
                if is_following is False:
                    # Meta says not following: stay silent until they
                    # follow. A confirmed non-follower is never rewarded
                    # and the gate is never marked completed.
                    logger.info(
                        "Follow gate reprompt limit reached (%s in 24h) for sender_id=%s and Meta reports not following. Not replying.",
                        reprompt_count,
                        sender_id,
                    )
                    await db.contacts.update_one(
                        {"_id": contact["_id"]},
                        {"$set": update_fields},
                    )
                    return
                logger.info(
                    "Follow gate reprompt limit reached (%s in 24h) for sender_id=%s and follow status unknown. Releasing rule %s once.",
                    reprompt_count,
                    sender_id,
                    pending_rule_id,
                )
                released_unverified = True
            else:
                new_reprompt_count = reprompt_count + 1
                update_fields["follow_gate_reprompt_count"] = new_reprompt_count
                update_fields["follow_gate_reprompt_at"] = now
                logger.info(
                    "Follow gate check rejected for sender_id=%s: is_user_follow_business is %s (reprompt %s/2 in 24h).",
                    sender_id,
                    is_following,
                    new_reprompt_count,
                )
                await db.contacts.update_one(
                    {"_id": contact["_id"]},
                    {"$set": update_fields},
                )
                reminder_msg = _build_follow_not_followed_reminder(user)
                reminder_msg = _apply_plan_footer(reminder_msg, user_plan)
                follow_buttons = _build_follow_buttons(user)
                prompt_res = await send_dm_with_policy(
                    db,
                    user,
                    recipient_ig_id=sender_id,
                    message=reminder_msg,
                    buttons=follow_buttons,
                    rule_id=pending_rule_id,
                    trigger_type="follow_gate_reminder",
                )
                await db.dm_logs.insert_one(
                    {
                        "user_id": str(user["_id"]),
                        "rule_id": pending_rule_id,
                        "recipient_ig_id": sender_id,
                        "message_sent": reminder_msg,
                        "trigger_type": "follow_gate_reminder",
                        **dm_log_fields(prompt_res),
                        "sent_at": now,
                    }
                )
                if prompt_res.get("success"):
                    await db.users.update_one({"_id": user["_id"]}, {"$inc": {"dm_count_this_month": 1}})
                return

        logger.info(
            "Follow gate check passed (is_following=%s, reprompt_count=%s) for sender_id=%s. Delivering rule reply.",
            is_following,
            reprompt_count,
            sender_id,
        )

        if ObjectId.is_valid(pending_rule_id):
            pending_rule = await db.automation_rules.find_one(
                {
                    "_id": ObjectId(pending_rule_id),
                    "user_id": str(user["_id"]),
                    "is_active": True,
                }
            )
            if pending_rule:
                if not released_unverified:
                    await db.automation_rules.update_one(
                        {"_id": pending_rule["_id"]},
                        {"$inc": {"follow_gate_completed_count": 1}},
                    )
                await _send_rule_reply(
                    db,
                    user,
                    sender_id,
                    pending_rule,
                    pending_trigger,
                    skip_follow_gate=True,
                )

        now = datetime.now(timezone.utc)
        if released_unverified:
            # Not a completion: the next trigger of this rule prompts
            # again, and completed_follow_gate_rule_ids is untouched.
            await db.contacts.update_one(
                {"_id": contact["_id"]},
                {
                    "$set": {
                        "follow_gate_status": "released_unverified",
                        "follow_gate_released_at": now,
                        **update_fields,
                    },
                },
            )
            return
        await db.contacts.update_one(
            {"_id": contact["_id"]},
            {
                "$set": {
                    "follow_gate_status": "completed",
                    "follow_gate_completed_at": now,
                    **update_fields,
                },
                "$addToSet": {
                    "completed_follow_gate_rule_ids": pending_rule_id,
                },
            },
        )
        return

    # Check awaiting email capture
    if contact and str(contact.get("email_capture_status") or "") == "awaiting":
        pending_rule_id = str(contact.get("email_capture_rule_id") or "").strip()
        email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', message_text)
        if email_match:
            captured_email = email_match.group(0).lower()
            now = datetime.now(timezone.utc)
            await db.contacts.update_one(
                {"_id": contact["_id"]},
                {
                    "$set": {
                        "email_capture_status": "captured",
                        "captured_email": captured_email,
                        "email_captured_at": now,
                    }
                },
            )
            if ObjectId.is_valid(pending_rule_id):
                pending_rule = await db.automation_rules.find_one(
                    {
                        "_id": ObjectId(pending_rule_id),
                        "user_id": str(user["_id"]),
                        "is_active": True,
                    }
                )
                if pending_rule:
                    await db.automation_rules.update_one(
                        {"_id": pending_rule["_id"]},
                        {"$inc": {"email_captured_count": 1}},
                    )
                    success_msg = str(pending_rule.get("email_capture_success_message") or "").strip()
                    if success_msg:
                        formatted_success = success_msg.replace("{{email}}", captured_email).replace("{email}", captured_email)
                        formatted_success = _apply_plan_footer(formatted_success, user_plan)
                        await send_dm_with_policy(
                            db,
                            user,
                            recipient_ig_id=sender_id,
                            message=formatted_success,
                            rule_id=pending_rule_id,
                        )
                    pending_trigger_raw = str(contact.get("email_capture_trigger_type") or TriggerType.COMMENT.value)
                    pending_trigger = TriggerType(pending_trigger_raw) if pending_trigger_raw in {t.value for t in TriggerType} else TriggerType.COMMENT
                    await _send_rule_reply(
                        db,
                        user,
                        sender_id,
                        pending_rule,
                        pending_trigger,
                        skip_follow_gate=True,
                        skip_email_capture=True,
                    )
            return
        else:
            retry_msg = "Please reply with a valid email address (e.g. name@example.com) to receive your link! 📩"
            retry_msg = _apply_plan_footer(retry_msg, user_plan)
            await send_dm_with_policy(
                db,
                user,
                recipient_ig_id=sender_id,
                message=retry_msg,
                rule_id=pending_rule_id,
            )
            return

    # Check awaiting phone capture
    if contact and str(contact.get("phone_capture_status") or "") == "awaiting":
        pending_rule_id = str(contact.get("phone_capture_rule_id") or "").strip()
        phone_match = re.search(r'(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|\+?\d{10,15}', raw_text)
        if phone_match:
            captured_phone = re.sub(r'[^\d+]', '', phone_match.group(0))
            now = datetime.now(timezone.utc)
            await db.contacts.update_one(
                {"_id": contact["_id"]},
                {
                    "$set": {
                        "phone_capture_status": "captured",
                        "captured_phone": captured_phone,
                        "phone_captured_at": now,
                        # The lead shared their number in reply to the capture
                        # prompt, so they are opted in for WhatsApp handoff.
                        "whatsapp_number": _normalize_whatsapp_phone(captured_phone),
                        "whatsapp_opt_in": True,
                        "whatsapp_handoff_status": "ready",
                    }
                },
            )
            if ObjectId.is_valid(pending_rule_id):
                pending_rule = await db.automation_rules.find_one(
                    {
                        "_id": ObjectId(pending_rule_id),
                        "user_id": str(user["_id"]),
                        "is_active": True,
                    }
                )
                if pending_rule:
                    await db.automation_rules.update_one(
                        {"_id": pending_rule["_id"]},
                        {"$inc": {"phone_captured_count": 1}},
                    )
                    success_msg = str(pending_rule.get("capture_phone_success_message") or "").strip()
                    if success_msg:
                        formatted_success = success_msg.replace("{{phone}}", captured_phone).replace("{phone}", captured_phone)
                        formatted_success = _apply_plan_footer(formatted_success, user_plan)
                        await send_dm_with_policy(
                            db,
                            user,
                            recipient_ig_id=sender_id,
                            message=formatted_success,
                            rule_id=pending_rule_id,
                        )
                    pending_trigger_raw = str(contact.get("phone_capture_trigger_type") or TriggerType.COMMENT.value)
                    pending_trigger = TriggerType(pending_trigger_raw) if pending_trigger_raw in {t.value for t in TriggerType} else TriggerType.COMMENT
                    await _send_rule_reply(
                        db,
                        user,
                        sender_id,
                        pending_rule,
                        pending_trigger,
                        skip_follow_gate=True,
                        skip_email_capture=True,
                        skip_phone_capture=True,
                    )
            return
        else:
            retry_msg = "Please reply with a valid phone or WhatsApp number to receive your details! 📱"
            retry_msg = _apply_plan_footer(retry_msg, user_plan)
            await send_dm_with_policy(
                db,
                user,
                recipient_ig_id=sender_id,
                message=retry_msg,
                rule_id=pending_rule_id,
            )
            return

    dm_rules_query = {
        "user_id": str(user["_id"]),
        "is_active": True,
        "trigger_type": {"$in": [TriggerType.KEYWORD, TriggerType.NEW_DM]},
    }
    logger.info(f"DM rules Mongo query: {json.dumps(dm_rules_query, default=str)}")

    rules = await db.automation_rules.find(dm_rules_query).to_list(100)
    _rule_limit = get_plan_limits(user_plan).get("rules")
    if _rule_limit is not None:
        rules = rules[: int(_rule_limit)]

    logger.info(
        f"DM rules fetched: count={len(rules)}, sender_id={sender_id}, rule_ids={[str(rule.get('_id')) for rule in rules]}"
    )

    def _rule_trigger_val(r):
        tt = r.get("trigger_type")
        return tt.value if hasattr(tt, "value") else str(tt or "")

    keyword_rules = [r for r in rules if _rule_trigger_val(r) != TriggerType.NEW_DM.value]
    new_dm_rules = [r for r in rules if _rule_trigger_val(r) == TriggerType.NEW_DM.value]

    matched_keyword_rule = False
    for rule in keyword_rules:
        keywords = [k for k in rule.get("keywords", []) if k]
        match_mode = str(rule.get("match_mode") or "contains").lower()

        logger.info(
            "DM keyword match run: sender_id=%s, rule_id=%s, match_mode=%s",
            sender_id,
            rule.get("_id"),
            match_mode,
        )

        is_match, matched_kw = _evaluate_keyword_match(message_text, keywords, match_mode, user_plan)

        logger.info("DM keyword match result: sender_id=%s, rule_id=%s, is_match=%s, matched_kw=%s", sender_id, rule.get("_id"), is_match, matched_kw)

        if is_match:
            matched_keyword_rule = True
            await db.automation_rules.update_one({"_id": rule["_id"]}, {"$inc": {"triggers_count": 1}})
            await _send_rule_reply(db, user, sender_id, rule, TriggerType.KEYWORD, matched_keyword=matched_kw)
            break

    # If no keyword rule matched, check for NEW_DM (welcome/default reply) rules
    if not matched_keyword_rule and new_dm_rules:
        new_dm_rule = new_dm_rules[0]
        contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": sender_id})
        last_new_dm = contact.get("last_new_dm_at") if contact else None
        if isinstance(last_new_dm, str):
            try:
                last_new_dm = datetime.fromisoformat(last_new_dm.replace("Z", "+00:00"))
            except Exception:
                last_new_dm = None

        should_fire = True
        if last_new_dm is not None:
            elapsed = (datetime.now(timezone.utc) - last_new_dm).total_seconds()
            if elapsed < 24 * 3600:
                should_fire = False
                logger.info(
                    "NEW_DM rule skipped for sender_id=%s: already fired %ss ago (< 24h)",
                    sender_id,
                    int(elapsed),
                )

        if should_fire:
            now = datetime.now(timezone.utc)
            await db.automation_rules.update_one({"_id": new_dm_rule["_id"]}, {"$inc": {"triggers_count": 1}})
            logger.info("Triggering NEW_DM rule %s for sender_id=%s", new_dm_rule.get("_id"), sender_id)
            dm_sent = await _send_rule_reply(db, user, sender_id, new_dm_rule, TriggerType.NEW_DM)
            if dm_sent:
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": sender_id},
                    {
                        "$set": {"last_new_dm_at": now},
                        "$setOnInsert": {"user_id": str(user["_id"]), "ig_user_id": sender_id, "first_seen_at": now},
                    },
                    upsert=True,
                )

async def handle_story_mention_event(db, ig_account_id: str, value: dict):
    # Meta sends: {"media_id": "...", "comment_id": "...", "from": {"id": "..."}}
    sender_id = (value.get("from") or {}).get("id")
    if not sender_id:
        return

    user = await _find_user_for_ig_account(db, ig_account_id)
    if not user or not user.get("instagram_access_token"):
        return

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    plan_limits = get_plan_limits(user_plan)
    dm_limit = plan_limits.get("dm_limit")
    if dm_limit is not None and user.get("dm_count_this_month", 0) >= dm_limit:
        return

    rules = await db.automation_rules.find({
        "user_id": str(user["_id"]),
        "is_active": True,
        "trigger_type": {"$in": [
            TriggerType.STORY_MENTION.value,
            TriggerType.STORY_MENTION,
        ]},
    }).to_list(100)

    if not rules:
        return

    target_rule = rules[0]
    matched_kw = (target_rule.get("keywords") or ["story_mention"])[0]
    await db.automation_rules.update_one({"_id": target_rule["_id"]}, {"$inc": {"triggers_count": 1}})
    # A story mention is not an inbound DM, so it does not open the 24h
    # window: deliver as the one private reply to the mention comment.
    mention_comment_id = str(value.get("comment_id") or "").strip() or None
    await _send_rule_reply(
        db, user, sender_id, target_rule, TriggerType.STORY_MENTION,
        matched_keyword=matched_kw, comment_id=mention_comment_id,
    )

async def handle_story_reply_event(db, ig_account_id: str, messaging: dict):
    sender_id = (messaging.get("sender") or {}).get("id")
    message_text = str((messaging.get("message") or {}).get("text") or "").lower()

    if not sender_id:
        return

    user = await _find_user_for_ig_account(db, ig_account_id)
    if not user:
        return

    if not user.get("instagram_access_token") or not user.get("instagram_user_id"):
        return

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    plan_limits = get_plan_limits(user_plan)
    dm_limit = plan_limits.get("dm_limit")
    if dm_limit is not None and user.get("dm_count_this_month", 0) >= dm_limit:
        return

    rules = await db.automation_rules.find(
        {
            "user_id": str(user["_id"]),
            "is_active": True,
            "trigger_type": {"$in": [TriggerType.STORY_REPLY.value, TriggerType.STORY_REPLY]},
        }
    ).to_list(100)

    for rule in rules:
        rule_keywords = [k for k in rule.get("keywords", []) if k]
        match_mode = str(rule.get("match_mode") or "contains").lower()
        if rule_keywords:
            is_match, matched_kw = _evaluate_keyword_match(message_text, rule_keywords, match_mode, user_plan)
        else:
            is_match = True
            raw_text = ((messaging.get("message") or {}).get("text") or "").strip()
            matched_kw = raw_text.split()[0] if raw_text else ""
        if is_match:
            await db.automation_rules.update_one({"_id": rule["_id"]}, {"$inc": {"triggers_count": 1}})
            await _send_rule_reply(db, user, sender_id, rule, TriggerType.STORY_REPLY, matched_keyword=matched_kw)
            break


async def handle_comment_event(db, ig_account_id: str, value: dict):
    from_obj = value.get("from", {}) or {}
    commenter_id = str(from_obj.get("id") or "").strip()
    commenter_username = str(from_obj.get("username") or "").strip()
    commenter_name = str(from_obj.get("name") or "").strip()
    raw_comment_text = str(value.get("text", "") or "")
    comment_text = raw_comment_text.lower()
    comment_id = str(value.get("comment_id") or value.get("id") or "").strip()
    media_id, media_kind = _extract_comment_media_context(value)

    if not commenter_id or not comment_text:
        return

    # Skip when commenter_id == ig_account_id
    if commenter_id == str(ig_account_id):
        logger.info("Skipping comment from our own account ig_account_id=%s", ig_account_id)
        return

    parent_ids = {
        str(value.get("parent_id") or "").strip(),
        str((value.get("parent") or {}).get("id") or "").strip(),
        str((value.get("parent") or {}).get("from", {}).get("id") or "").strip(),
    }
    parent_ids.discard("")

    if str(ig_account_id) in parent_ids:
        logger.info("Skipping comment with parent_id matching ig_account_id=%s", ig_account_id)
        return

    user = await _find_user_for_ig_account(db, ig_account_id)
    if not user:
        return

    commenter_contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": commenter_id})
    if commenter_contact and commenter_contact.get("opted_out"):
        # Opted out: no private reply and no public comment reply.
        logger.info("Skipping comment automation for opted-out contact %s", commenter_id)
        return

    our_account_ids = {str(ig_account_id)}
    if user.get("instagram_user_id"):
        our_account_ids.add(str(user["instagram_user_id"]))
    for acc in user.get("instagram_account_ids") or []:
        if acc:
            our_account_ids.add(str(acc))
    our_account_ids.discard("")

    if commenter_id in our_account_ids:
        logger.info("Skipping comment from our own account (user account ID match)")
        return

    if parent_ids & our_account_ids:
        logger.info("Skipping comment with parent_id from our account: %s", parent_ids & our_account_ids)
        return

    if not user.get("instagram_access_token") or not user.get("instagram_user_id"):
        logger.warning("Skipping comment automation due to missing Instagram credentials")
        return

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    plan_limits = get_plan_limits(user_plan)
    dm_limit = plan_limits.get("dm_limit")
    if dm_limit is not None and user.get("dm_count_this_month", 0) >= dm_limit:
        return

    rules = await db.automation_rules.find(
        {
            "user_id": str(user["_id"]),
            "is_active": True,
            "trigger_type": {"$in": [TriggerType.COMMENT, TriggerType.POST_COMMENT, TriggerType.REEL_COMMENT]},
        }
    ).to_list(100)
    _rule_limit = get_plan_limits(user_plan).get("rules")
    if _rule_limit is not None:
        rules = rules[: int(_rule_limit)]

    for rule in rules:
        if not _comment_rule_matches(rule, media_id, media_kind):
            continue

        rule_keywords = [k for k in rule.get("keywords", []) if k]
        match_mode = str(rule.get("match_mode") or "contains").lower()
        any_comment_keyword = bool(rule.get("any_comment_keyword", False))

        if rule_keywords:
            keyword_match, matched_kw = _evaluate_keyword_match(raw_comment_text, rule_keywords, match_mode, user_plan)
        elif any_comment_keyword:
            keyword_match = True
            first_word = raw_comment_text.strip().split()[0] if raw_comment_text.strip() else ""
            matched_kw = first_word.strip("!?. ,#")
        else:
            keyword_match = False
            matched_kw = ""

        if keyword_match:
            raw_trigger = str(rule.get("trigger_type") or TriggerType.POST_COMMENT)
            trigger_type = TriggerType(raw_trigger) if raw_trigger in {t.value for t in TriggerType} else TriggerType.POST_COMMENT

            await db.automation_rules.update_one({"_id": rule["_id"]}, {"$inc": {"triggers_count": 1}})

            # Enforce contact limit BEFORE enrichment upsert creates a
            # new contact (previously the upsert bypassed the limit).
            if not await _ensure_contact_create_allowed(db, user, commenter_id):
                logger.warning("Contact limit reached; skipping comment automation for %s", commenter_id)
                return
            # Enrich contact record with username/display_name directly from comment webhook payload
            if commenter_username or commenter_name:
                contact_update = {}
                display_val = commenter_name or commenter_username
                if display_val:
                    contact_update["display_name"] = display_val
                if commenter_username:
                    contact_update["ig_username"] = commenter_username
                now = datetime.now(timezone.utc)
                await db.contacts.update_one(
                    {"user_id": str(user["_id"]), "ig_user_id": commenter_id},
                    {
                        "$set": contact_update,
                        "$setOnInsert": {
                            "user_id": str(user["_id"]),
                            "ig_user_id": commenter_id,
                            "first_seen_at": now,
                        },
                    },
                    upsert=True,
                )

            # 1. Public comment reply (if enabled and user is Pro)
            if user_plan == PlanType.Pro and bool(rule.get("public_comment_reply_enabled", False)) and comment_id:
                templates = list(rule.get("public_comment_reply_templates") or [])
                if not templates and rule.get("public_comment_reply_template"):
                    templates = [rule["public_comment_reply_template"]]
                if templates:
                    import random
                    chosen_template = random.choice(templates)
                    commenter_handle = commenter_username or commenter_id
                    public_reply = _render_comment_template(chosen_template, commenter_handle, raw_comment_text)
                    if public_reply:
                        await InstagramService.reply_to_comment(
                            access_token=user["instagram_access_token"],
                            comment_id=comment_id,
                            message=public_reply,
                        )

            # 2. Smart Anti-Spam Cooldown check for In-DM delivery
            try:
                cooldown_hours = int(rule.get("comment_cooldown_hours") or 0)
            except (TypeError, ValueError):
                cooldown_hours = 0
            skip_dm_cooldown = False
            if cooldown_hours > 0 and media_id:
                contact = await db.contacts.find_one({"user_id": str(user["_id"]), "ig_user_id": commenter_id})
                if contact:
                    comment_dm_hist = contact.get("comment_dm_history", {}) or {}
                    media_key = str(media_id).replace(".", "_")
                    last_dm_time = comment_dm_hist.get(media_key)
                    if last_dm_time:
                        if isinstance(last_dm_time, str):
                            try:
                                last_dm_time = datetime.fromisoformat(last_dm_time.replace("Z", "+00:00"))
                            except Exception:
                                last_dm_time = None
                        if last_dm_time:
                            diff_seconds = (datetime.now(timezone.utc) - last_dm_time).total_seconds()
                            if diff_seconds < cooldown_hours * 3600:
                                skip_dm_cooldown = True
                                logger.info(
                                    "Comment DM skipped for commenter=%s on media=%s due to anti-spam cooldown (%s hrs)",
                                    commenter_id,
                                    media_id,
                                    cooldown_hours,
                                )

            if not skip_dm_cooldown:
                if not matched_kw and rule.get("keywords"):
                    matched_kw = rule["keywords"][0]
                if not matched_kw:
                    first_word = raw_comment_text.strip().split()[0] if raw_comment_text.strip() else ""
                    matched_kw = first_word

                dm_sent = await _send_rule_reply(
                    db,
                    user,
                    commenter_id,
                    rule,
                    trigger_type,
                    matched_keyword=matched_kw,
                    comment_id=comment_id,
                )

                if dm_sent and media_id:
                    media_key = str(media_id).replace(".", "_")
                    now = datetime.now(timezone.utc)
                    await db.contacts.update_one(
                        {"user_id": str(user["_id"]), "ig_user_id": commenter_id},
                        {"$set": {f"comment_dm_history.{media_key}": now}},
                        upsert=True,
                    )
            break
