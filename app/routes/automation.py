import hashlib
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from app.database import get_db
from app.models.models import (
    AutomationRuleCreate,
    CommentMediaFilterType,
    CommentTargetType,
    PlanType,
    TriggerType,
    get_plan_limits,
    get_plan_type,
)
from app.routes.auth import get_current_user
from app.security import limiter
from app.services.instagram import InstagramService
from bson import ObjectId

router = APIRouter()


def _normalize_match_mode(match_mode: str | None) -> str:
    mode = (match_mode or "contains").strip().lower()
    if mode in {"exact", "contains", "starts_with", "hinglish", "multilingual"}:
        return mode
    return "contains"


def _resolve_match_mode_for_plan(user_plan: PlanType, requested_mode: str | None) -> str:
    requested = _normalize_match_mode(requested_mode)
    if requested in {"hinglish", "multilingual"} and user_plan != PlanType.Pro:
        return "contains"
    return requested


def _sanitize_text(value: str) -> str:
    # Remove script blocks first, then strip all remaining HTML tags.
    no_scripts = re.sub(r"<script[^>]*>.*?</script>", "", value, flags=re.IGNORECASE | re.DOTALL)
    return re.sub(r"<[^>]+>", "", no_scripts).strip()


def _sanitize_and_validate_rule_payload(data: AutomationRuleCreate) -> tuple[str, str, list[str]]:
    name = _sanitize_text(data.name)
    reply_message = _sanitize_text(data.resolved_reply_message)
    keywords = [_sanitize_text(k) for k in data.keywords if _sanitize_text(k)]

    if not name:
        raise HTTPException(status_code=422, detail="Rule name is required")
    if len(name) > 100:
        raise HTTPException(status_code=422, detail="Rule name must be 100 characters or fewer")
    if len(reply_message) > 1000:
        raise HTTPException(status_code=422, detail="Reply message must be 1000 characters or fewer")
    if len(keywords) > 20:
        raise HTTPException(status_code=422, detail="Maximum 20 keywords allowed")
    if any(len(keyword) > 50 for keyword in keywords):
        raise HTTPException(status_code=422, detail="Each keyword must be 50 characters or fewer")

    return name, reply_message, keywords


def _optional_text(value: str | None) -> str | None:
    text = (value or "").strip()
    return text or None


def _normalize_comment_target_type(value: str | CommentTargetType | None) -> str | None:
    if value is None:
        return None
    normalized = value.value if isinstance(value, CommentTargetType) else str(value)
    normalized = normalized.strip().lower()
    if normalized in {"specific", "any"}:
        return normalized
    return None


def _sanitize_public_comment_reply_template(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = _sanitize_text(value)
    if not cleaned:
        return None
    if len(cleaned) > 300:
        raise HTTPException(status_code=422, detail="Public comment reply must be 300 characters or fewer")
    return cleaned


def _sanitize_attachment_url(value: str | None) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    if len(text) > 2048:
        raise HTTPException(status_code=422, detail="Attachment URL must be 2048 characters or fewer")
    if not re.match(r"^https://", text, flags=re.IGNORECASE):
        raise HTTPException(status_code=422, detail="Attachment URL must use https")
    return text


ATTACHMENT_ALLOWED_TRIGGERS = {
    TriggerType.KEYWORD.value,
    TriggerType.NEW_DM.value,
    TriggerType.STORY_REPLY.value,
    TriggerType.STORY_MENTION.value,
    TriggerType.COMMENT.value,
    TriggerType.POST_COMMENT.value,
    TriggerType.REEL_COMMENT.value,
}


async def _validate_rule_attachment_url(url: str | None) -> None:
    if not url:
        return
    is_valid, err_msg = await InstagramService.validate_attachment_url(url)
    if not is_valid:
        raise HTTPException(status_code=422, detail=err_msg or "Invalid attachment URL")


def _require_comment_pro_features(user_plan: PlanType, enabled: bool, field_name: str) -> None:
    if enabled and user_plan != PlanType.Pro:
        raise HTTPException(status_code=403, detail=f"{field_name} is available on the Pro plan only")


def _require_comment_starter_or_pro_features(user_plan: PlanType, enabled: bool, field_name: str) -> None:
    if enabled and user_plan not in {PlanType.Starter, PlanType.Pro}:
        raise HTTPException(status_code=403, detail=f"{field_name} is available on Starter and Pro plans only")


def _reject_follow_up_feature(enabled: bool) -> None:
    if enabled:
        raise HTTPException(status_code=403, detail="Follow-up automation is not part of the current plan contract")


def _normalize_comment_media_filter(value: str | CommentMediaFilterType | None) -> str:
    if value is None:
        return "all"
    normalized = value.value if isinstance(value, CommentMediaFilterType) else str(value)
    normalized = normalized.strip().lower()
    if normalized in {"post", "reel", "all"}:
        return normalized
    return "all"


def _normalize_trigger_type(value: TriggerType | str) -> str:
    trigger = value.value if isinstance(value, TriggerType) else str(value)
    trigger = trigger.strip().lower()
    if trigger in {t.value for t in TriggerType}:
        return trigger
    return TriggerType.KEYWORD.value


def _comment_default_filter(trigger_type: str) -> str:
    if trigger_type == TriggerType.POST_COMMENT.value:
        return "post"
    if trigger_type == TriggerType.REEL_COMMENT.value:
        return "reel"
    return "all"


def _safe_str(value) -> str | None:
    """Strip strings; coerce legacy non-string values instead of crashing."""
    if value is None:
        return None
    return str(value).strip() or None


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _serialize_rule(rule: dict) -> dict:
    trigger_type = _normalize_trigger_type(rule.get("trigger_type", TriggerType.KEYWORD.value))
    comment_target_type = _normalize_comment_target_type(rule.get("comment_target_type"))
    comment_media_filter = _normalize_comment_media_filter(rule.get("comment_media_filter") or _comment_default_filter(trigger_type))

    serialized = dict(rule)
    serialized["trigger_type"] = trigger_type
    serialized["comment_target_type"] = comment_target_type if trigger_type in {TriggerType.COMMENT.value, TriggerType.POST_COMMENT.value, TriggerType.REEL_COMMENT.value} else None
    if serialized["comment_target_type"] is None and trigger_type in {TriggerType.COMMENT.value, TriggerType.POST_COMMENT.value, TriggerType.REEL_COMMENT.value}:
        serialized["comment_target_type"] = CommentTargetType.ANY.value
    serialized["comment_media_filter"] = comment_media_filter if trigger_type in {TriggerType.COMMENT.value, TriggerType.POST_COMMENT.value, TriggerType.REEL_COMMENT.value} else "all"
    serialized["comment_media_id"] = _safe_str(rule.get("comment_media_id"))
    serialized["comment_media_permalink"] = _safe_str(rule.get("comment_media_permalink"))
    serialized["comment_media_caption"] = _safe_str(rule.get("comment_media_caption"))
    serialized["comment_media_type"] = _safe_str(rule.get("comment_media_type"))
    serialized["dm_attachment_url"] = _safe_str(rule.get("dm_attachment_url"))
    serialized["dm_attachment_type"] = _safe_str(rule.get("dm_attachment_type"))
    serialized["attachment_url_hash"] = rule.get("attachment_url_hash")
    val_at = rule.get("attachment_validated_at")
    serialized["attachment_validated_at"] = val_at.isoformat() if hasattr(val_at, "isoformat") else val_at
    serialized["any_comment_keyword"] = bool(rule.get("any_comment_keyword", True))
    serialized["public_comment_reply_enabled"] = bool(rule.get("public_comment_reply_enabled", False))
    serialized["public_comment_reply_template"] = _safe_str(rule.get("public_comment_reply_template"))

    # Rotating comment templates
    templates = list(rule.get("public_comment_reply_templates") or [])
    if not templates and serialized["public_comment_reply_template"]:
        templates = [serialized["public_comment_reply_template"]]
    serialized["public_comment_reply_templates"] = templates

    # Interactive DM buttons
    serialized["dm_buttons"] = list(rule.get("dm_buttons") or [])

    # Lead capture & delay
    serialized["capture_email_enabled"] = bool(rule.get("capture_email_enabled", False))
    serialized["email_capture_prompt"] = _safe_str(rule.get("email_capture_prompt"))
    serialized["email_capture_success_message"] = _safe_str(rule.get("email_capture_success_message"))
    serialized["capture_phone_enabled"] = bool(rule.get("capture_phone_enabled", False))
    serialized["capture_phone_prompt"] = _safe_str(rule.get("capture_phone_prompt"))
    serialized["capture_phone_success_message"] = _safe_str(rule.get("capture_phone_success_message"))
    serialized["add_contact_tags"] = list(rule.get("add_contact_tags") or [])
    serialized["comment_cooldown_hours"] = _safe_int(rule.get("comment_cooldown_hours"), 24)
    serialized["reply_delay_seconds"] = _safe_int(rule.get("reply_delay_seconds"), 0)

    serialized["ask_follow_before_dm"] = bool(rule.get("ask_follow_before_dm", False))
    serialized["send_follow_up_message"] = bool(rule.get("send_follow_up_message", False))

    # Funnel analytics
    triggers = _safe_int(rule.get("triggers_count"), 0)
    sent = _safe_int(rule.get("sent_count"), 0)
    unlocked = _safe_int(rule.get("follow_gate_completed_count"), 0)
    emails = _safe_int(rule.get("email_captured_count"), 0)
    phones = _safe_int(rule.get("phone_captured_count"), 0)
    base = max(triggers, sent, 1)
    serialized["analytics"] = {
        "triggers": triggers,
        "dms_sent": sent,
        "follows_unlocked": unlocked,
        "emails_captured": emails,
        "phones_captured": phones,
        "conversion_rate": round(((emails or phones or unlocked or sent) / base) * 100, 1) if (triggers > 0 or sent > 0) else 0.0,
    }

    if "created_at" in serialized and hasattr(serialized["created_at"], "isoformat"):
        serialized["created_at"] = serialized["created_at"].isoformat()
    return serialized


def _sanitize_dm_buttons(buttons_data: list | None) -> list[dict]:
    if not buttons_data:
        return []
    if len(buttons_data) > 3:
        raise HTTPException(status_code=422, detail="Maximum 3 buttons allowed")
    sanitized = []
    for b in buttons_data:
        b_dict = b.model_dump() if hasattr(b, "model_dump") else dict(b)
        b_type = str(b_dict.get("type") or "web_url").strip().lower()
        if b_type not in {"web_url", "postback"}:
            raise HTTPException(status_code=422, detail="Button type must be 'web_url' or 'postback'")
        b_title = _sanitize_text(str(b_dict.get("title") or ""))
        if not b_title or len(b_title) > 20:
            raise HTTPException(status_code=422, detail="Button title is required and must be 20 characters or fewer")
        entry = {"type": b_type, "title": b_title}
        if b_type == "web_url":
            b_url = str(b_dict.get("url") or "").strip()
            if not b_url or not re.match(r"^https://", b_url, flags=re.IGNORECASE):
                raise HTTPException(status_code=422, detail="Button URL must be a valid https link")
            entry["url"] = b_url
        elif b_type == "postback":
            entry["payload"] = _sanitize_text(str(b_dict.get("payload") or b_title))[:100]
        sanitized.append(entry)
    return sanitized


def _sanitize_comment_templates(templates: list[str] | None, single: str | None) -> list[str]:
    sanitized: list[str] = []
    if templates:
        for t in templates[:5]:
            cleaned = _sanitize_text(str(t or ""))
            if cleaned:
                if len(cleaned) > 300:
                    raise HTTPException(status_code=422, detail="Each public comment reply must be 300 characters or fewer")
                sanitized.append(cleaned)
    elif single:
        cleaned = _sanitize_public_comment_reply_template(single)
        if cleaned:
            sanitized.append(cleaned)
    return sanitized


@router.post("/rules")
@limiter.limit("30/minute")
async def create_rule(request: Request, data: AutomationRuleCreate, db=Depends(get_db), user=Depends(get_current_user)):
    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    plan_limits = get_plan_limits(user_plan)
    match_mode = _resolve_match_mode_for_plan(user_plan, data.match_mode)
    hinglish_downgraded = (data.match_mode or "").strip().lower() in {"hinglish", "multilingual"} and user_plan != PlanType.Pro
    name, reply_message, keywords = _sanitize_and_validate_rule_payload(data)
    trigger_type = _normalize_trigger_type(data.trigger_type)
    total_rules_count = await db.automation_rules.count_documents({"user_id": str(user["_id"])})
    if total_rules_count >= 50:
        raise HTTPException(status_code=403, detail="Maximum limit of 50 total rules per account reached.")

    active_rules_count = await db.automation_rules.count_documents({"user_id": str(user["_id"]), "is_active": True})
    if plan_limits["rules"] is not None and active_rules_count >= plan_limits["rules"]:
        raise HTTPException(status_code=403, detail="Rule limit reached. Upgrade your plan.")

    is_comment_rule = trigger_type in {TriggerType.COMMENT.value, TriggerType.POST_COMMENT.value, TriggerType.REEL_COMMENT.value}
    is_new_dm_rule = trigger_type == TriggerType.NEW_DM.value
    comment_target_type = _normalize_comment_target_type(data.comment_target_type) if is_comment_rule else None
    if is_comment_rule and comment_target_type is None:
        comment_target_type = CommentTargetType.ANY.value
    comment_media_filter = _normalize_comment_media_filter(data.comment_media_filter) if is_comment_rule else "all"
    comment_media_id = _optional_text(data.comment_media_id) if is_comment_rule else None
    comment_media_permalink = _optional_text(data.comment_media_permalink) if is_comment_rule else None
    comment_media_caption = _optional_text(data.comment_media_caption) if is_comment_rule else None
    comment_media_type = _optional_text(data.comment_media_type) if is_comment_rule else None

    supports_attachment = trigger_type in ATTACHMENT_ALLOWED_TRIGGERS
    dm_attachment_url = _sanitize_attachment_url(data.dm_attachment_url) if supports_attachment else None
    dm_attachment_type = (data.dm_attachment_type or "").strip().lower() if supports_attachment and data.dm_attachment_type else None
    if dm_attachment_url and not dm_attachment_type:
        dm_attachment_type = "image"

    any_comment_keyword = bool(data.any_comment_keyword) if is_comment_rule and data.any_comment_keyword is not None else (True if is_comment_rule else False)
    public_comment_reply_enabled = bool(data.public_comment_reply_enabled) if is_comment_rule else False

    comment_templates = _sanitize_comment_templates(data.public_comment_reply_templates, data.public_comment_reply_template) if is_comment_rule else []
    public_comment_reply_template = comment_templates[0] if comment_templates else None

    dm_buttons = _sanitize_dm_buttons(data.dm_buttons)

    capture_email_enabled = bool(data.capture_email_enabled)
    email_capture_prompt = None
    email_capture_success_message = None
    if capture_email_enabled:
        _require_comment_starter_or_pro_features(user_plan, capture_email_enabled, "In-DM Lead capture")
        email_capture_prompt = _sanitize_text(data.email_capture_prompt or "What's the best email address to send your link to? 📩")
        if len(email_capture_prompt) > 500:
            raise HTTPException(status_code=422, detail="Email capture prompt must be 500 characters or fewer")
        email_capture_success_message = _sanitize_text(data.email_capture_success_message or "Thank you! We've sent it to your email. 🎉")
        if len(email_capture_success_message) > 500:
            raise HTTPException(status_code=422, detail="Email capture success message must be 500 characters or fewer")

    capture_phone_enabled = bool(data.capture_phone_enabled)
    capture_phone_prompt = None
    capture_phone_success_message = None
    if capture_phone_enabled:
        _require_comment_starter_or_pro_features(user_plan, capture_phone_enabled, "In-DM phone capture")
        capture_phone_prompt = _sanitize_text(data.capture_phone_prompt or "What's your WhatsApp or phone number so we can text you the details? 📱")
        if len(capture_phone_prompt) > 500:
            raise HTTPException(status_code=422, detail="Phone capture prompt must be 500 characters or fewer")
        capture_phone_success_message = _sanitize_text(data.capture_phone_success_message or "Thank you! We've saved your phone number. 🎉")
        if len(capture_phone_success_message) > 500:
            raise HTTPException(status_code=422, detail="Phone capture success message must be 500 characters or fewer")

    raw_tags = data.add_contact_tags or []
    add_contact_tags = [_sanitize_text(str(t).lower())[:30] for t in raw_tags if _sanitize_text(str(t))][:10]
    if add_contact_tags:
        _require_comment_starter_or_pro_features(user_plan, True, "Contact tagging")

    comment_cooldown_hours = int(data.comment_cooldown_hours if data.comment_cooldown_hours is not None else 24)
    if comment_cooldown_hours < 0 or comment_cooldown_hours > 168:
        raise HTTPException(status_code=422, detail="Comment cooldown must be between 0 and 168 hours (7 days)")

    reply_delay_seconds = int(data.reply_delay_seconds or 0)
    if reply_delay_seconds < 0 or reply_delay_seconds > 15:
        raise HTTPException(status_code=422, detail="Reply delay must be between 0 and 15 seconds")

    ask_follow_before_dm = bool(data.ask_follow_before_dm)
    send_follow_up_message = False

    if dm_attachment_type and dm_attachment_type not in {"image"}:
        raise HTTPException(status_code=422, detail="Only image attachments are supported for DM attachments")

    attachment_url_hash = None
    attachment_validated_at = None
    _require_comment_pro_features(user_plan, bool(dm_attachment_url), "DM image attachments")
    if dm_attachment_url:
        await _validate_rule_attachment_url(dm_attachment_url)
        attachment_url_hash = hashlib.sha256(dm_attachment_url.encode("utf-8")).hexdigest()
        attachment_validated_at = datetime.now(timezone.utc)

    _require_comment_pro_features(user_plan, public_comment_reply_enabled, "Public comment reply")
    _require_comment_starter_or_pro_features(user_plan, ask_follow_before_dm, "Follow-before-DM automation")
    _require_comment_starter_or_pro_features(user_plan, bool(dm_buttons), "Interactive DM buttons")
    _reject_follow_up_feature(bool(data.send_follow_up_message))

    if trigger_type == TriggerType.KEYWORD.value and len(keywords) == 0:
        raise HTTPException(status_code=422, detail="Add at least one keyword for a keyword-triggered rule")

    if is_comment_rule and not any_comment_keyword and len(keywords) == 0:
        raise HTTPException(status_code=422, detail="Add at least one keyword or enable any_comment_keyword")

    if is_new_dm_rule and len(keywords) > 0:
        keywords = []

    if is_comment_rule and public_comment_reply_enabled and not comment_templates:
        raise HTTPException(status_code=422, detail="public_comment_reply_template is required when public_comment_reply_enabled is true")

    rule_doc = {
        "user_id": str(user["_id"]),
        "name": name,
        "trigger_type": trigger_type,
        "keywords": keywords,
        "match_mode": match_mode,
        "reply_message": reply_message,
        "comment_target_type": comment_target_type,
        "comment_media_filter": comment_media_filter,
        "comment_media_id": comment_media_id,
        "comment_media_permalink": comment_media_permalink,
        "comment_media_caption": comment_media_caption,
        "comment_media_type": comment_media_type,
        "dm_attachment_url": dm_attachment_url,
        "dm_attachment_type": dm_attachment_type,
        "attachment_url_hash": attachment_url_hash,
        "attachment_validated_at": attachment_validated_at,
        "any_comment_keyword": any_comment_keyword,
        "public_comment_reply_enabled": public_comment_reply_enabled,
        "public_comment_reply_template": public_comment_reply_template,
        "public_comment_reply_templates": comment_templates,
        "dm_buttons": dm_buttons,
        "capture_email_enabled": capture_email_enabled,
        "email_capture_prompt": email_capture_prompt,
        "email_capture_success_message": email_capture_success_message,
        "capture_phone_enabled": capture_phone_enabled,
        "capture_phone_prompt": capture_phone_prompt,
        "capture_phone_success_message": capture_phone_success_message,
        "add_contact_tags": add_contact_tags,
        "comment_cooldown_hours": comment_cooldown_hours,
        "reply_delay_seconds": reply_delay_seconds,
        "ask_follow_before_dm": ask_follow_before_dm,
        "send_follow_up_message": send_follow_up_message,
        "is_active": True,
        "sent_count": 0,
        "triggers_count": 0,
        "follow_gate_completed_count": 0,
        "email_captured_count": 0,
        "phone_captured_count": 0,
        "created_at": datetime.now(timezone.utc),
    }
    result = await db.automation_rules.insert_one(rule_doc)
    rule_doc["_id"] = str(result.inserted_id)
    resp = {"rule": _serialize_rule(rule_doc)}
    if hinglish_downgraded:
        warning_msg = "Hinglish keyword matching is available on the Pro plan only (multilingual matching for Telugu, Tamil, Kannada and Malayalam is included) and has been downgraded to 'contains'."
        resp["warning"] = warning_msg
        resp["rule"]["warning"] = warning_msg
    return resp


@router.get("/rules")
async def list_rules(db=Depends(get_db), user=Depends(get_current_user)):
    rules = await db.automation_rules.find({"user_id": str(user["_id"])}).sort("created_at", -1).to_list(100)
    for r in rules:
        r["_id"] = str(r["_id"])
    return {"rules": [_serialize_rule(r) for r in rules]}


@router.patch("/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: str, db=Depends(get_db), user=Depends(get_current_user)):
    if not ObjectId.is_valid(rule_id):
        raise HTTPException(status_code=400, detail="Invalid rule ID")
    rule_object_id = ObjectId(rule_id)
    rule = await db.automation_rules.find_one({"_id": rule_object_id, "user_id": str(user["_id"])})
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    new_status = not rule["is_active"]
    if new_status:
        user_plan = get_plan_type(user.get("plan", PlanType.Free))
        plan_limits = get_plan_limits(user_plan)
        if plan_limits["rules"] is not None:
            active_rules_count = await db.automation_rules.count_documents({"user_id": str(user["_id"]), "is_active": True})
            if active_rules_count >= plan_limits["rules"]:
                raise HTTPException(status_code=403, detail="Rule limit reached. Upgrade your plan or deactivate an existing rule.")
    await db.automation_rules.update_one(
        {"_id": rule_object_id, "user_id": str(user["_id"])},
        # Manual toggle: clear any billing auto-deactivation marker so
        # a later upgrade/restore never overrides this choice.
        {"$set": {
            "is_active": new_status,
            "auto_deactivated_by_billing": False,
            "auto_deactivated_at": None,
        }},
    )
    return {"rule_id": rule_id, "is_active": new_status}


@router.put("/rules/{rule_id}")
@limiter.limit("30/minute")
async def update_rule(request: Request, rule_id: str, data: AutomationRuleCreate, db=Depends(get_db), user=Depends(get_current_user)):
    if not ObjectId.is_valid(rule_id):
        raise HTTPException(status_code=400, detail="Invalid rule ID")
    rule_object_id = ObjectId(rule_id)
    existing_rule = await db.automation_rules.find_one({"_id": rule_object_id, "user_id": str(user["_id"])})
    if not existing_rule:
        raise HTTPException(status_code=404, detail="Rule not found")

    user_plan = get_plan_type(user.get("plan", PlanType.Free))
    match_mode = _resolve_match_mode_for_plan(user_plan, data.match_mode)
    hinglish_downgraded = (
        user_plan != PlanType.Pro
        and (
            (data.match_mode or "").strip().lower() in {"hinglish", "multilingual"}
            or existing_rule.get("match_mode") in {"hinglish", "multilingual"}
        )
    )

    name, reply_message, keywords = _sanitize_and_validate_rule_payload(data)
    trigger_type = _normalize_trigger_type(data.trigger_type)
    is_comment_rule = trigger_type in {TriggerType.COMMENT.value, TriggerType.POST_COMMENT.value, TriggerType.REEL_COMMENT.value}
    is_new_dm_rule = trigger_type == TriggerType.NEW_DM.value
    comment_target_type = _normalize_comment_target_type(data.comment_target_type) if is_comment_rule else None
    if is_comment_rule and comment_target_type is None:
        comment_target_type = CommentTargetType.ANY.value
    comment_media_filter = _normalize_comment_media_filter(data.comment_media_filter) if is_comment_rule else "all"
    comment_media_id = _optional_text(data.comment_media_id) if is_comment_rule else None
    comment_media_permalink = _optional_text(data.comment_media_permalink) if is_comment_rule else None
    comment_media_caption = _optional_text(data.comment_media_caption) if is_comment_rule else None
    comment_media_type = _optional_text(data.comment_media_type) if is_comment_rule else None

    supports_attachment = trigger_type in ATTACHMENT_ALLOWED_TRIGGERS
    dm_attachment_url = _sanitize_attachment_url(data.dm_attachment_url) if supports_attachment else None
    dm_attachment_type = (data.dm_attachment_type or "").strip().lower() if supports_attachment and data.dm_attachment_type else None
    if dm_attachment_url and not dm_attachment_type:
        dm_attachment_type = "image"

    any_comment_keyword = bool(data.any_comment_keyword) if is_comment_rule and data.any_comment_keyword is not None else (True if is_comment_rule else False)
    public_comment_reply_enabled = bool(data.public_comment_reply_enabled) if is_comment_rule else False
    comment_templates = _sanitize_comment_templates(data.public_comment_reply_templates, data.public_comment_reply_template) if is_comment_rule else []
    public_comment_reply_template = comment_templates[0] if comment_templates else None

    # On downgrade: strip Pro features rather than blocking PUT edits
    attachment_url_hash = None
    attachment_validated_at = None
    if user_plan != PlanType.Pro:
        dm_attachment_url = None
        dm_attachment_type = None
        public_comment_reply_enabled = False
        public_comment_reply_template = None
        comment_templates = []
    else:
        if dm_attachment_url:
            current_hash = hashlib.sha256(dm_attachment_url.encode("utf-8")).hexdigest()
            if (
                existing_rule.get("attachment_url_hash") == current_hash
                and existing_rule.get("attachment_validated_at")
            ):
                attachment_url_hash = current_hash
                attachment_validated_at = existing_rule.get("attachment_validated_at")
            else:
                await _validate_rule_attachment_url(dm_attachment_url)
                attachment_url_hash = current_hash
                attachment_validated_at = datetime.now(timezone.utc)
        if is_comment_rule and public_comment_reply_enabled and not comment_templates:
            raise HTTPException(status_code=422, detail="public_comment_reply_template is required when public_comment_reply_enabled is true")

    dm_buttons = _sanitize_dm_buttons(data.dm_buttons)

    capture_email_enabled = bool(data.capture_email_enabled)
    email_capture_prompt = None
    email_capture_success_message = None
    if capture_email_enabled:
        _require_comment_starter_or_pro_features(user_plan, capture_email_enabled, "In-DM Lead capture")
        email_capture_prompt = _sanitize_text(data.email_capture_prompt or "What's the best email address to send your link to? 📩")
        if len(email_capture_prompt) > 500:
            raise HTTPException(status_code=422, detail="Email capture prompt must be 500 characters or fewer")
        email_capture_success_message = _sanitize_text(data.email_capture_success_message or "Thank you! We've sent it to your email. 🎉")
        if len(email_capture_success_message) > 500:
            raise HTTPException(status_code=422, detail="Email capture success message must be 500 characters or fewer")

    capture_phone_enabled = bool(data.capture_phone_enabled)
    capture_phone_prompt = None
    capture_phone_success_message = None
    if capture_phone_enabled:
        _require_comment_starter_or_pro_features(user_plan, capture_phone_enabled, "In-DM phone capture")
        capture_phone_prompt = _sanitize_text(data.capture_phone_prompt or "What's your WhatsApp or phone number so we can text you the details? 📱")
        if len(capture_phone_prompt) > 500:
            raise HTTPException(status_code=422, detail="Phone capture prompt must be 500 characters or fewer")
        capture_phone_success_message = _sanitize_text(data.capture_phone_success_message or "Thank you! We've saved your phone number. 🎉")
        if len(capture_phone_success_message) > 500:
            raise HTTPException(status_code=422, detail="Phone capture success message must be 500 characters or fewer")

    raw_tags = data.add_contact_tags or []
    add_contact_tags = [_sanitize_text(str(t).lower())[:30] for t in raw_tags if _sanitize_text(str(t))][:10]
    if add_contact_tags:
        _require_comment_starter_or_pro_features(user_plan, True, "Contact tagging")

    comment_cooldown_hours = int(data.comment_cooldown_hours if data.comment_cooldown_hours is not None else 24)
    if comment_cooldown_hours < 0 or comment_cooldown_hours > 168:
        raise HTTPException(status_code=422, detail="Comment cooldown must be between 0 and 168 hours (7 days)")

    reply_delay_seconds = int(data.reply_delay_seconds or 0)
    if reply_delay_seconds < 0 or reply_delay_seconds > 15:
        raise HTTPException(status_code=422, detail="Reply delay must be between 0 and 15 seconds")

    ask_follow_before_dm = bool(data.ask_follow_before_dm)
    send_follow_up_message = False

    if dm_attachment_type and dm_attachment_type not in {"image"}:
        raise HTTPException(status_code=422, detail="Only image attachments are supported for DM attachments")

    _require_comment_starter_or_pro_features(user_plan, ask_follow_before_dm, "Follow-before-DM automation")
    _require_comment_starter_or_pro_features(user_plan, bool(dm_buttons), "Interactive DM buttons")
    _reject_follow_up_feature(bool(data.send_follow_up_message))

    if trigger_type == TriggerType.KEYWORD.value and len(keywords) == 0:
        raise HTTPException(status_code=422, detail="Add at least one keyword for a keyword-triggered rule")

    if is_comment_rule and not any_comment_keyword and len(keywords) == 0:
        raise HTTPException(status_code=422, detail="Add at least one keyword or enable any_comment_keyword")

    if is_new_dm_rule:
        keywords = []

    await db.automation_rules.update_one(
        {"_id": rule_object_id, "user_id": str(user["_id"])},
        {"$set": {
            "name": name,
            "trigger_type": trigger_type,
            "keywords": keywords,
            "match_mode": match_mode,
            "reply_message": reply_message,
            "comment_target_type": comment_target_type,
            "comment_media_filter": comment_media_filter,
            "comment_media_id": comment_media_id,
            "comment_media_permalink": comment_media_permalink,
            "comment_media_caption": comment_media_caption,
            "comment_media_type": comment_media_type,
            "dm_attachment_url": dm_attachment_url,
            "dm_attachment_type": dm_attachment_type,
            "attachment_url_hash": attachment_url_hash,
            "attachment_validated_at": attachment_validated_at,
            "any_comment_keyword": any_comment_keyword,
            "public_comment_reply_enabled": public_comment_reply_enabled,
            "public_comment_reply_template": public_comment_reply_template,
            "public_comment_reply_templates": comment_templates,
            "dm_buttons": dm_buttons,
            "capture_email_enabled": capture_email_enabled,
            "email_capture_prompt": email_capture_prompt,
            "email_capture_success_message": email_capture_success_message,
            "capture_phone_enabled": capture_phone_enabled,
            "capture_phone_prompt": capture_phone_prompt,
            "capture_phone_success_message": capture_phone_success_message,
            "add_contact_tags": add_contact_tags,
            "comment_cooldown_hours": comment_cooldown_hours,
            "reply_delay_seconds": reply_delay_seconds,
            "ask_follow_before_dm": ask_follow_before_dm,
            "send_follow_up_message": send_follow_up_message,
        }}
    )
    updated_rule = await db.automation_rules.find_one({"_id": rule_object_id, "user_id": str(user["_id"])})
    if not updated_rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    updated_rule["_id"] = str(updated_rule["_id"])
    resp = {"updated": True, "rule": _serialize_rule(updated_rule)}
    if hinglish_downgraded:
        warning_msg = "Hinglish keyword matching is available on the Pro plan only (multilingual matching for Telugu, Tamil, Kannada and Malayalam is included) and has been downgraded to 'contains'."
        resp["warning"] = warning_msg
        resp["rule"]["warning"] = warning_msg
    return resp


@router.delete("/rules/{rule_id}")
async def delete_rule(rule_id: str, db=Depends(get_db), user=Depends(get_current_user)):
    if not ObjectId.is_valid(rule_id):
        raise HTTPException(status_code=400, detail="Invalid rule ID")
    rule_object_id = ObjectId(rule_id)
    result = await db.automation_rules.delete_one({"_id": rule_object_id, "user_id": str(user["_id"])})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"deleted": True}
