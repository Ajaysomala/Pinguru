from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import Optional, List
from datetime import datetime, timezone
from enum import Enum
import re

# ── Enums ─────────────────────────────────────────────────────────────────────

class PlanType(str, Enum):
    Free    = "free"
    Starter = "starter"
    Pro     = "pro"


def get_plan_type(plan: str | PlanType) -> PlanType:
    if isinstance(plan, PlanType):
        return plan
    if not plan:
        return PlanType.Free
    normalized = str(plan).strip().lower()
    try:
        return PlanType(normalized)
    except ValueError:
        return PlanType.Free


class TriggerType(str, Enum):
    KEYWORD       = "keyword"
    NEW_DM        = "new_dm"
    STORY_REPLY   = "story_reply"
    STORY_MENTION = "story_mention"
    COMMENT       = "comment"
    POST_COMMENT  = "post_comment"
    REEL_COMMENT  = "reel_comment"


class CommentTargetType(str, Enum):
    SPECIFIC = "specific"
    ANY = "any"


class CommentMediaFilterType(str, Enum):
    POST = "post"
    REEL = "reel"
    ALL = "all"

class RuleButton(BaseModel):
    type: str = Field("web_url", max_length=32)  # "web_url" or "postback"
    title: str = Field(..., max_length=100)
    url: Optional[str] = Field(None, max_length=2048)
    payload: Optional[str] = Field(None, max_length=1000)

# ── Contact ───────────────────────────────────────────────────────────────────

class Contact(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    user_id: str
    ig_user_id: str
    ig_username: Optional[str] = None
    display_name: Optional[str] = None
    last_triggered_rule_id: Optional[str] = None
    trigger_type: Optional[TriggerType] = None
    dm_count: int = 0
    captured_email: Optional[str] = None
    email_captured_at: Optional[datetime] = None
    email_capture_status: Optional[str] = None  # None, "awaiting", "captured"
    email_capture_rule_id: Optional[str] = None
    captured_phone: Optional[str] = None
    phone_captured_at: Optional[datetime] = None
    phone_capture_status: Optional[str] = None  # None, "awaiting", "captured"
    phone_capture_rule_id: Optional[str] = None
    # WhatsApp handoff (all optional; older documents without these fields
    # keep working and are treated as not-yet-handed-off).
    whatsapp_number: Optional[str] = None  # normalized international digits
    whatsapp_opt_in: bool = False  # True once the lead shares their number
    whatsapp_handoff_status: Optional[str] = None  # None, "ready", "link_generated", "sent", "replied"
    whatsapp_handoff_at: Optional[datetime] = None
    whatsapp_last_message_at: Optional[datetime] = None
    whatsapp_last_inbound_at: Optional[datetime] = None
    tags: List[str] = []
    # Meta messaging policy (G1): STOP/UNSUBSCRIBE opt-out and the last
    # inbound DM time that opens the 24h messaging window.
    opted_out: bool = False
    opted_out_at: Optional[datetime] = None
    last_inbound_at: Optional[datetime] = None
    is_following: Optional[bool] = None
    follow_gate_status: Optional[str] = None
    first_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ── User ──────────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)
    instagram_username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    business_category: Optional[str] = None

    @field_validator('email')
    @classmethod
    def validate_email_domain(cls, v: EmailStr) -> EmailStr:
        domain = str(v).split('@')[-1].lower()
        disposable_domains = {
            'mailinator.com', '10minutemail.com', 'guerrillamail.com',
            'temp-mail.org', 'yopmail.com', 'sharklasers.com', 'dispostable.com'
        }
        if domain in disposable_domains:
            raise ValueError('Please use a real email address (disposable emails are not allowed)')
        return v

    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter (A-Z)')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter (a-z)')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one number (0-9)')
        if not re.search(r'[!@#$%^&*()-_=+\[\]{}|;:,.<>?]', v):
            raise ValueError('Password must contain at least one special character (!@#$%^&*...)')
        return v

class UserInDB(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    email: EmailStr
    hashed_password: str
    email_verified: bool = False
    otp_hash: Optional[str] = None
    otp_expires_at: Optional[datetime] = None
    otp_attempts: int = 0
    otp_resend_count: int = 0
    otp_resend_window_started_at: Optional[datetime] = None
    failed_login_attempts: int = 0
    login_lockout_until: Optional[datetime] = None
    session_version: int = 0
    plan: PlanType = PlanType.Free

    @field_validator('plan', mode='before')
    @classmethod
    def normalize_plan(cls, v):
        return get_plan_type(v)

    instagram_user_id: Optional[str] = None
    instagram_access_token: Optional[str] = None
    ig_token_expires_at: Optional[datetime] = None
    ig_connection_status: Optional[str] = None  # active | needs_reauth | expired
    ig_connected_at: Optional[datetime] = None
    ig_last_refreshed_at: Optional[datetime] = None
    ig_profile_picture_url: Optional[str] = None
    ig_account_type: Optional[str] = None
    ig_followers_count: Optional[int] = None
    webhook_subscribed: Optional[bool] = None
    granted_scopes: List[str] = []
    oauth_provider: Optional[str] = None
    unverified_expires_at: Optional[datetime] = None
    dm_count_this_month: int = 0
    dm_count_reset_at: Optional[datetime] = None
    dm_limit: Optional[int] = None
    razorpay_subscription_id: Optional[str] = None
    pending_razorpay_subscription_id: Optional[str] = None
    subscription_status: Optional[str] = None
    subscription_current_start: Optional[datetime] = None
    subscription_current_end: Optional[datetime] = None
    subscription_next_charge_at: Optional[datetime] = None
    subscription_last_charged_at: Optional[datetime] = None
    # Cycle of the last paid subscription, preserved across a
    # halted/paused downgrade so restores keep quarterly/yearly.
    last_billing_cycle: Optional[str] = None
    # Webhook ordering guard: last applied Razorpay event per user.
    last_billing_event_at: Optional[datetime] = None
    last_billing_event_subscription_id: Optional[str] = None
    # Sandbox test accounts (*@test1234.com). Only ever created/usable
    # when ENVIRONMENT is development/staging/test AND SANDBOX_MODE=true;
    # production refuses to boot with sandbox enabled.
    is_test_account: bool = False
    pending_plan: Optional[str] = None
    billing_cycle: Optional[str] = None
    pending_plan_billing_cycle: Optional[str] = None
    checkout_initiated_at: Optional[datetime] = None
    # Per-user WhatsApp handoff settings:
    # {enabled, business_number, default_message_template, auto_handoff_enabled}
    whatsapp_settings: Optional[dict] = None
    is_active: bool = True
    deleted_at: Optional[datetime] = None
    data_deletion_confirmation_code: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

# ── Automation Rule ────────────────────────────────────────────────────────────

class AutomationRule(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    user_id: str
    name: str
    trigger_type: TriggerType
    keywords: List[str] = []
    match_mode: str = "contains"
    reply_message: str
    comment_target_type: Optional[CommentTargetType] = None
    comment_media_filter: CommentMediaFilterType = CommentMediaFilterType.ALL
    comment_media_id: Optional[str] = Field(None, max_length=200)
    comment_media_permalink: Optional[str] = Field(None, max_length=2048)
    comment_media_caption: Optional[str] = Field(None, max_length=4000)
    comment_media_type: Optional[str] = Field(None, max_length=64)
    dm_attachment_url: Optional[str] = Field(None, max_length=2048)
    dm_attachment_type: Optional[str] = Field(None, max_length=64)
    attachment_validated_at: Optional[datetime] = None
    attachment_url_hash: Optional[str] = None
    any_comment_keyword: bool = True
    public_comment_reply_enabled: bool = False
    public_comment_reply_template: Optional[str] = Field(None, max_length=1000)
    public_comment_reply_templates: List[str] = []
    dm_buttons: List[RuleButton] = []
    capture_email_enabled: bool = False
    email_capture_prompt: Optional[str] = Field(None, max_length=1000)
    email_capture_success_message: Optional[str] = Field(None, max_length=1000)
    capture_phone_enabled: bool = False
    capture_phone_prompt: Optional[str] = Field(None, max_length=1000)
    capture_phone_success_message: Optional[str] = Field(None, max_length=1000)
    add_contact_tags: List[str] = []
    comment_cooldown_hours: int = 24
    reply_delay_seconds: int = 0
    ask_follow_before_dm: bool = False
    send_follow_up_message: bool = False
    is_active: bool = True
    sent_count: int = 0
    triggers_count: int = 0
    follow_gate_completed_count: int = 0
    email_captured_count: int = 0
    phone_captured_count: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class AutomationRuleCreate(BaseModel):
    # Length/item caps bound request size and stored documents; the route
    # layer applies stricter plan/business validation on top of these.
    name: str = Field(..., max_length=200)
    trigger_type: TriggerType
    keywords: List[str] = Field(default_factory=list, max_length=50)
    match_mode: str = Field("contains", max_length=32)
    reply_message: Optional[str] = Field(None, max_length=4000)       # legacy field name
    response_template: Optional[str] = Field(None, max_length=4000)   # frontend field name

    @property
    def resolved_reply_message(self) -> str:
        """Return whichever field the caller populated."""
        return (self.response_template or self.reply_message or "").strip()
    comment_target_type: Optional[CommentTargetType] = None
    comment_media_filter: Optional[CommentMediaFilterType] = None
    comment_media_id: Optional[str] = Field(None, max_length=200)
    comment_media_permalink: Optional[str] = Field(None, max_length=2048)
    comment_media_caption: Optional[str] = Field(None, max_length=4000)
    comment_media_type: Optional[str] = Field(None, max_length=64)
    dm_attachment_url: Optional[str] = Field(None, max_length=2048)
    dm_attachment_type: Optional[str] = Field(None, max_length=64)
    any_comment_keyword: Optional[bool] = None
    public_comment_reply_enabled: Optional[bool] = None
    public_comment_reply_template: Optional[str] = Field(None, max_length=1000)
    public_comment_reply_templates: Optional[List[str]] = Field(None, max_length=20)
    dm_buttons: Optional[List[RuleButton]] = Field(None, max_length=10)
    capture_email_enabled: Optional[bool] = None
    email_capture_prompt: Optional[str] = Field(None, max_length=1000)
    email_capture_success_message: Optional[str] = Field(None, max_length=1000)
    capture_phone_enabled: Optional[bool] = None
    capture_phone_prompt: Optional[str] = Field(None, max_length=1000)
    capture_phone_success_message: Optional[str] = Field(None, max_length=1000)
    add_contact_tags: Optional[List[str]] = Field(None, max_length=50)
    comment_cooldown_hours: Optional[int] = Field(None, ge=0, le=8760)
    reply_delay_seconds: Optional[int] = Field(None, ge=0, le=86400)
    ask_follow_before_dm: Optional[bool] = None
    send_follow_up_message: Optional[bool] = None

# ── DM Log ────────────────────────────────────────────────────────────────────

class DMLog(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    user_id: str
    rule_id: str
    recipient_ig_id: str
    message_sent: str
    trigger_type: TriggerType
    status: str = "sent"
    sent_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

# ── Plan Limits ───────────────────────────────────────────────────────────────

PLAN_LIMITS = {
    PlanType.Free: {
        "dm_limit": None,
        "price_inr": 0,
        "rules": 5,
        "contacts_limit": 500,
        "analytics_tier": "basic",
        "support_tier": "email",
        "branding": "footer_copyright",
        "ask_follow_before_dm": False,
        "interactive_dm_buttons": False,
        "capture_phone_enabled": False,
        "contact_tags": False,
        "whatsapp_handoff": False,
        "multilingual_matching": False,
    },
    PlanType.Starter: {
        "dm_limit": None,
        "price_inr": 199,
        "rules": 15,
        "contacts_limit": None,
        "analytics_tier": "premium",
        "support_tier": "priority_email",
        "branding": "none",
        "ask_follow_before_dm": True,
        "interactive_dm_buttons": True,
        "capture_phone_enabled": True,
        "contact_tags": True,
        "whatsapp_handoff": True,
        "multilingual_matching": False,
    },
    PlanType.Pro: {
        "dm_limit": None,
        "price_inr": 499,
        "rules": None,
        "contacts_limit": None,
        "analytics_tier": "premium",
        "support_tier": "24x7_priority",
        "branding": "none",
        "ask_follow_before_dm": True,
        "interactive_dm_buttons": True,
        "capture_phone_enabled": True,
        "contact_tags": True,
        "whatsapp_handoff": True,
        "multilingual_matching": True,
    },
}


def get_plan_limits(plan: str | PlanType) -> dict:
    return PLAN_LIMITS[get_plan_type(plan)]
