"""Regression tests for the 2026-12-29 backend audit fixes."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId


# ── Webhook dedup: failed events must be reclaimable on Meta retry ──────────

class _EventsCollection:
    """Minimal in-memory webhook_events with real _id semantics."""

    def __init__(self):
        self.docs = {}

    async def update_one(self, filter_query, update_query, upsert=False):
        doc_id = filter_query.get("_id")
        existing = self.docs.get(doc_id)
        if existing is not None:
            for k, v in filter_query.items():
                if existing.get(k) != v:
                    return SimpleNamespace(matched_count=0, upserted_id=None)
            existing.update(update_query.get("$set", {}))
            for k, v in update_query.get("$inc", {}).items():
                existing[k] = existing.get(k, 0) + v
            return SimpleNamespace(matched_count=1, upserted_id=None)
        if upsert:
            doc = dict(filter_query)
            doc.update(update_query.get("$setOnInsert", {}))
            doc.update(update_query.get("$set", {}))
            self.docs[doc_id] = doc
            return SimpleNamespace(matched_count=0, upserted_id=doc_id)
        return SimpleNamespace(matched_count=0, upserted_id=None)


def test_webhook_event_claim_lifecycle():
    from app.routes.webhook import _claim_event, _finish_event

    db = SimpleNamespace(webhook_events=_EventsCollection())

    async def run():
        # New event: claimed. Concurrent duplicate: deduped.
        assert await _claim_event(db, "msg:1", "messaging") is True
        assert await _claim_event(db, "msg:1", "messaging") is False
        # Processing failed -> Meta retry can reclaim.
        await _finish_event(db, "msg:1", success=False)
        assert await _claim_event(db, "msg:1", "messaging") is True
        # Success -> done forever.
        await _finish_event(db, "msg:1", success=True)
        assert await _claim_event(db, "msg:1", "messaging") is False
        assert db.webhook_events.docs["msg:1"]["attempts"] == 2

        # Legacy record without status counts as done.
        db.webhook_events.docs["msg:legacy"] = {"_id": "msg:legacy", "source": "messaging"}
        assert await _claim_event(db, "msg:legacy", "messaging") is False

    asyncio.run(run())


def test_webhook_failed_event_reprocessed_on_retry(monkeypatch):
    """End-to-end: handler raises once, retry payload processes the event."""
    import app.routes.webhook as webhook

    db = SimpleNamespace(webhook_events=_EventsCollection())
    calls = {"n": 0}

    async def flaky_handler(db_, recipient_id, messaging):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient DB failure")

    monkeypatch.setattr(webhook, "handle_messaging_event", flaky_handler)
    payload = {
        "entry": [{
            "id": "biz_1",
            "messaging": [{
                "sender": {"id": "fan_1"},
                "recipient": {"id": "biz_1"},
                "message": {"mid": "mid_1", "text": "link"},
                "timestamp": 1710000000,
            }],
        }]
    }

    async def run():
        first = await webhook._process_webhook_payload(db, payload, b"{}")
        assert first["processed_events"] == 0
        second = await webhook._process_webhook_payload(db, payload, b"{}")
        assert second["processed_events"] == 1
        assert second["deduped_events"] == 0
        third = await webhook._process_webhook_payload(db, payload, b"{}")
        assert third["deduped_events"] == 1

    asyncio.run(run())
    assert calls["n"] == 2


# ── Startup validation: webhook signature cannot be disabled in prod ───────

def test_startup_validation_rejects_disabled_webhook_signature_in_production():
    from app.config import validate_startup_config

    cfg = SimpleNamespace(
        ENVIRONMENT="production",
        JWT_SECRET="a" * 32,
        ENCRYPTION_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        META_APP_SECRET="meta-secret",
        RAZORPAY_WEBHOOK_SECRET="rp-secret",
        DISABLE_WEBHOOK_SIGNATURE=True,
    )
    with pytest.raises(RuntimeError, match="DISABLE_WEBHOOK_SIGNATURE"):
        validate_startup_config(cfg)

    cfg.DISABLE_WEBHOOK_SIGNATURE = False
    validate_startup_config(cfg)  # must not raise


def test_admin_recovery_email_has_no_hardcoded_default():
    from app.config import Settings

    assert Settings.model_fields["ADMIN_RECOVERY_EMAIL"].default == ""


# ── CSV export formula injection ─────────────────────────────────────────────

def test_csv_safe_neutralizes_formula_prefixes():
    from app.routes.contacts import _csv_safe

    assert _csv_safe("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert _csv_safe("+2+2") == "'+2+2"
    assert _csv_safe("-2+2") == "'-2+2"
    assert _csv_safe("@SUM(1+1)") == "'@SUM(1+1)"
    assert _csv_safe("\t=2+2") == "'\t=2+2"
    assert _csv_safe("John Doe") == "John Doe"
    assert _csv_safe("") == ""
    assert _csv_safe(None) == ""


# ── Token refresh: transient failures must not kill the connection ─────────

class _UsersCollection:
    def __init__(self, users):
        self.users = users

    def find(self, query):
        users = self.users

        class _Cursor:
            async def to_list(self, length):
                return [dict(u) for u in users]

        return _Cursor()

    async def update_one(self, filter_query, update_query, upsert=False):
        for u in self.users:
            if all(u.get(k) == v for k, v in filter_query.items()):
                u.update(update_query.get("$set", {}))
                for k, v in update_query.get("$inc", {}).items():
                    u[k] = u.get(k, 0) + v
                return SimpleNamespace(matched_count=1)
        return SimpleNamespace(matched_count=0)


def _expiring_user(**overrides):
    user = {
        "_id": ObjectId(),
        "instagram_access_token": "encrypted-token",
        "ig_connection_status": "active",
        "ig_token_expires_at": datetime.now(timezone.utc) + timedelta(days=5),
    }
    user.update(overrides)
    return user


def test_token_refresh_transient_failure_keeps_connection(monkeypatch):
    from app.services import token_refresh
    from app.services.instagram import InstagramService

    user = _expiring_user()
    db = SimpleNamespace(users=_UsersCollection([user]))
    monkeypatch.setattr(
        InstagramService, "refresh_long_lived_token",
        AsyncMock(return_value={"error": "Network error while refreshing Instagram token"}),
    )
    result = asyncio.run(token_refresh.refresh_expiring_tokens(db))
    assert result["failed"] == 1
    # Connection NOT killed; backoff recorded instead.
    assert user["ig_connection_status"] == "active"
    assert user["ig_refresh_failures"] == 1
    assert user["ig_refresh_next_retry_at"] > datetime.now(timezone.utc)


def test_token_refresh_oauth_error_marks_needs_reauth(monkeypatch):
    from app.services import token_refresh
    from app.services.instagram import InstagramService

    user = _expiring_user()
    db = SimpleNamespace(users=_UsersCollection([user]))
    monkeypatch.setattr(
        InstagramService, "refresh_long_lived_token",
        AsyncMock(return_value={"error": {"code": 190, "type": "OAuthException",
                                          "message": "Invalid OAuth access token"}}),
    )
    asyncio.run(token_refresh.refresh_expiring_tokens(db))
    assert user["ig_connection_status"] == "needs_reauth"


def test_token_refresh_skips_backoff_window(monkeypatch):
    from app.services import token_refresh
    from app.services.instagram import InstagramService

    user = _expiring_user(
        ig_refresh_next_retry_at=datetime.now(timezone.utc) + timedelta(hours=3)
    )
    db = SimpleNamespace(users=_UsersCollection([user]))
    refresh = AsyncMock(return_value={"access_token": "new", "expires_in": 1000})
    monkeypatch.setattr(InstagramService, "refresh_long_lived_token", refresh)
    result = asyncio.run(token_refresh.refresh_expiring_tokens(db))
    assert result["skipped"] == 1
    refresh.assert_not_called()


# ── Dashboard date hardening ─────────────────────────────────────────────────

def test_dashboard_iso_or_none_handles_legacy_strings():
    from app.routes.dashboard import _iso_or_none

    assert _iso_or_none(None) is None
    assert _iso_or_none("2026-01-01T00:00:00+00:00") == "2026-01-01T00:00:00+00:00"
    dt = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert _iso_or_none(dt) == dt.isoformat()


# ── Billing: replayed activation must not resurrect cancelled plan ─────────

class _BillingUsers:
    def __init__(self, docs):
        self.docs = docs

    async def find_one(self, query):
        for d in self.docs:
            ok = True
            for k, v in query.items():
                if isinstance(v, dict):
                    if "$in" in v and d.get(k) not in v["$in"]:
                        ok = False
                elif d.get(k) != v:
                    ok = False
            if ok:
                return d
        return None

    async def update_one(self, query, update, upsert=False):
        doc = await self.find_one(query)
        if doc is None:
            return SimpleNamespace(matched_count=0)
        doc.update(update.get("$set", {}))
        return SimpleNamespace(matched_count=1)


def _razorpay_request(payload_dict, secret="test_secret_123", event_id=None):
    import hashlib, hmac, json
    raw = json.dumps(payload_dict).encode()
    sig = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    headers = {"X-Razorpay-Signature": sig}
    if event_id:
        headers["x-razorpay-event-id"] = event_id
    req = SimpleNamespace(headers=headers)
    async def body():
        return raw
    req.body = body
    return req


def _activation_payload(user_id, sub_id, plan="pro"):
    return {"event": "subscription.activated", "payload": {"subscription": {"entity": {
        "id": sub_id, "status": "active",
        "notes": {"user_id": str(user_id), "plan": plan, "billing_cycle": "monthly"},
    }}}}


def test_razorpay_replayed_activation_after_cancel_ignored(monkeypatch):
    from app.config import settings
    from app.routes.billing import razorpay_webhook
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    user_id = ObjectId()
    user = {"_id": user_id, "email": "a@b.com", "plan": "free",
            "razorpay_subscription_id": None,
            "terminal_razorpay_subscription_ids": ["sub_old"]}
    db = SimpleNamespace(users=_BillingUsers([user]))
    res = asyncio.run(razorpay_webhook(
        request=_razorpay_request(_activation_payload(user_id, "sub_old")), db=db))
    assert res == {"status": "ignored"}
    assert user["plan"] == "free"


def test_razorpay_activation_promotes_pending_only(monkeypatch):
    from app.config import settings
    from app.routes.billing import razorpay_webhook
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    user_id = ObjectId()
    user = {"_id": user_id, "email": "a@b.com", "plan": "starter",
            "razorpay_subscription_id": "sub_active",
            "pending_plan": "pro", "pending_razorpay_subscription_id": "sub_pending"}
    db = SimpleNamespace(users=_BillingUsers([user]))
    # Wrong subscription id ignored
    res = asyncio.run(razorpay_webhook(
        request=_razorpay_request(_activation_payload(user_id, "sub_other")), db=db))
    assert res == {"status": "ignored"} and user["plan"] == "starter"
    # Pending match promotes
    res = asyncio.run(razorpay_webhook(
        request=_razorpay_request(_activation_payload(user_id, "sub_pending")), db=db))
    assert res == {"status": "ok"}
    assert user["plan"] == "pro"
    assert user["razorpay_subscription_id"] == "sub_pending"
    assert user["pending_plan"] is None


def test_razorpay_cancel_pending_upgrade_keeps_active_plan(monkeypatch):
    from app.config import settings
    from app.routes.billing import razorpay_webhook
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    user_id = ObjectId()
    user = {"_id": user_id, "email": "a@b.com", "plan": "starter",
            "razorpay_subscription_id": "sub_active",
            "pending_plan": "pro", "pending_razorpay_subscription_id": "sub_pending"}
    db = SimpleNamespace(users=_BillingUsers([user]))
    payload = {"event": "subscription.cancelled", "payload": {"subscription": {"entity": {"id": "sub_pending"}}}}
    res = asyncio.run(razorpay_webhook(request=_razorpay_request(payload), db=db))
    assert res == {"status": "ok"}
    assert user["plan"] == "starter"
    assert user["razorpay_subscription_id"] == "sub_active"
    assert user["pending_plan"] is None


def test_razorpay_halted_downgrades(monkeypatch):
    from app.config import settings
    from app.routes.billing import razorpay_webhook
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    user = {"_id": ObjectId(), "email": "a@b.com", "plan": "pro",
            "razorpay_subscription_id": "sub_1"}
    db = SimpleNamespace(users=_BillingUsers([user]))
    payload = {"event": "subscription.halted", "payload": {"subscription": {"entity": {"id": "sub_1"}}}}
    asyncio.run(razorpay_webhook(request=_razorpay_request(payload), db=db))
    assert user["plan"] == "free"


# ── Webhook: awaiting gate/capture re-trigger must not deliver ─────────────

def test_awaiting_follow_gate_retrigger_does_not_deliver(monkeypatch):
    from app.models.models import TriggerType
    from app.routes.webhook import _send_rule_reply
    from app.services.instagram import InstagramService

    user_id = ObjectId()
    rule_id = ObjectId()
    user = {"_id": user_id, "plan": "pro", "instagram_user_id": "biz",
            "instagram_access_token": "tok", "instagram_username": "brand"}
    rule = {"_id": rule_id, "reply_message": "secret link",
            "ask_follow_before_dm": True, "keywords": ["link"]}

    class _Contacts:
        async def find_one(self, q):
            return {"user_id": str(user_id), "ig_user_id": "fan",
                    "follow_gate_status": "awaiting",
                    "follow_gate_rule_id": str(rule_id)}
        async def count_documents(self, q):
            return 1
    send = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(InstagramService, "send_dm", send)
    db = SimpleNamespace(contacts=_Contacts())
    result = asyncio.run(_send_rule_reply(db, user, "fan", rule, TriggerType.KEYWORD))
    assert result is False
    send.assert_not_called()


def test_event_keys_do_not_collide_without_native_ids():
    from app.routes.webhook import _event_key_for_change, _event_key_for_messaging
    a = {"sender": {"id": "fan1"}, "timestamp": 100, "message": {"text": "hi"}}
    b = {"sender": {"id": "fan1"}, "timestamp": 100, "message": {"text": "link"}}
    assert _event_key_for_messaging("biz", a) != _event_key_for_messaging("biz", b)
    m1 = {"field": "mentions", "value": {"media_id": "m1", "from": {"id": "fan1"}}}
    m2 = {"field": "mentions", "value": {"media_id": "m1", "from": {"id": "fan2"}}}
    assert _event_key_for_change("biz", m1) != _event_key_for_change("biz", m2)


def test_client_ip_ignores_spoofed_xff_by_default(monkeypatch):
    from app.config import settings
    from app.routes.auth import _client_ip
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    req = SimpleNamespace(
        headers={"x-forwarded-for": "1.2.3.4"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    assert _client_ip(req) == "10.0.0.1"
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    assert _client_ip(req) == "1.2.3.4"
