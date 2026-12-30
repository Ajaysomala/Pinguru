"""Regression tests for the PR #10 code-review fixes.

Fix 1: account pre-hijacking (password set at OTP verification).
Fix 2: Razorpay webhook claim/status (crash must not lose payment events).
Fix soon: (a) stale checkout cancel failure, (b) halted subscription
superseded on new purchase, (c) Instagram failed-event internal retry,
(d) transient Meta errors must not force reconnect.
"""
import asyncio
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi import HTTPException
from starlette.requests import Request


# ── Minimal in-memory Mongo fakes ───────────────────────────────────────────

def _matches(doc, query):
    for key, expected in query.items():
        if key == "$or":
            if not any(_matches(doc, sub) for sub in expected):
                return False
            continue
        actual = doc.get(key)
        if isinstance(expected, dict) and any(k.startswith("$") for k in expected):
            for op, operand in expected.items():
                if op == "$lt" and not (actual is not None and actual < operand):
                    return False
                if op == "$lte" and not (actual is not None and actual <= operand):
                    return False
                if op == "$in" and actual not in operand:
                    return False
                if op == "$nin" and actual in operand:
                    return False
                if op == "$exists" and ((key in doc) != bool(operand)):
                    return False
            continue
        # Mongo array-contains semantics for list fields.
        if isinstance(actual, list) and expected not in actual:
            return False
        if not isinstance(actual, list) and actual != expected:
            return False
    return True


class FakeCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    async def find_one(self, query):
        for doc in self.docs:
            if _matches(doc, query):
                return doc
        return None

    def find(self, query):
        matched = [d for d in self.docs if _matches(d, query)]

        class _Cursor:
            async def to_list(self, length):
                return matched[:length]

            def sort(self, *args, **kwargs):
                return self

        return _Cursor()

    async def insert_one(self, doc):
        doc.setdefault("_id", ObjectId())
        self.docs.append(doc)
        return SimpleNamespace(inserted_id=doc["_id"])

    async def update_one(self, query, update, upsert=False):
        for doc in self.docs:
            if _matches(doc, query):
                doc.update(update.get("$set", {}))
                for k, v in update.get("$inc", {}).items():
                    doc[k] = doc.get(k, 0) + v
                for k in update.get("$unset", {}):
                    doc.pop(k, None)
                for k, v in update.get("$addToSet", {}).items():
                    values = v.get("$each", [v]) if isinstance(v, dict) else [v]
                    doc.setdefault(k, [])
                    for value in values:
                        if value not in doc[k]:
                            doc[k].append(value)
                return SimpleNamespace(matched_count=1, upserted_id=None)
        if upsert:
            doc = {k: v for k, v in query.items() if not isinstance(v, dict)}
            doc.update(update.get("$setOnInsert", {}))
            doc.update(update.get("$set", {}))
            for k, v in update.get("$inc", {}).items():
                doc[k] = doc.get(k, 0) + v
            self.docs.append(doc)
            return SimpleNamespace(matched_count=0, upserted_id=doc.get("_id"))
        return SimpleNamespace(matched_count=0, upserted_id=None)

    async def delete_one(self, query):
        for i, doc in enumerate(self.docs):
            if _matches(doc, query):
                del self.docs[i]
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

    async def count_documents(self, query):
        return sum(1 for d in self.docs if _matches(d, query))


def _request(path="/auth/register"):
    return Request({
        "type": "http", "method": "POST", "path": path,
        "headers": [], "client": ("127.0.0.1", 12345),
    })


# ── Fix 1: pre-hijacking ────────────────────────────────────────────────────

def _auth_db():
    return SimpleNamespace(users=FakeCollection(), login_lockouts=FakeCollection())


def _capture_otp(monkeypatch):
    import app.routes.auth as auth

    sent = {}

    async def fake_send(email, otp):
        sent[email] = otp
        return True

    monkeypatch.setattr(auth, "send_otp_email", fake_send)
    return sent


def test_attacker_preregister_cannot_plant_password(monkeypatch):
    """Attacker registers victim email first; victim registers + verifies
    with their own password. Attacker password must not work."""
    import app.routes.auth as auth
    from app.models.models import UserCreate

    sent = _capture_otp(monkeypatch)
    db = _auth_db()
    email = "victim@example.com"

    async def run():
        # Attacker pre-registers with attacker password.
        await auth.register(
            _request(), UserCreate(email=email, password="Attacker123!"), db=db
        )
        # Victim registers (same email, unverified) with victim password.
        await auth.register(
            _request(), UserCreate(email=email, password="Victim123!"), db=db
        )
        # Victim verifies OTP (sent to victim inbox) with victim password.
        resp = await auth.verify_email(
            _request("/auth/verify-email"),
            auth.OTPVerifyRequest(email=email, otp=sent[email], password="Victim123!"),
            db=db,
        )
        assert resp.status_code == 200

        # Attacker password does NOT log in.
        with pytest.raises(HTTPException) as exc:
            await auth.login(
                _request("/auth/login"),
                auth.UserLoginRequest(email=email, password="Attacker123!"),
                db=db,
            )
        assert exc.value.status_code == 401

        # Victim password works.
        resp = await auth.login(
            _request("/auth/login"),
            auth.UserLoginRequest(email=email, password="Victim123!"),
            db=db,
        )
        assert resp.status_code == 200

    asyncio.run(run())


def test_verify_without_password_rejected_and_otp_not_consumed(monkeypatch):
    import app.routes.auth as auth
    from app.models.models import UserCreate

    sent = _capture_otp(monkeypatch)
    db = _auth_db()
    email = "oldfrontend@example.com"

    async def run():
        await auth.register(
            _request(), UserCreate(email=email, password="Password123!"), db=db
        )
        # Old frontend: no password at verify -> clear rejection, and the
        # register-time password is NOT activated.
        with pytest.raises(HTTPException) as exc:
            await auth.verify_email(
                _request("/auth/verify-email"),
                auth.OTPVerifyRequest(email=email, otp=sent[email]),
                db=db,
            )
        assert exc.value.status_code == 400
        assert "Password is required" in exc.value.detail
        user = await db.users.find_one({"email": email})
        assert user["email_verified"] is False
        assert user["otp_attempts"] == 0  # attempt not burned

        # Same OTP still works once a password is supplied.
        resp = await auth.verify_email(
            _request("/auth/verify-email"),
            auth.OTPVerifyRequest(email=email, otp=sent[email], password="Password123!"),
            db=db,
        )
        assert resp.status_code == 200

    asyncio.run(run())


def test_normal_register_verify_login_and_weak_verify_password(monkeypatch):
    import app.routes.auth as auth
    from app.models.models import UserCreate

    sent = _capture_otp(monkeypatch)
    db = _auth_db()
    email = "normal@example.com"

    async def run():
        await auth.register(
            _request(), UserCreate(email=email, password="Password123!"), db=db
        )
        # Weak password at verify is rejected (strength rules apply there).
        with pytest.raises(HTTPException) as exc:
            await auth.verify_email(
                _request("/auth/verify-email"),
                auth.OTPVerifyRequest(email=email, otp=sent[email], password="weak"),
                db=db,
            )
        assert exc.value.status_code == 400

        resp = await auth.verify_email(
            _request("/auth/verify-email"),
            auth.OTPVerifyRequest(email=email, otp=sent[email], password="Password123!"),
            db=db,
        )
        assert resp.status_code == 200
        resp = await auth.login(
            _request("/auth/login"),
            auth.UserLoginRequest(email=email, password="Password123!"),
            db=db,
        )
        assert resp.status_code == 200

    asyncio.run(run())


# ── Fix 2 + soon (a)/(b): Razorpay webhook ──────────────────────────────────

def _rzp_request(payload, event_id=None, secret="test_secret_123"):
    raw = json.dumps(payload).encode()
    sig = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    headers = {"X-Razorpay-Signature": sig}
    if event_id:
        headers["x-razorpay-event-id"] = event_id
    req = SimpleNamespace(headers=headers)

    async def body():
        return raw

    req.body = body
    return req


def _activation(user_id, sub_id, plan="pro"):
    return {"event": "subscription.activated", "payload": {"subscription": {"entity": {
        "id": sub_id, "status": "active",
        "notes": {"user_id": str(user_id), "plan": plan, "billing_cycle": "monthly"},
    }}}}


def _billing_db(user):
    return SimpleNamespace(
        users=FakeCollection([user]),
        webhook_events=FakeCollection(),
        automation_rules=FakeCollection(),
    )


def test_razorpay_crash_then_retry_processes_event(monkeypatch):
    """Processing crashes -> event marked failed (not done), 500 surfaces;
    Razorpay retry reclaims and applies the event."""
    import app.routes.billing as billing
    from app.config import settings

    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    monkeypatch.setattr(billing, "send_subscription_expired_email", AsyncMock())
    user = {"_id": ObjectId(), "email": "a@b.com", "plan": "pro",
            "razorpay_subscription_id": "sub_1"}
    db = _billing_db(user)
    payload = {"event": "subscription.halted",
               "payload": {"subscription": {"entity": {"id": "sub_1"}}}}

    calls = {"n": 0}
    real_enforce = billing._enforce_rule_limit

    async def flaky_enforce(db_, user_id, plan):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated crash mid-processing")
        return await real_enforce(db_, user_id, plan)

    monkeypatch.setattr(billing, "_enforce_rule_limit", flaky_enforce)

    async def run():
        with pytest.raises(HTTPException) as exc:
            await billing.razorpay_webhook(
                request=_rzp_request(payload, event_id="evt_1"), db=db)
        assert exc.value.status_code == 500
        record = db.webhook_events.docs[0]
        assert record["status"] == "failed"  # NOT done: retry can reclaim

        # Retry with same event id processes successfully.
        res = await billing.razorpay_webhook(
            request=_rzp_request(payload, event_id="evt_1"), db=db)
        assert res == {"status": "ok"}
        assert user["plan"] == "free"
        assert record["status"] == "done"
        assert record["attempts"] == 2

        # Duplicate delivery after success is deduped: no reprocessing.
        res = await billing.razorpay_webhook(
            request=_rzp_request(payload, event_id="evt_1"), db=db)
        assert res == {"status": "ok", "deduped": True}
        assert calls["n"] == 2

    asyncio.run(run())


def test_razorpay_concurrent_duplicate_and_stale_claim(monkeypatch):
    import app.routes.billing as billing
    from app.config import settings

    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    user_id = ObjectId()
    user = {"_id": user_id, "email": "a@b.com", "plan": "free",
            "pending_plan": "pro", "pending_razorpay_subscription_id": "sub_new"}
    db = _billing_db(user)
    payload = _activation(user_id, "sub_new")

    async def run():
        # Fresh "processing" claim (concurrent delivery) -> deduped.
        assert await billing._claim_razorpay_event(db, "evt_2", "subscription.activated")
        res = await billing.razorpay_webhook(
            request=_rzp_request(payload, event_id="evt_2"), db=db)
        assert res == {"status": "ok", "deduped": True}
        assert user["plan"] == "free"

        # Claim goes stale (worker crashed) -> retry reclaims + processes.
        db.webhook_events.docs[0]["received_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=10)
        )
        res = await billing.razorpay_webhook(
            request=_rzp_request(payload, event_id="evt_2"), db=db)
        assert res == {"status": "ok"}
        assert user["plan"] == "pro"
        assert db.webhook_events.docs[0]["status"] == "done"

    asyncio.run(run())


def test_stale_checkout_not_cleared_when_cancel_fails(monkeypatch):
    """(a) Provider cancel failure keeps pending checkout for retry."""
    import app.routes.billing as billing

    user = {
        "_id": ObjectId(), "plan": "free", "pending_plan": "pro",
        "pending_razorpay_subscription_id": "sub_stale",
        "checkout_initiated_at": datetime.now(timezone.utc) - timedelta(hours=2),
    }
    db = _billing_db(user)

    async def run():
        monkeypatch.setattr(
            billing, "_cancel_razorpay_subscription", AsyncMock(return_value=False))
        assert await billing._clear_stale_pending_checkout(db, user) is False
        assert user["pending_plan"] == "pro"  # not orphaned/cleared
        assert user["pending_cancellation_subscription_id"] == "sub_stale"
        assert user["pending_cancellation_failed_at"] is not None

        monkeypatch.setattr(
            billing, "_cancel_razorpay_subscription", AsyncMock(return_value=True))
        assert await billing._clear_stale_pending_checkout(db, user) is True
        assert user["pending_plan"] is None
        assert user["pending_cancellation_failed_at"] is None

    asyncio.run(run())


def test_new_purchase_after_halted_cancels_old_subscription(monkeypatch):
    """(b) Halted sub kept for resume must be cancelled when a new
    subscription activates, even though the plan was free."""
    import app.routes.billing as billing
    from app.config import settings

    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    cancelled = []

    async def fake_cancel(sub_id, attempts=3):
        cancelled.append(sub_id)
        return True, "cancelled"

    monkeypatch.setattr(billing, "_cancel_razorpay_subscription_detailed", fake_cancel)
    user_id = ObjectId()
    user = {
        "_id": user_id, "email": "a@b.com", "plan": "free",
        "razorpay_subscription_id": "sub_halted",
        "subscription_status": "halted",
        "pending_plan": "starter",
        "pending_razorpay_subscription_id": "sub_new",
    }
    db = _billing_db(user)

    async def run():
        res = await billing.razorpay_webhook(
            request=_rzp_request(_activation(user_id, "sub_new", plan="starter"),
                                 event_id="evt_halted"),
            db=db,
        )
        assert res == {"status": "ok"}
        assert user["plan"] == "starter"
        assert user["razorpay_subscription_id"] == "sub_new"
        assert cancelled == ["sub_halted"]
        assert "sub_halted" in user["terminal_razorpay_subscription_ids"]
        assert user["superseded_razorpay_subscription_ids"] == []

    asyncio.run(run())


def test_superseded_cancel_failure_retained_for_retry(monkeypatch):
    """(b) Failed superseded-cancel stays recorded; retry helper clears it."""
    import app.routes.billing as billing
    from app.config import settings

    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    monkeypatch.setattr(
        billing, "_cancel_razorpay_subscription_detailed",
        AsyncMock(return_value=(False, "status=500")))
    user_id = ObjectId()
    user = {
        "_id": user_id, "email": "a@b.com", "plan": "starter",
        "razorpay_subscription_id": "sub_old",
        "pending_plan": "pro", "pending_razorpay_subscription_id": "sub_new",
    }
    db = _billing_db(user)

    async def run():
        res = await billing.razorpay_webhook(
            request=_rzp_request(_activation(user_id, "sub_new"), event_id="evt_sup"),
            db=db,
        )
        assert res == {"status": "ok"}
        assert user["plan"] == "pro"
        # Not forgotten: still awaiting cancellation.
        assert user["superseded_razorpay_subscription_ids"] == ["sub_old"]

        monkeypatch.setattr(
            billing, "_cancel_razorpay_subscription_detailed",
            AsyncMock(return_value=(True, "cancelled")))
        remaining = await billing._retry_superseded_cancellations(db, user)
        assert remaining == []
        assert user["superseded_razorpay_subscription_ids"] == []
        assert "sub_old" in user["terminal_razorpay_subscription_ids"]

    asyncio.run(run())


# ── Fix soon (c): Instagram failed-event internal retry ─────────────────────

def _ig_payload():
    return {"entry": [{
        "id": "biz_1",
        "messaging": [{
            "sender": {"id": "fan_1"},
            "recipient": {"id": "biz_1"},
            "message": {"mid": "mid_retry", "text": "link"},
            "timestamp": 1710000000,
        }],
    }]}


def test_failed_ig_event_retried_internally_with_backoff(monkeypatch):
    import app.routes.webhook as webhook

    db = SimpleNamespace(webhook_events=FakeCollection())
    calls = {"n": 0}

    async def flaky(db_, recipient_id, messaging):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient failure")

    monkeypatch.setattr(webhook, "handle_messaging_event", flaky)

    async def run():
        first = await webhook._process_webhook_payload(db, _ig_payload(), b"{}")
        assert first["processed_events"] == 0
        record = db.webhook_events.docs[0]
        assert record["status"] == "failed"
        # Payload stored for internal replay; backoff scheduled.
        assert record["payload"]["messaging"]["message"]["mid"] == "mid_retry"
        assert record["next_retry_at"] > datetime.now(timezone.utc)

        # Sweep before due: nothing retried.
        sweep = await webhook._retry_due_failed_events(db)
        assert sweep == {"retried": 0, "succeeded": 0}

        # Sweep after backoff: reprocessed successfully, no Meta retry needed.
        sweep = await webhook._retry_due_failed_events(
            db, now=record["next_retry_at"] + timedelta(seconds=1))
        assert sweep == {"retried": 1, "succeeded": 1}
        assert record["status"] == "done"
        assert calls["n"] == 2

        # Done events are not retried again.
        sweep = await webhook._retry_due_failed_events(
            db, now=datetime.now(timezone.utc) + timedelta(days=1))
        assert sweep == {"retried": 0, "succeeded": 0}

    asyncio.run(run())


def test_failed_ig_event_dead_after_max_attempts(monkeypatch):
    import app.routes.webhook as webhook

    db = SimpleNamespace(webhook_events=FakeCollection())

    async def always_fail(db_, recipient_id, messaging):
        raise RuntimeError("permanent failure")

    monkeypatch.setattr(webhook, "handle_messaging_event", always_fail)

    async def run():
        await webhook._process_webhook_payload(db, _ig_payload(), b"{}")
        record = db.webhook_events.docs[0]
        for _ in range(webhook._MAX_EVENT_ATTEMPTS):
            if record["status"] != "failed":
                break
            await webhook._retry_due_failed_events(
                db, now=record["next_retry_at"] + timedelta(seconds=1))
        assert record["status"] == "dead"
        assert record["attempts"] == webhook._MAX_EVENT_ATTEMPTS
        assert record["next_retry_at"] is None

        # No further internal retry, and Meta redelivery cannot reclaim.
        sweep = await webhook._retry_due_failed_events(
            db, now=datetime.now(timezone.utc) + timedelta(days=1))
        assert sweep == {"retried": 0, "succeeded": 0}
        assert await webhook._claim_event(db, record["_id"], "messaging") is False

    asyncio.run(run())


# ── Fix soon (d): transient Meta errors must not force reconnect ────────────

@pytest.mark.parametrize("error_obj,status,expected", [
    # Temporary failures typed OAuthException -> transient.
    ({"code": 2, "type": "OAuthException", "message": "Service temporarily unavailable"}, 400, "transient"),
    ({"code": 1, "type": "OAuthException", "message": "Unknown error"}, 400, "transient"),
    ({"code": 4, "type": "OAuthException", "message": "Application request limit reached"}, 400, "transient"),
    ({"code": 17, "type": "OAuthException"}, 400, "transient"),
    ({"code": 613, "type": "OAuthException"}, 400, "transient"),
    ({"type": "OAuthException", "message": "mystery"}, 400, "transient"),
    ({"code": 190, "type": "OAuthException"}, 429, "transient"),
    ({"code": 190, "type": "OAuthException"}, 500, "transient"),
    # Genuine auth failures -> permanent.
    ({"code": 190, "type": "OAuthException", "error_subcode": 463}, 400, "permanent_auth"),
    ({"code": 102, "type": "OAuthException"}, 400, "permanent_auth"),
    ({}, 401, "permanent_auth"),
    # Other non-auth errors do not disconnect either.
    ({"code": 100, "type": "GraphMethodException"}, 400, "other"),
])
def test_meta_error_classification(error_obj, status, expected):
    from app.services.instagram import classify_meta_error

    assert classify_meta_error(error_obj, status) == expected


def test_token_refresh_transient_oauth_error_keeps_connection(monkeypatch):
    from app.services import token_refresh
    from app.services.instagram import InstagramService

    user = {
        "_id": ObjectId(),
        "instagram_access_token": "encrypted-token",
        "ig_connection_status": "active",
        "ig_token_expires_at": datetime.now(timezone.utc) + timedelta(days=5),
    }
    db = SimpleNamespace(users=FakeCollection([user]))
    # Temporary Meta failure typed OAuthException (code 2).
    monkeypatch.setattr(
        InstagramService, "refresh_long_lived_token",
        AsyncMock(return_value={
            "error": {"code": 2, "type": "OAuthException",
                      "message": "Service temporarily unavailable"},
            "status_code": 400,
        }),
    )
    result = asyncio.run(token_refresh.refresh_expiring_tokens(db))
    assert result["failed"] == 1
    assert user["ig_connection_status"] == "active"  # NOT needs_reauth
    assert user["ig_refresh_failures"] == 1
    assert user["ig_refresh_next_retry_at"] > datetime.now(timezone.utc)


def test_token_refresh_permanent_oauth_error_marks_needs_reauth(monkeypatch):
    from app.services import token_refresh
    from app.services.instagram import InstagramService

    user = {
        "_id": ObjectId(),
        "instagram_access_token": "encrypted-token",
        "ig_connection_status": "active",
        "ig_token_expires_at": datetime.now(timezone.utc) + timedelta(days=5),
    }
    db = SimpleNamespace(users=FakeCollection([user]))
    monkeypatch.setattr(
        InstagramService, "refresh_long_lived_token",
        AsyncMock(return_value={
            "error": {"code": 190, "type": "OAuthException",
                      "error_subcode": 463, "message": "Session has expired"},
            "status_code": 400,
        }),
    )
    asyncio.run(token_refresh.refresh_expiring_tokens(db))
    assert user["ig_connection_status"] == "needs_reauth"
