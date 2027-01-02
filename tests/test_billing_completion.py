"""Salvage 3/4 from draft PR #2: billing completion (F6 + S4 billing).

Adapted from draft #2's test_billing_f6.py / test_s4_data_infra.py to
current main: pending/active split, superseded-cancellation list,
claim/status webhook ledger and sandbox simulation already exist, so
these tests cover the salvaged behaviour on top of them — 60-minute
Razorpay-checked pending-upgrade expiry, cancel-replaced retries with
admin alerts, payment.failed/subscription.pending past_due handling,
plan_id verification, upgrade_notice and refund ownership checks.
No real Razorpay calls: httpx is faked throughout.
"""
import asyncio
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from bson import ObjectId
from fastapi import HTTPException
from starlette.requests import Request

from app.config import settings
from app.routes import billing
from app.services import email as email_service
from app.services.sandbox import build_razorpay_event
from app.models.models import PlanType


# ── In-memory Mongo fakes ─────────────────────────────────────────────

def _matches(doc, query):
    for key, expected in query.items():
        actual = doc.get(key)
        if isinstance(expected, dict) and any(k.startswith("$") for k in expected):
            for op, operand in expected.items():
                if op == "$lt" and not (actual is not None and actual < operand):
                    return False
                if op == "$lte" and not (actual is not None and actual <= operand):
                    return False
                if op == "$in" and actual not in operand:
                    return False
                if op == "$exists" and ((key in doc) != bool(operand)):
                    return False
            continue
        if isinstance(actual, list):
            if expected not in actual:
                return False
        elif actual != expected:
            return False
    return True


class FakeCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    async def find_one(self, query, *args, **kwargs):
        for doc in self.docs:
            if _matches(doc, query):
                return doc
        return None

    def find(self, query=None, *args, **kwargs):
        matched = [d for d in self.docs if _matches(d, query or {})]

        class _Cursor:
            def sort(self, key, direction=1):
                matched.sort(key=lambda d: d.get(key) or datetime.min.replace(tzinfo=timezone.utc),
                             reverse=direction < 0)
                return self

            def skip(self, n):
                del matched[:n]
                return self

            def limit(self, n):
                del matched[n:]
                return self

            async def to_list(self, length):
                return matched[:length]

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
                return SimpleNamespace(matched_count=1, upserted_id=None)
        if upsert:
            doc = {k: v for k, v in query.items() if not isinstance(v, dict)}
            doc.update(update.get("$setOnInsert", {}))
            doc.update(update.get("$set", {}))
            self.docs.append(doc)
            return SimpleNamespace(matched_count=0, upserted_id=doc.get("_id"))
        return SimpleNamespace(matched_count=0, upserted_id=None)

    async def count_documents(self, query):
        return sum(1 for d in self.docs if _matches(d, query))


def make_db(user):
    return SimpleNamespace(
        users=FakeCollection([user]),
        admin_alerts=FakeCollection(),
        webhook_events=FakeCollection(),
        refund_requests=FakeCollection(),
        automation_rules=FakeCollection(),
    )


def starter_user(**overrides):
    user = {
        "_id": ObjectId(), "email": "a@b.com", "plan": "starter",
        "razorpay_subscription_id": "sub_old", "billing_cycle": "monthly",
        "pending_plan": "pro", "pending_plan_billing_cycle": "monthly",
        "pending_razorpay_subscription_id": "sub_new",
        "checkout_initiated_at": datetime.now(timezone.utc) - timedelta(minutes=61),
    }
    user.update(overrides)
    return user


@pytest.fixture
def rzp(monkeypatch):
    monkeypatch.setattr(settings, "RAZORPAY_KEY_ID", "rzp_test_key")
    monkeypatch.setattr(settings, "RAZORPAY_KEY_SECRET", "rzp_test_secret")
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER_MONTHLY", "plan_starter_m")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_PRO_MONTHLY", "plan_pro_m")
    monkeypatch.setattr(settings, "ADMIN_ALERT_EMAIL", "alerts@example.com")
    monkeypatch.setattr(settings, "ADMIN_EMAIL", "admin@example.com")
    sent = []
    monkeypatch.setattr(
        billing, "send_admin_alert_email",
        AsyncMock(side_effect=lambda to, doc: sent.append((to, doc)) or True),
    )
    return sent


def fake_httpx(monkeypatch, handler):
    """handler(method, url, kwargs) -> (status, json_dict) or raises."""
    calls = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            calls.append(("GET", url, kwargs))
            status, payload = handler("GET", url, kwargs)
            return SimpleNamespace(status_code=status, json=lambda: payload, text="")

        async def post(self, url, **kwargs):
            calls.append(("POST", url, kwargs))
            status, payload = handler("POST", url, kwargs)
            return SimpleNamespace(status_code=status, json=lambda: payload, text="")

    monkeypatch.setattr(billing.httpx, "AsyncClient", FakeClient)
    return calls


def webhook_request(event, event_id="evt_1"):
    raw = json.dumps(event).encode()
    signature = hmac.new(b"test_secret_123", raw, hashlib.sha256).hexdigest()
    scope = {
        "type": "http", "method": "POST", "path": "/billing/razorpay-webhook",
        "headers": [
            (b"x-razorpay-signature", signature.encode()),
            (b"x-razorpay-event-id", event_id.encode()),
        ],
        "client": ("127.0.0.1", 12345),
    }

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    return Request(scope, receive)


def sub_event(event_type, user, sub_id="sub_new", plan="pro", plan_id="plan_pro_m", status="active"):
    return {
        "event": event_type,
        "payload": {"subscription": {"entity": {
            "id": sub_id, "plan_id": plan_id, "status": status,
            "notes": {"user_id": str(user["_id"]), "plan": plan, "billing_cycle": "monthly"},
        }}},
    }


# ── Pending-upgrade expiry sweep (60 min, Razorpay-checked) ───────────

def test_expiry_window_is_60_minutes():
    assert billing.PENDING_CHECKOUT_TTL_MINUTES == 60


def test_pending_not_expired_before_60_minutes(rzp, monkeypatch):
    user = starter_user(checkout_initiated_at=datetime.now(timezone.utc) - timedelta(minutes=59))
    db = make_db(user)
    calls = fake_httpx(monkeypatch, lambda *a: (200, {"status": "created"}))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is False
        assert user["pending_plan"] == "pro"
        assert calls == []

    asyncio.run(run())


# "authenticated" (mandate only, no charge) used to be parametrized
# here as paid; that enshrined the bug fixed in the billing-lifecycle
# pass — see test_sweep_authenticated_pending_kept_not_promoted below.
@pytest.mark.parametrize("paid_status", ["active", "charged"])
def test_sweep_promotes_paid_pending_and_cancels_replaced(rzp, monkeypatch, paid_status):
    user = starter_user()
    db = make_db(user)

    def handler(method, url, kwargs):
        if method == "GET":
            return 200, {
                "id": "sub_new", "status": paid_status, "plan_id": "plan_pro_m",
                "notes": {"user_id": str(user["_id"]), "plan": "pro", "billing_cycle": "monthly"},
            }
        assert url.endswith("/sub_old/cancel")
        assert kwargs["json"] == {"cancel_at_cycle_end": 0}
        return 200, {"status": "cancelled"}

    fake_httpx(monkeypatch, handler)

    async def run():
        assert await billing.expire_stale_pending_checkouts(db) == 1
        assert user["plan"] == "pro"
        assert user["razorpay_subscription_id"] == "sub_new"
        assert user["pending_plan"] is None
        assert "sub_old" in user["terminal_razorpay_subscription_ids"]
        assert user["superseded_razorpay_subscription_ids"] == []
        assert db.admin_alerts.docs == []

    asyncio.run(run())


def test_sweep_authenticated_pending_kept_not_promoted(rzp, monkeypatch):
    """Authenticated = mandate only, no charge: sweep must not promote
    to paid nor cancel the replaced plan; pending is kept."""
    user = starter_user()
    db = make_db(user)
    calls = fake_httpx(monkeypatch, lambda m, u, k: (200, {
        "id": "sub_new", "status": "authenticated", "plan_id": "plan_pro_m",
        "notes": {"user_id": str(user["_id"]), "plan": "pro", "billing_cycle": "monthly"},
    }))

    async def run():
        assert await billing.expire_stale_pending_checkouts(db) == 0
        assert user["plan"] == "starter"
        assert user["razorpay_subscription_id"] == "sub_old"
        assert user["pending_plan"] == "pro"
        assert [c for c in calls if c[0] == "POST"] == []  # nothing cancelled

    asyncio.run(run())


@pytest.mark.parametrize("unpaid_status", ["created", "pending", "unpaid"])
def test_sweep_cancels_unpaid_pending_keeps_current_plan(rzp, monkeypatch, unpaid_status):
    user = starter_user()
    db = make_db(user)
    cancelled = []

    def handler(method, url, kwargs):
        if method == "GET":
            return 200, {"id": "sub_new", "status": unpaid_status, "plan_id": "plan_pro_m"}
        cancelled.append(url)
        return 200, {"status": "cancelled"}

    fake_httpx(monkeypatch, handler)

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is True
        assert user["plan"] == "starter"
        assert user["razorpay_subscription_id"] == "sub_old"
        assert user["pending_plan"] is None
        assert "sub_new" in user["terminal_razorpay_subscription_ids"]
        assert len(cancelled) == 1

    asyncio.run(run())


def test_sweep_fetch_failure_keeps_pending(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (500, {}))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is False
        assert user["pending_plan"] == "pro"
        assert user["pending_cancellation_subscription_id"] == "sub_new"

    asyncio.run(run())


def test_sweep_unpaid_cancel_failure_keeps_pending(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    fake_httpx(monkeypatch, lambda m, u, k: (200, {"status": "created"}) if m == "GET" else (500, {}))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is False
        assert user["pending_plan"] == "pro"

    asyncio.run(run())


def test_sweep_terminal_clears_without_cancel(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    calls = fake_httpx(monkeypatch, lambda *a: (200, {"status": "cancelled"}))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is True
        assert user["pending_plan"] is None
        assert [c for c in calls if c[0] == "POST"] == []

    asyncio.run(run())


def test_sweep_unexpected_status_alerts_and_clears(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (200, {"status": "halted"}))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is True
        assert user["plan"] == "starter"
        assert [a["type"] for a in db.admin_alerts.docs] == ["pending_subscription_unexpected_status"]

    asyncio.run(run())


def test_sweep_paid_but_plan_mismatch_alerts_without_promoting(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (200, {
        "id": "sub_new", "status": "active", "plan_id": "plan_someone_elses",
        "notes": {"user_id": str(user["_id"]), "plan": "pro", "billing_cycle": "monthly"},
    }))

    async def run():
        assert await billing._clear_stale_pending_checkout(db, user) is True
        assert user["plan"] == "starter"
        assert [a["type"] for a in db.admin_alerts.docs] == ["unmatched_subscription_activation"]
        assert rzp and rzp[0][0] == "alerts@example.com"

    asyncio.run(run())


def test_background_sweep_only_expires_stale(rzp, monkeypatch):
    stale = starter_user()
    fresh = starter_user(
        _id=ObjectId(), pending_razorpay_subscription_id="sub_fresh",
        checkout_initiated_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    db = make_db(stale)
    db.users.docs.append(fresh)
    fake_httpx(monkeypatch, lambda m, u, k: (200, {"status": "created"}) if m == "GET" else (200, {}))

    async def run():
        assert await billing.expire_stale_pending_checkouts(db) == 1
        assert stale["pending_plan"] is None
        assert fresh["pending_plan"] == "pro"

    asyncio.run(run())


def test_background_loop_calls_sweep(monkeypatch):
    calls = []

    async def fake_sweep(db):
        calls.append(db)
        return 0

    monkeypatch.setattr(billing, "expire_stale_pending_checkouts", fake_sweep)
    monkeypatch.setattr("app.database.get_db", lambda: "db-sentinel")

    async def run():
        task = asyncio.create_task(billing.billing_pending_expiry_background_loop(0.01))
        await asyncio.sleep(0.05)
        task.cancel()
        await task

    asyncio.run(run())
    assert calls and calls[0] == "db-sentinel"


def test_status_route_applies_on_read_expiry(rzp, monkeypatch):
    user = starter_user()
    db = make_db(user)
    fake_httpx(monkeypatch, lambda m, u, k: (200, {"status": "created"}) if m == "GET" else (200, {}))

    async def run():
        status = await billing.get_billing_status(user=user, db=db)
        assert status["pending_plan"] is None
        assert status["current_plan"] == "starter"
        assert status["upgrade_notice"] == billing.UPGRADE_PRORATION_NOTICE

    asyncio.run(run())


# ── Cancel-replaced retries + alerts ──────────────────────────────────

def test_cancel_retries_with_backoff_then_succeeds(rzp, monkeypatch):
    attempts = {"n": 0}
    sleeps = []

    def handler(method, url, kwargs):
        attempts["n"] += 1
        return (500, {}) if attempts["n"] < 3 else (200, {"status": "cancelled"})

    fake_httpx(monkeypatch, handler)
    monkeypatch.setattr(billing, "_backoff_sleep", AsyncMock(side_effect=lambda s: sleeps.append(s)))

    async def run():
        done, detail = await billing._cancel_razorpay_subscription_detailed("sub_old")
        assert (done, detail) == (True, "cancelled")
        assert attempts["n"] == 3
        assert sleeps == [0.5, 1.0]

    asyncio.run(run())


def test_cancel_already_terminal_counts_as_done(rzp, monkeypatch):
    def handler(method, url, kwargs):
        if method == "POST":
            return 400, {}
        return 200, {"status": "cancelled"}

    calls = fake_httpx(monkeypatch, handler)

    async def run():
        done, detail = await billing._cancel_razorpay_subscription_detailed("sub_old")
        assert (done, detail) == (True, "already_cancelled")
        assert len([c for c in calls if c[0] == "POST"]) == 1

    asyncio.run(run())


def test_cancel_non_retryable_4xx_not_retried(rzp, monkeypatch):
    def handler(method, url, kwargs):
        if method == "POST":
            return 400, {}
        return 200, {"status": "active"}

    calls = fake_httpx(monkeypatch, handler)

    async def run():
        done, detail = await billing._cancel_razorpay_subscription_detailed("sub_old")
        assert done is False and detail == "status=400"
        assert len([c for c in calls if c[0] == "POST"]) == 1

    asyncio.run(run())


def test_activation_promotes_first_then_cancels_replaced(rzp, monkeypatch):
    user = starter_user(checkout_initiated_at=datetime.now(timezone.utc))
    db = make_db(user)
    seen = {}

    async def fake_cancel(sub_id, attempts=3):
        seen["plan_at_cancel"] = user["plan"]
        seen["sub_at_cancel"] = user["razorpay_subscription_id"]
        return True, "cancelled"

    monkeypatch.setattr(billing, "_cancel_razorpay_subscription_detailed", fake_cancel)

    async def run():
        res = await billing.razorpay_webhook(request=webhook_request(sub_event("subscription.activated", user)), db=db)
        assert res == {"status": "ok"}
        assert seen == {"plan_at_cancel": "pro", "sub_at_cancel": "sub_new"}

    asyncio.run(run())


def test_cancel_failure_after_retries_alerts_and_emails(rzp, monkeypatch):
    user = starter_user(checkout_initiated_at=datetime.now(timezone.utc))
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (500, {}))
    monkeypatch.setattr(billing, "_backoff_sleep", AsyncMock())

    async def run():
        res = await billing.razorpay_webhook(request=webhook_request(sub_event("subscription.activated", user)), db=db)
        assert res == {"status": "ok"}
        assert user["plan"] == "pro"  # promotion stands
        assert user["superseded_razorpay_subscription_ids"] == ["sub_old"]  # retried later
        alerts = [a for a in db.admin_alerts.docs if a["type"] == "razorpay_cancel_failed"]
        assert len(alerts) == 1 and alerts[0]["subscription_id"] == "sub_old"
        assert rzp and rzp[0][0] == "alerts@example.com"

    asyncio.run(run())


def test_unmatched_activation_alerts_once(rzp):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)

    async def run():
        for i in range(2):
            res = await billing.razorpay_webhook(
                request=webhook_request(sub_event("subscription.activated", user, sub_id="sub_stranger"), f"evt_{i}"),
                db=db,
            )
            assert res == {"status": "ignored"}
        assert user["plan"] == "starter"
        alerts = [a for a in db.admin_alerts.docs if a["type"] == "unmatched_subscription_activation"]
        assert len(alerts) == 1
        assert len(rzp) == 1

    asyncio.run(run())


# ── payment.failed / pending / charged / plan_id ──────────────────────

def test_subscription_pending_marks_past_due_keeps_access(rzp):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)

    async def run():
        res = await billing.razorpay_webhook(
            request=webhook_request(sub_event("subscription.pending", user, sub_id="sub_old",
                                              plan="starter", plan_id="plan_starter_m", status="pending")),
            db=db,
        )
        assert res == {"status": "ok"}
        assert user["plan"] == "starter"
        assert user["subscription_status"] == "past_due"

    asyncio.run(run())


def test_payment_failed_marks_past_due_without_downgrade(rzp):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)
    event = {"event": "payment.failed", "payload": {"payment": {"entity": {
        "id": "pay_123456", "subscription_id": "sub_old", "error_code": "BAD_REQUEST_ERROR",
    }}}}

    async def run():
        assert await billing.razorpay_webhook(request=webhook_request(event), db=db) == {"status": "ok"}
        assert user["plan"] == "starter"
        assert user["subscription_status"] == "past_due"
        assert user["last_payment_failed_at"] is not None

    asyncio.run(run())


def test_payment_failed_for_pending_checkout_does_not_mark_current_past_due(rzp):
    user = starter_user()
    db = make_db(user)
    event = {"event": "payment.failed", "payload": {"payment": {"entity": {
        "id": "pay_123456", "subscription_id": "sub_new", "error_code": "BAD_REQUEST_ERROR",
    }}}}

    async def run():
        await billing.razorpay_webhook(request=webhook_request(event), db=db)
        assert user.get("subscription_status") != "past_due"
        assert user["plan"] == "starter"

    asyncio.run(run())


def test_charged_promotes_pending_upgrade(rzp, monkeypatch):
    user = starter_user(checkout_initiated_at=datetime.now(timezone.utc))
    db = make_db(user)
    monkeypatch.setattr(
        billing, "_cancel_razorpay_subscription_detailed",
        AsyncMock(return_value=(True, "cancelled")),
    )

    async def run():
        res = await billing.razorpay_webhook(request=webhook_request(sub_event("subscription.charged", user)), db=db)
        assert res == {"status": "ok"}
        assert user["plan"] == "pro"
        assert user["razorpay_subscription_id"] == "sub_new"
        assert user["subscription_last_charged_at"] is not None

    asyncio.run(run())


def test_charged_restores_after_halt(rzp):
    user = starter_user(
        plan="free", pending_plan=None, pending_razorpay_subscription_id=None,
        subscription_status="halted",
    )
    db = make_db(user)

    async def run():
        event = sub_event("subscription.charged", user, sub_id="sub_old",
                          plan="starter", plan_id="plan_starter_m")
        assert await billing.razorpay_webhook(request=webhook_request(event), db=db) == {"status": "ok"}
        assert user["plan"] == "starter"
        assert user["subscription_status"] == "active"

    asyncio.run(run())


@pytest.mark.parametrize("bad_plan_id", ["plan_wrong", "", None])
def test_plan_id_mismatch_rejected_and_alerted(rzp, bad_plan_id):
    user = starter_user(checkout_initiated_at=datetime.now(timezone.utc))
    db = make_db(user)

    async def run():
        event = sub_event("subscription.activated", user, plan_id=bad_plan_id)
        assert await billing.razorpay_webhook(request=webhook_request(event), db=db) == {"status": "ignored"}
        assert user["plan"] == "starter"
        assert [a["type"] for a in db.admin_alerts.docs] == ["razorpay_plan_id_mismatch"]

    asyncio.run(run())


# ── upgrade_notice ────────────────────────────────────────────────────

@pytest.mark.parametrize("fields,expected", [
    ({"plan": "starter", "razorpay_subscription_id": "sub_old"}, True),
    ({"plan": "free", "razorpay_subscription_id": None}, False),
    ({"plan": "pro", "razorpay_subscription_id": "sub_pro"}, False),
    ({"plan": "starter", "razorpay_subscription_id": None}, False),
])
def test_upgrade_notice_only_for_active_starter(fields, expected):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None, **fields)

    async def run():
        status = await billing.get_billing_status(user=user, db=make_db(user))
        assert (status["upgrade_notice"] is not None) is expected
        if expected:
            assert "not" in status["upgrade_notice"] and "prorated" in status["upgrade_notice"]

    asyncio.run(run())


# ── Refund payment ownership ──────────────────────────────────────────

def refund_call(user, db, payment_id):
    request = Request({"type": "http", "method": "POST", "path": "/billing/refund",
                       "headers": [], "client": ("127.0.0.1", 12345)})
    return billing.request_refund(
        request=request,
        data=billing.RefundRequest(reason="changed my mind", payment_id=payment_id),
        user=user, db=db,
    )


def test_refund_rejects_malformed_payment_id_without_api_call(rzp, monkeypatch):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)
    calls = fake_httpx(monkeypatch, lambda *a: (200, {"items": []}))

    async def run():
        with pytest.raises(HTTPException) as exc:
            await refund_call(user, db, "not-a-payment")
        assert exc.value.status_code == 400
        assert calls == []
        assert db.refund_requests.docs == []

    asyncio.run(run())


def test_refund_rejects_payment_not_on_users_subscription(rzp, monkeypatch):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (200, {"items": [{"payment_id": "pay_someoneelse1"}]}))

    async def run():
        with pytest.raises(HTTPException) as exc:
            await refund_call(user, db, "pay_123456789")
        assert exc.value.status_code == 400
        assert db.refund_requests.docs == []

    asyncio.run(run())


def test_refund_accepts_users_own_payment(rzp, monkeypatch):
    user = starter_user(pending_plan=None, pending_razorpay_subscription_id=None)
    db = make_db(user)
    fake_httpx(monkeypatch, lambda *a: (200, {"items": [{"payment_id": "pay_123456789"}]}))

    async def run():
        res = await refund_call(user, db, "pay_123456789")
        assert "submitted" in res["message"]
        assert db.refund_requests.docs[0]["subscription_id"] == "sub_old"

    asyncio.run(run())


def test_refund_sandbox_subscription_skips_provider_check(rzp, monkeypatch):
    user = starter_user(
        pending_plan=None, pending_razorpay_subscription_id=None,
        razorpay_subscription_id="sub_sandbox_abc", is_test_account=True,
    )
    db = make_db(user)
    calls = fake_httpx(monkeypatch, lambda *a: (500, {}))

    async def run():
        res = await refund_call(user, db, "pay_123456789")
        assert "submitted" in res["message"]
        assert calls == []

    asyncio.run(run())


# ── Admin alert email + sandbox simulation shapes ─────────────────────

def test_admin_alert_email_escapes_html(monkeypatch):
    captured = {}

    async def fake_send(to, subject, html):
        captured.update(to=to, subject=subject, html=html)
        return True

    monkeypatch.setattr(email_service, "_send_via_resend_html", fake_send)

    async def run():
        ok = await email_service.send_admin_alert_email(
            "alerts@example.com",
            {"type": "razorpay_cancel_failed", "error": "<script>alert(1)</script>"},
        )
        assert ok is True
        assert "<script>" not in captured["html"]
        assert "&lt;script&gt;" in captured["html"]

    asyncio.run(run())


def test_sandbox_simulatable_events_include_new_types():
    from app.routes.sandbox import SIMULATABLE_BILLING_EVENTS

    assert "subscription.pending" in SIMULATABLE_BILLING_EVENTS
    assert "payment.failed" in SIMULATABLE_BILLING_EVENTS
    user = starter_user()
    pending = build_razorpay_event(
        event_type="subscription.pending", subscription_id="sub_old",
        user=user, plan=PlanType.Starter, billing_cycle="monthly",
    )
    assert pending["payload"]["subscription"]["entity"]["status"] == "pending"
    failed = build_razorpay_event(
        event_type="payment.failed", subscription_id="sub_old",
        user=user, plan=PlanType.Starter, billing_cycle="monthly",
    )
    assert failed["payload"]["payment"]["entity"]["subscription_id"] == "sub_old"
