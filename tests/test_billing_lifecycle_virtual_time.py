"""Virtual-time billing lifecycle tests.

A controllable clock (monkeypatched ``billing.datetime`` subclass +
sandbox ``_utcnow``) drives a full subscription journey across
calendar boundaries: purchase, upgrade, renewal, past-due, halt,
restore, cancel and replays — plus month-end/leap-year periods,
out-of-order webhooks, authenticated-not-paid, overdue expiry and
monthly contact reset. Fake Mongo / Razorpay httpx / email; no real
network. All stored datetimes are FakeDateTime instances so the
patched ``isinstance(value, billing.datetime)`` checks see them.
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
from starlette.requests import Request

from app.config import settings
from app.models.models import PlanType, get_plan_limits
from app.routes import billing
from app.routes.webhook import _ensure_contact_create_allowed
from app.services import contact_limits
from app.services import sandbox as sandbox_service
from app.services.sandbox import build_razorpay_event


# ── Virtual clock ─────────────────────────────────────────────────────

class Clock:
    def __init__(self, start):
        self.current = start

    def set(self, moment):
        self.current = moment
        return moment


class FakeDateTime(datetime):
    clock = None

    @classmethod
    def now(cls, tz=None):
        current = cls.clock.current
        return current if tz is None else current.astimezone(tz)


def dt(year, month, day, hour=10):
    return FakeDateTime(year, month, day, hour, tzinfo=timezone.utc)


def epoch(moment):
    return int(moment.timestamp())


# ── In-memory Mongo fake (operators the billing code uses) ───────────

def _get(doc, key):
    if key.endswith(".0"):
        value = doc.get(key[:-2])
        return value[0] if isinstance(value, list) and value else None
    return doc.get(key)


def _matches(doc, query):
    for key, expected in (query or {}).items():
        if key == "$or":
            if not any(_matches(doc, clause) for clause in expected):
                return False
            continue
        actual = _get(doc, key)
        if isinstance(expected, dict) and any(k.startswith("$") for k in expected):
            for op, operand in expected.items():
                if op == "$lt" and not (actual is not None and actual < operand):
                    return False
                if op == "$lte" and not (actual is not None and actual <= operand):
                    return False
                if op == "$gte" and not (actual is not None and actual >= operand):
                    return False
                if op == "$in" and actual not in operand:
                    return False
                if op == "$exists" and ((actual is not None) != bool(operand)):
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
                matched.sort(
                    key=lambda d: d.get(key) or datetime.min.replace(tzinfo=timezone.utc),
                    reverse=direction < 0,
                )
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
        contacts=FakeCollection(),
    )


def free_user(**overrides):
    user = {
        "_id": ObjectId(), "email": "journey@example.com", "plan": "free",
        "razorpay_subscription_id": None, "billing_cycle": None,
        "pending_plan": None, "pending_plan_billing_cycle": None,
        "pending_razorpay_subscription_id": None, "checkout_initiated_at": None,
    }
    user.update(overrides)
    return user


@pytest.fixture
def world(monkeypatch):
    clock = Clock(dt(2027, 1, 20))
    FakeDateTime.clock = clock
    monkeypatch.setattr(billing, "datetime", FakeDateTime)
    monkeypatch.setattr(contact_limits, "datetime", FakeDateTime)
    monkeypatch.setattr(sandbox_service, "_utcnow", lambda: clock.current)
    monkeypatch.setattr(billing, "_backoff_sleep", AsyncMock())

    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(settings, "RAZORPAY_KEY_ID", "rzp_test_key")
    monkeypatch.setattr(settings, "RAZORPAY_KEY_SECRET", "rzp_test_secret")
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test_secret_123")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER_MONTHLY", "plan_starter_m")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER_QUARTERLY", "plan_starter_q")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER_YEARLY", "plan_starter_y")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_PRO_MONTHLY", "plan_pro_m")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_PRO_QUARTERLY", "plan_pro_q")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_PRO_YEARLY", "plan_pro_y")
    monkeypatch.setattr(settings, "ADMIN_ALERT_EMAIL", "alerts@example.com")
    monkeypatch.setattr(settings, "ADMIN_EMAIL", "admin@example.com")

    emails = {"admin": [], "expired": []}
    monkeypatch.setattr(
        billing, "send_admin_alert_email",
        AsyncMock(side_effect=lambda to, doc: emails["admin"].append((to, doc)) or True),
    )
    monkeypatch.setattr(
        billing, "send_subscription_expired_email",
        AsyncMock(side_effect=lambda to, plan: emails["expired"].append((to, plan)) or True),
    )

    # Fake Razorpay: GET returns entities[sub_id]; POST .../cancel records.
    rzp = {"entities": {}, "cancels": [], "fail_cancels": set()}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            sub_id = url.rstrip("/").split("/")[-1]
            entity = rzp["entities"].get(sub_id)
            if entity is None:
                return SimpleNamespace(status_code=404, json=lambda: {}, text="")
            return SimpleNamespace(status_code=200, json=lambda: entity, text="")

        async def post(self, url, **kwargs):
            sub_id = url.rstrip("/").split("/")[-2]
            rzp["cancels"].append(sub_id)
            if sub_id in rzp["fail_cancels"]:
                return SimpleNamespace(status_code=500, json=lambda: {}, text="")
            return SimpleNamespace(status_code=200, json=lambda: {"status": "cancelled"}, text="")

    monkeypatch.setattr(billing.httpx, "AsyncClient", FakeClient)
    return SimpleNamespace(clock=clock, emails=emails, rzp=rzp, seq=[0])


def webhook(world, db, event, event_id="auto"):
    if event_id == "auto":
        world.seq[0] += 1
        event_id = f"evt_{world.seq[0]}"
    raw = json.dumps(event).encode()
    signature = hmac.new(b"test_secret_123", raw, hashlib.sha256).hexdigest()
    headers = [(b"x-razorpay-signature", signature.encode())]
    if event_id:
        headers.append((b"x-razorpay-event-id", event_id.encode()))
    scope = {
        "type": "http", "method": "POST", "path": "/billing/razorpay-webhook",
        "headers": headers, "client": ("127.0.0.1", 12345),
    }

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    return billing.razorpay_webhook(request=Request(scope, receive), db=db)


def sub_event(user, event_type, sub_id, plan, *, at, start=None, end=None,
              cycle="monthly", status="active", plan_id=None, notes_cycle=True):
    notes = {"user_id": str(user["_id"]), "plan": plan}
    if notes_cycle:
        notes["billing_cycle"] = cycle
    entity = {
        "id": sub_id, "status": status, "notes": notes,
        "plan_id": plan_id or f"plan_{plan}_{cycle[0]}",
    }
    if start is not None:
        entity["current_start"] = epoch(start)
    if end is not None:
        entity["current_end"] = epoch(end)
        entity["charge_at"] = epoch(end)
    return {
        "event": event_type, "created_at": epoch(at),
        "payload": {"subscription": {"entity": entity}},
    }


def add_rules(db, user, count, start_index=1):
    rules = []
    for i in range(start_index, start_index + count):
        rule = {
            "_id": ObjectId(), "user_id": str(user["_id"]), "name": f"rule-{i}",
            "is_active": True,
            "created_at": dt(2027, 1, 1) + timedelta(days=i),
        }
        db.automation_rules.docs.append(rule)
        rules.append(rule)
    return rules


def active_rules(db):
    return [r for r in db.automation_rules.docs if r["is_active"]]


# ── The journey ───────────────────────────────────────────────────────

def test_virtual_time_full_lifecycle_journey(world):
    clock = world.clock
    user = free_user()
    db = make_db(user)
    rules = add_rules(db, user, 5)

    async def run():
        # Free limits: 5 rules, 500 contacts/month.
        assert get_plan_limits(PlanType.Free)["rules"] == 5
        assert len(active_rules(db)) == 5

        # Jan 20 2027: buy Starter monthly (activated + charged).
        user.update({
            "pending_plan": "starter", "pending_plan_billing_cycle": "monthly",
            "pending_razorpay_subscription_id": "sub_starter",
            "checkout_initiated_at": clock.current,
        })
        for event_type in ("subscription.activated", "subscription.charged"):
            res = await webhook(world, db, sub_event(
                user, event_type, "sub_starter", "starter",
                at=dt(2027, 1, 20), start=dt(2027, 1, 20), end=dt(2027, 2, 20),
            ))
            assert res == {"status": "ok"}
        assert user["plan"] == "starter"
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_period_start"] == dt(2027, 1, 20).isoformat()
        assert status["current_period_end"] == dt(2027, 2, 20).isoformat()
        assert status["next_charge_at"] == dt(2027, 2, 20).isoformat()
        assert status["last_charged_at"] == dt(2027, 1, 20).isoformat()

        # Starter: grow to 10 rules (limit 15).
        rules.extend(add_rules(db, user, 5, start_index=6))
        assert len(active_rules(db)) == 10
        assert get_plan_limits(PlanType.Starter)["rules"] == 15

        # Jan 25: upgrade to Pro; replaced Starter sub cancelled once.
        clock.set(dt(2027, 1, 25))
        user.update({
            "pending_plan": "pro", "pending_plan_billing_cycle": "monthly",
            "pending_razorpay_subscription_id": "sub_pro",
            "checkout_initiated_at": clock.current,
        })
        for event_type in ("subscription.activated", "subscription.charged"):
            await webhook(world, db, sub_event(
                user, event_type, "sub_pro", "pro",
                at=dt(2027, 1, 25), start=dt(2027, 1, 25), end=dt(2027, 2, 25),
            ))
        assert user["plan"] == "pro"
        assert world.rzp["cancels"] == ["sub_starter"]  # no double billing
        assert user["superseded_razorpay_subscription_ids"] == []
        assert "sub_starter" in user["terminal_razorpay_subscription_ids"]
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_period_end"] == dt(2027, 2, 25).isoformat()

        # Pro: unlimited rules -> 20 total. Rule 3 manually deactivated.
        rules.extend(add_rules(db, user, 10, start_index=11))
        rules[2]["is_active"] = False
        rules[2]["auto_deactivated_by_billing"] = False
        assert len(active_rules(db)) == 19

        # Feb 19 / Feb 24: still active, no early expiry.
        for day in (19, 24):
            clock.set(dt(2027, 2, day))
            status = await billing.get_billing_status(user=user, db=db)
            assert status["current_plan"] == "pro" and status["is_active_paid"]

        # Feb 25: renewal charged, period extends to Mar 25.
        clock.set(dt(2027, 2, 25))
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_pro", "pro",
            at=dt(2027, 2, 25), start=dt(2027, 2, 25), end=dt(2027, 3, 25),
        ))
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_period_start"] == dt(2027, 2, 25).isoformat()
        assert status["current_period_end"] == dt(2027, 3, 25).isoformat()
        assert status["last_charged_at"] == dt(2027, 2, 25).isoformat()

        # Mar 25-26: renewal fails -> past_due, access kept in grace.
        clock.set(dt(2027, 3, 25))
        await webhook(world, db, sub_event(
            user, "subscription.pending", "sub_pro", "pro",
            at=dt(2027, 3, 25), status="pending",
        ))
        clock.set(dt(2027, 3, 26))
        await webhook(world, db, {
            "event": "payment.failed", "created_at": epoch(dt(2027, 3, 26)),
            "payload": {"payment": {"entity": {
                "id": "pay_1", "subscription_id": "sub_pro",
                "error_code": "BAD_REQUEST_ERROR",
            }}},
        })
        clock.set(dt(2027, 3, 30))
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_plan"] == "pro"
        assert status["subscription_status"] == "past_due"

        # Apr 2: halted -> Free; excess rules auto-deactivated+marked,
        # oldest 5 active kept, manual rule 3 untouched.
        clock.set(dt(2027, 4, 2))
        await webhook(world, db, sub_event(
            user, "subscription.halted", "sub_pro", "pro",
            at=dt(2027, 4, 2), status="halted",
        ))
        assert user["plan"] == "free"
        assert user["last_billing_cycle"] == "monthly"
        kept = [r["name"] for r in active_rules(db)]
        assert kept == ["rule-1", "rule-2", "rule-4", "rule-5", "rule-6"]
        marked = [r for r in db.automation_rules.docs
                  if r.get("auto_deactivated_by_billing")]
        assert len(marked) == 14
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_period_end"] is None  # stale dates cleared
        assert status["last_charged_at"] == dt(2027, 2, 25).isoformat()

        # Apr 5: resumed -> Pro restored, marked rules back, manual
        # rule 3 stays off.
        clock.set(dt(2027, 4, 5))
        await webhook(world, db, sub_event(
            user, "subscription.resumed", "sub_pro", "pro",
            at=dt(2027, 4, 5), start=dt(2027, 4, 5), end=dt(2027, 5, 5),
        ))
        assert user["plan"] == "pro" and user["billing_cycle"] == "monthly"
        assert len(active_rules(db)) == 19
        assert rules[2]["is_active"] is False
        assert not any(r.get("auto_deactivated_by_billing")
                       for r in db.automation_rules.docs)

        # May 5: cancelled -> Free, tombstoned.
        clock.set(dt(2027, 5, 5))
        await webhook(world, db, sub_event(
            user, "subscription.cancelled", "sub_pro", "pro",
            at=dt(2027, 5, 5), status="cancelled",
        ))
        assert user["plan"] == "free"
        assert user["razorpay_subscription_id"] is None
        assert "sub_pro" in user["terminal_razorpay_subscription_ids"]

        # Replayed activation (new delivery) and replayed old charged
        # (stale timestamp) must not resurrect the plan.
        clock.set(dt(2027, 5, 6))
        res = await webhook(world, db, sub_event(
            user, "subscription.activated", "sub_pro", "pro",
            at=dt(2027, 5, 6), start=dt(2027, 5, 5), end=dt(2027, 6, 5),
        ))
        assert res == {"status": "ignored"} and user["plan"] == "free"
        res = await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_pro", "pro",
            at=dt(2027, 4, 5), start=dt(2027, 4, 5), end=dt(2027, 5, 5),
        ))
        assert res.get("stale") is True and user["plan"] == "free"

    asyncio.run(run())


# ── Calendar periods: month-end, leap year, quarterly/yearly ─────────

@pytest.mark.parametrize("start,cycle,expected_end", [
    (dt(2027, 1, 31), "monthly", dt(2027, 2, 28)),    # month-end clamp
    (dt(2028, 1, 31), "monthly", dt(2028, 2, 29)),    # leap year
    (dt(2027, 1, 20), "quarterly", dt(2027, 4, 20)),
    (dt(2027, 1, 20), "yearly", dt(2028, 1, 20)),
    (dt(2028, 2, 29), "yearly", dt(2029, 2, 28)),     # leap -> non-leap
    (dt(2027, 10, 31), "quarterly", dt(2028, 1, 31)),
])
def test_sandbox_cycle_aware_period_ends(world, start, cycle, expected_end):
    world.clock.set(start)
    user = free_user()
    event = build_razorpay_event(
        event_type="subscription.charged", subscription_id="sub_sandbox_x",
        user=user, plan=PlanType.Pro, billing_cycle=cycle,
    )
    entity = event["payload"]["subscription"]["entity"]
    assert entity["current_start"] == epoch(start)
    assert entity["current_end"] == epoch(expected_end)
    assert entity["charge_at"] == epoch(expected_end)


def test_quarterly_restore_keeps_cycle_without_notes_cycle(world):
    user = free_user(
        plan="free", razorpay_subscription_id="sub_pro",
        subscription_status="halted", billing_cycle=None,
        last_billing_cycle="quarterly",
    )
    db = make_db(user)

    async def run():
        # Notes carry no billing_cycle; stored last cycle must win
        # over the old monthly default, and plan_id is quarterly.
        res = await webhook(world, db, sub_event(
            user, "subscription.resumed", "sub_pro", "pro",
            at=dt(2027, 1, 20), start=dt(2027, 1, 20), end=dt(2027, 4, 20),
            cycle="quarterly", notes_cycle=False,
        ))
        assert res == {"status": "ok"}
        assert user["plan"] == "pro"
        assert user["billing_cycle"] == "quarterly"

    asyncio.run(run())


# ── Out-of-order delivery ─────────────────────────────────────────────

def test_out_of_order_delayed_events_ignored(world):
    user = free_user(
        plan="pro", razorpay_subscription_id="sub_pro", billing_cycle="monthly",
        subscription_status="active",
        subscription_current_start=dt(2027, 1, 25),
        subscription_current_end=dt(2027, 2, 25),
    )
    db = make_db(user)
    add_rules(db, user, 10)

    async def run():
        # Renewal charged Feb 25 processed first.
        world.clock.set(dt(2027, 2, 25))
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_pro", "pro",
            at=dt(2027, 2, 25), start=dt(2027, 2, 25), end=dt(2027, 3, 25),
        ))
        # Delayed halted/pending/payment.failed from before renewal.
        for event_type, status in (
            ("subscription.halted", "halted"),
            ("subscription.pending", "pending"),
        ):
            res = await webhook(world, db, sub_event(
                user, event_type, "sub_pro", "pro",
                at=dt(2027, 2, 20), status=status,
            ))
            assert res.get("stale") is True
        res = await webhook(world, db, {
            "event": "payment.failed", "created_at": epoch(dt(2027, 2, 21)),
            "payload": {"payment": {"entity": {
                "id": "pay_old", "subscription_id": "sub_pro",
            }}},
        })
        assert res.get("stale") is True
        assert user["plan"] == "pro"
        assert user["subscription_status"] == "active"
        assert len(active_rules(db)) == 10

        # A genuinely later halted applies; then a replayed old
        # charged/resumed cannot resurrect it.
        world.clock.set(dt(2027, 3, 27))
        await webhook(world, db, sub_event(
            user, "subscription.halted", "sub_pro", "pro",
            at=dt(2027, 3, 27), status="halted",
        ))
        assert user["plan"] == "free"
        for event_type in ("subscription.charged", "subscription.resumed"):
            res = await webhook(world, db, sub_event(
                user, event_type, "sub_pro", "pro",
                at=dt(2027, 2, 25), start=dt(2027, 2, 25), end=dt(2027, 3, 25),
            ))
            assert res.get("stale") is True
            assert user["plan"] == "free"

    asyncio.run(run())


def test_delayed_superseded_event_does_not_erase_ordering_marker(world):
    """Renewal (Feb 25) -> delayed terminal for the superseded sub
    (Feb 20) -> delayed halted for the current sub (Feb 20) must
    still be stale; the superseded event must not move the marker
    backwards."""
    user = free_user(
        plan="pro", razorpay_subscription_id="sub_pro", billing_cycle="monthly",
        subscription_status="active",
        subscription_current_end=dt(2027, 2, 25),
        superseded_razorpay_subscription_ids=["sub_starter"],
    )
    db = make_db(user)

    async def run():
        world.clock.set(dt(2027, 2, 25))
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_pro", "pro",
            at=dt(2027, 2, 25), start=dt(2027, 2, 25), end=dt(2027, 3, 25),
        ))
        await webhook(world, db, sub_event(
            user, "subscription.cancelled", "sub_starter", "starter",
            at=dt(2027, 2, 20), status="cancelled",
        ))
        assert user["superseded_razorpay_subscription_ids"] == []
        res = await webhook(world, db, sub_event(
            user, "subscription.halted", "sub_pro", "pro",
            at=dt(2027, 2, 20), status="halted",
        ))
        assert res.get("stale") is True
        assert user["plan"] == "pro"

    asyncio.run(run())


def test_missing_event_id_dedupes_on_payload_hash(world):
    user = free_user(
        plan="starter", razorpay_subscription_id="sub_starter",
        billing_cycle="monthly", subscription_status="active",
    )
    db = make_db(user)
    event = sub_event(
        user, "subscription.pending", "sub_starter", "starter",
        at=dt(2027, 1, 20), status="pending",
    )

    async def run():
        first = await webhook(world, db, event, event_id=None)
        second = await webhook(world, db, event, event_id=None)
        assert first == {"status": "ok"}
        assert second == {"status": "ok", "deduped": True}
        assert user["subscription_status"] == "past_due"

    asyncio.run(run())


# ── Authenticated is not paid ─────────────────────────────────────────

def test_authenticated_activation_and_sweep_keep_pending(world):
    user = free_user(
        pending_plan="starter", pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_starter",
        checkout_initiated_at=dt(2027, 1, 20),
    )
    db = make_db(user)

    async def run():
        res = await webhook(world, db, sub_event(
            user, "subscription.activated", "sub_starter", "starter",
            at=dt(2027, 1, 20), status="authenticated",
        ))
        assert res == {"status": "ignored"}
        assert user["plan"] == "free" and user["pending_plan"] == "starter"

        # Sweep past the TTL: authenticated entity kept, not promoted,
        # nothing cancelled.
        world.clock.set(dt(2027, 1, 20, hour=12))
        world.rzp["entities"]["sub_starter"] = {
            "id": "sub_starter", "status": "authenticated",
            "plan_id": "plan_starter_m",
            "notes": {"user_id": str(user["_id"]), "plan": "starter",
                      "billing_cycle": "monthly"},
        }
        assert await billing.expire_stale_pending_checkouts(db) == 0
        assert user["plan"] == "free" and user["pending_plan"] == "starter"
        assert world.rzp["cancels"] == []

        # The eventual charge promotes.
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_starter", "starter",
            at=dt(2027, 1, 20, hour=13), start=dt(2027, 1, 20, hour=13),
            end=dt(2027, 2, 20, hour=13),
        ))
        assert user["plan"] == "starter"

    asyncio.run(run())


# ── Overdue reconciliation ────────────────────────────────────────────

def test_overdue_expiry_after_grace_on_read_and_sweep(world):
    user = free_user(
        plan="starter", razorpay_subscription_id="sub_starter",
        billing_cycle="monthly", subscription_status="past_due",
        subscription_current_start=dt(2027, 1, 20),
        subscription_current_end=dt(2027, 2, 20),
    )
    db = make_db(user)
    add_rules(db, user, 10)

    async def run():
        # Exactly current_end + 7d grace: still entitled.
        world.clock.set(dt(2027, 2, 27))
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_plan"] == "starter"
        # Past grace with a lost halted webhook: expired on read,
        # excess rules marked, expiry email sent once.
        world.clock.set(dt(2027, 2, 28))
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_plan"] == "free"
        assert status["subscription_status"] == "expired"
        assert status["current_period_end"] is None
        assert len(active_rules(db)) == 5
        assert world.emails["expired"] == [(user["email"], "starter")]
        # Idempotent: sweep finds nothing more to expire.
        assert await billing.expire_overdue_subscriptions(db) == 0

        # Sweep path for a second, active-status user (lost cancel).
        other = free_user(
            email="other@example.com", plan="pro",
            razorpay_subscription_id="sub_pro", billing_cycle="yearly",
            subscription_status="active",
            subscription_current_end=dt(2027, 1, 20),
        )
        db.users.docs.append(other)
        assert await billing.expire_overdue_subscriptions(db) == 1
        assert other["plan"] == "free" and other["last_billing_cycle"] == "yearly"

    asyncio.run(run())


# ── Rule restore up to (not beyond) the new limit ─────────────────────

def test_restore_reactivates_marked_rules_up_to_new_limit(world):
    user = free_user(
        plan="free", razorpay_subscription_id="sub_pro",
        subscription_status="halted", last_billing_cycle="monthly",
        pending_plan="starter", pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_starter",
        checkout_initiated_at=dt(2027, 1, 20),
    )
    db = make_db(user)
    rules = add_rules(db, user, 20)
    for rule in rules[5:]:
        rule["is_active"] = False
        rule["auto_deactivated_by_billing"] = True

    async def run():
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_starter", "starter",
            at=dt(2027, 1, 20), start=dt(2027, 1, 20), end=dt(2027, 2, 20),
        ))
        assert user["plan"] == "starter"
        # Starter limit 15: 5 kept + 10 oldest marked restored.
        assert len(active_rules(db)) == 15
        still_marked = [r["name"] for r in rules if r.get("auto_deactivated_by_billing")]
        assert still_marked == [f"rule-{i}" for i in range(16, 21)]

    asyncio.run(run())


# ── Superseded cancel background retry ────────────────────────────────

def test_superseded_cancel_sweep_retries_without_checkout(world):
    user = free_user(
        plan="pro", razorpay_subscription_id="sub_pro", billing_cycle="monthly",
        superseded_razorpay_subscription_ids=["sub_old"],
    )
    db = make_db(user)

    async def run():
        world.rzp["fail_cancels"] = {"sub_old"}
        assert await billing.retry_superseded_cancellations_sweep(db) == 1
        assert user["superseded_razorpay_subscription_ids"] == ["sub_old"]
        assert [a["type"] for a in db.admin_alerts.docs] == ["razorpay_cancel_failed"]

        world.rzp["fail_cancels"] = set()
        assert await billing.retry_superseded_cancellations_sweep(db) == 1
        assert user["superseded_razorpay_subscription_ids"] == []
        assert "sub_old" in user["terminal_razorpay_subscription_ids"]
        assert world.rzp["cancels"].count("sub_old") >= 2

    asyncio.run(run())


# ── Paid-but-unmatched / unknown charged ──────────────────────────────

def test_paid_unmatched_sweep_cancels_and_tombstones(world):
    user = free_user(
        plan="starter", razorpay_subscription_id="sub_old",
        billing_cycle="monthly", pending_plan="pro",
        pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_new",
        checkout_initiated_at=dt(2027, 1, 20),
    )
    db = make_db(user)
    world.clock.set(dt(2027, 1, 20, hour=12))
    world.rzp["entities"]["sub_new"] = {
        "id": "sub_new", "status": "active", "plan_id": "plan_someone_elses",
        "notes": {"user_id": str(user["_id"]), "plan": "pro",
                  "billing_cycle": "monthly"},
    }

    async def run():
        assert await billing.expire_stale_pending_checkouts(db) == 1
        assert user["plan"] == "starter" and user["pending_plan"] is None
        assert world.rzp["cancels"] == ["sub_new"]  # provider sub cancelled
        assert "sub_new" in user["terminal_razorpay_subscription_ids"]
        assert [a["type"] for a in db.admin_alerts.docs] == [
            "unmatched_subscription_activation"
        ]

    asyncio.run(run())


def test_unknown_charged_alerts_but_superseded_does_not(world):
    user = free_user(
        plan="pro", razorpay_subscription_id="sub_pro", billing_cycle="monthly",
        superseded_razorpay_subscription_ids=["sub_old"],
    )
    db = make_db(user)

    async def run():
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_stranger", "pro",
            at=dt(2027, 1, 20),
        ))
        assert [a["type"] for a in db.admin_alerts.docs] == [
            "unknown_subscription_charged"
        ]
        await webhook(world, db, sub_event(
            user, "subscription.charged", "sub_old", "starter",
            at=dt(2027, 1, 20),
        ))
        assert len(db.admin_alerts.docs) == 1  # no new alert
        assert user["plan"] == "pro"

    asyncio.run(run())


# ── Production plan_id config ─────────────────────────────────────────

def test_production_missing_plan_id_config_rejects(world, monkeypatch):
    user = free_user(
        pending_plan="starter", pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_starter",
        checkout_initiated_at=dt(2027, 1, 20),
    )
    db = make_db(user)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER_MONTHLY", "")
    monkeypatch.setattr(settings, "RAZORPAY_PLAN_STARTER", "")

    async def run():
        res = await webhook(world, db, sub_event(
            user, "subscription.activated", "sub_starter", "starter",
            at=dt(2027, 1, 20), plan_id="plan_anything",
        ))
        assert res == {"status": "ignored"}
        assert user["plan"] == "free"
        assert [a["type"] for a in db.admin_alerts.docs] == [
            "razorpay_plan_id_mismatch"
        ]
        # Non-production stays permissive (sandbox mock plan ids).
        monkeypatch.setattr(settings, "ENVIRONMENT", "test")
        res = await webhook(world, db, sub_event(
            user, "subscription.activated", "sub_starter", "starter",
            at=dt(2027, 1, 20), plan_id="plan_sandbox_starter_monthly",
        ))
        assert res == {"status": "ok"} and user["plan"] == "starter"

    asyncio.run(run())


# ── Stale pending with missing/corrupt initiated_at ───────────────────

@pytest.mark.parametrize("initiated_at", [None, "not-a-date", ""])
def test_pending_missing_or_corrupt_initiated_at_is_swept(world, initiated_at):
    user = free_user(
        plan="starter", razorpay_subscription_id="sub_old",
        billing_cycle="monthly", pending_plan="pro",
        pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_new",
        checkout_initiated_at=initiated_at,
    )
    db = make_db(user)
    world.rzp["entities"]["sub_new"] = {
        "id": "sub_new", "status": "created", "plan_id": "plan_pro_m",
    }

    async def run():
        assert await billing.expire_stale_pending_checkouts(db) == 1
        assert user["pending_plan"] is None
        assert user["plan"] == "starter"
        assert world.rzp["cancels"] == ["sub_new"]
        assert "sub_new" in user["terminal_razorpay_subscription_ids"]

    asyncio.run(run())


# ── Promote clears stale period dates ─────────────────────────────────

def test_promote_without_entity_dates_clears_stale_period(world):
    user = free_user(
        plan="starter", razorpay_subscription_id="sub_old",
        billing_cycle="monthly",
        subscription_current_start=dt(2026, 12, 20),
        subscription_current_end=dt(2027, 1, 20),
        subscription_next_charge_at=dt(2027, 1, 20),
        subscription_last_charged_at=dt(2026, 12, 20),
        pending_plan="pro", pending_plan_billing_cycle="monthly",
        pending_razorpay_subscription_id="sub_pro",
        checkout_initiated_at=dt(2027, 1, 20),
    )
    db = make_db(user)

    async def run():
        await webhook(world, db, sub_event(
            user, "subscription.activated", "sub_pro", "pro", at=dt(2027, 1, 20),
        ))
        status = await billing.get_billing_status(user=user, db=db)
        assert status["current_plan"] == "pro"
        assert status["current_period_start"] is None
        assert status["current_period_end"] is None
        assert status["next_charge_at"] is None
        assert status["last_charged_at"] is None

    asyncio.run(run())


# ── Monthly contact limit ─────────────────────────────────────────────

def test_contact_limit_is_monthly_not_lifetime(world):
    user = free_user()
    db = make_db(user)
    db.contacts.docs = [
        {"_id": ObjectId(), "user_id": str(user["_id"]),
         "ig_user_id": f"ig_{i}", "first_seen_at": dt(2027, 1, 15)}
        for i in range(500)
    ]

    async def run():
        # January: 500 new contacts this month -> new blocked,
        # existing still DM-able.
        world.clock.set(dt(2027, 1, 20))
        assert await _ensure_contact_create_allowed(db, user, "ig_new") is False
        assert await _ensure_contact_create_allowed(db, user, "ig_0") is True
        # February: monthly reset -> new contacts allowed again even
        # though lifetime total is still 500.
        world.clock.set(dt(2027, 2, 1))
        assert await _ensure_contact_create_allowed(db, user, "ig_new") is True
        assert await _ensure_contact_create_allowed(db, user, "ig_0") is True

    asyncio.run(run())


def test_legacy_contacts_without_timestamp_count_as_current_month(world):
    """Documented fail-closed choice: timestamp-less legacy contacts
    count toward the current month (age unprovable), but existing
    ones remain DM-able."""
    user = free_user()
    db = make_db(user)
    db.contacts.docs = [
        {"_id": ObjectId(), "user_id": str(user["_id"]), "ig_user_id": f"ig_{i}"}
        for i in range(500)
    ]

    async def run():
        world.clock.set(dt(2027, 2, 1))
        assert await _ensure_contact_create_allowed(db, user, "ig_new") is False
        assert await _ensure_contact_create_allowed(db, user, "ig_0") is True

    asyncio.run(run())
