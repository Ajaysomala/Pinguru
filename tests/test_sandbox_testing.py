"""Sandbox/testing setup: fail-closed gating, test login, mock payments,
webhook simulators, and test-account isolation.

Sandbox backdoors must exist ONLY when ENVIRONMENT is
development/staging/test AND SANDBOX_MODE=true.
"""
import asyncio
import re
from types import SimpleNamespace

import pytest
from bson import ObjectId
from starlette.testclient import TestClient

import app.main as main_module
from app.config import sandbox_active, settings, validate_startup_config
from app.database import get_db
from app.models.models import PlanType
from app.routes.auth import create_jwt, hash_password
from app.services.sandbox import is_test_email, plan_for_test_email, sandbox_card_matches


# ── In-memory Mongo fake (same style as the other suites) ────────────────────

class DuplicateKeyError(Exception):
    pass


class MockCollection:
    def __init__(self, name="col", docs=None):
        self.name = name
        self.docs = list(docs or [])

    def _matches(self, doc, query):
        if not query:
            return True
        for k, v in query.items():
            if k == "$or":
                if not any(self._matches(doc, cond) for cond in v):
                    return False
            elif isinstance(v, dict):
                val = doc.get(k)
                for op, op_val in v.items():
                    if op == "$gt" and not (val is not None and val > op_val):
                        return False
                    elif op == "$gte" and not (val is not None and val >= op_val):
                        return False
                    elif op == "$lt" and not (val is not None and val < op_val):
                        return False
                    elif op == "$lte" and not (val is not None and val <= op_val):
                        return False
                    elif op == "$ne" and val == op_val:
                        return False
                    elif op == "$nin" and val in op_val:
                        return False
                    elif op == "$in" and val not in op_val and not (
                        isinstance(val, list) and any(item in op_val for item in val)
                    ):
                        return False
                    elif op == "$exists":
                        exists = k in doc and doc[k] is not None
                        if exists != op_val:
                            return False
                    elif op == "$regex":
                        if not re.search(op_val, str(val or "")):
                            return False
            elif isinstance(doc.get(k), list):
                if v not in doc[k]:
                    return False
            else:
                if doc.get(k) != v:
                    return False
        return True

    async def find_one(self, query):
        for d in self.docs:
            if self._matches(d, query):
                return dict(d)
        return None

    def find(self, query):
        return MockCursor([dict(d) for d in self.docs if self._matches(d, query)])

    async def insert_one(self, doc):
        d = dict(doc)
        if "_id" not in d:
            d["_id"] = ObjectId()
        if any(existing.get("_id") == d["_id"] for existing in self.docs):
            raise DuplicateKeyError(str(d["_id"]))
        self.docs.append(d)
        return SimpleNamespace(inserted_id=d["_id"])

    def _apply(self, doc, update_q, *, inserting=False):
        if inserting:
            doc.update(update_q.get("$setOnInsert", {}))
        doc.update(update_q.get("$set", {}))
        for uk in update_q.get("$unset", {}):
            doc.pop(uk, None)
        for ik, iv in update_q.get("$inc", {}).items():
            doc[ik] = doc.get(ik, 0) + iv
        for ak, av in update_q.get("$addToSet", {}).items():
            current = doc.setdefault(ak, [])
            if av not in current:
                current.append(av)

    async def update_one(self, filter_q, update_q, upsert=False):
        for d in self.docs:
            if self._matches(d, filter_q):
                self._apply(d, update_q)
                return SimpleNamespace(matched_count=1, modified_count=1, upserted_id=None)
        if upsert:
            new_doc = {k: v for k, v in filter_q.items() if not isinstance(v, dict)}
            self._apply(new_doc, update_q, inserting=True)
            if "_id" not in new_doc:
                new_doc["_id"] = ObjectId()
            self.docs.append(new_doc)
            return SimpleNamespace(matched_count=0, modified_count=1, upserted_id=new_doc["_id"])
        return SimpleNamespace(matched_count=0, modified_count=0, upserted_id=None)

    async def update_many(self, filter_q, update_q):
        mod = 0
        for d in self.docs:
            if self._matches(d, filter_q):
                self._apply(d, update_q)
                mod += 1
        return SimpleNamespace(modified_count=mod)

    async def delete_one(self, filter_q):
        for i, d in enumerate(self.docs):
            if self._matches(d, filter_q):
                self.docs.pop(i)
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

    async def delete_many(self, filter_q):
        initial = len(self.docs)
        self.docs = [d for d in self.docs if not self._matches(d, filter_q)]
        return SimpleNamespace(deleted_count=initial - len(self.docs))

    async def count_documents(self, filter_q):
        return len([d for d in self.docs if self._matches(d, filter_q)])


class MockCursor:
    def __init__(self, items):
        self.items = items

    def sort(self, *args, **kwargs):
        return self

    async def to_list(self, length=None):
        return list(self.items[:length] if length else self.items)


class MockDB:
    def __init__(self):
        for name in (
            "users", "automation_rules", "dm_logs", "contacts", "webhook_events",
            "data_deletion_requests", "refund_requests", "admin_audit",
            "admin_config", "login_lockouts", "sandbox_audit",
        ):
            setattr(self, name, MockCollection(name))

    def __getattr__(self, name):
        col = MockCollection(name)
        setattr(self, name, col)
        return col


def _make_client(monkeypatch, *, sandbox: bool, environment: str = "test"):
    async def _noop():
        return None

    monkeypatch.setattr(main_module, "connect_db", _noop)
    monkeypatch.setattr(main_module, "disconnect_db", _noop)
    monkeypatch.setattr(main_module.limiter, "enabled", False)
    monkeypatch.setattr(settings, "ENVIRONMENT", environment)
    monkeypatch.setattr(settings, "SANDBOX_MODE", sandbox)
    monkeypatch.setattr(settings, "DB_NAME", "pinguru_test")
    monkeypatch.setattr(settings, "RAZORPAY_KEY_ID", "")
    monkeypatch.setattr(settings, "RAZORPAY_KEY_SECRET", "")
    monkeypatch.setattr(settings, "RAZORPAY_WEBHOOK_SECRET", "test-razorpay-webhook-secret-12345")
    mock_db = MockDB()
    main_module.app.dependency_overrides[get_db] = lambda: mock_db
    client = TestClient(main_module.app)
    return client, mock_db


@pytest.fixture
def sandbox_client(monkeypatch):
    client, mock_db = _make_client(monkeypatch, sandbox=True)
    with client:
        yield client, mock_db
    main_module.app.dependency_overrides.clear()


@pytest.fixture
def no_sandbox_client(monkeypatch):
    client, mock_db = _make_client(monkeypatch, sandbox=False)
    with client:
        yield client, mock_db
    main_module.app.dependency_overrides.clear()


def _csrf(client):
    return {"X-CSRF-Token": client.cookies.get("pg_csrf", "")}


def _test_login(client, email, otp="1234"):
    return client.post("/sandbox/test-login", json={"email": email, "otp": otp})


# ── Startup validation: fail closed ───────────────────────────────────────────

def _cfg(**overrides):
    base = dict(
        ENVIRONMENT="production",
        SANDBOX_MODE=False,
        DB_NAME="pinguru",
        JWT_SECRET="x" * 40,
        JWT_ALGORITHM="HS256",
        JWT_EXPIRE_MINUTES=10080,
        ENCRYPTION_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        META_APP_SECRET="meta-secret-value",
        RAZORPAY_WEBHOOK_SECRET="rzp-webhook-secret",
        RAZORPAY_KEY_ID="rzp_live_example",
        FRONTEND_URL="https://pinguru.me",
        ADMIN_EMAIL="",
        ADMIN_RECOVERY_EMAIL="",
        admin_api_key="",
        DISABLE_WEBHOOK_SIGNATURE=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_production_refuses_to_boot_with_sandbox_mode():
    with pytest.raises(RuntimeError, match="SANDBOX_MODE"):
        validate_startup_config(_cfg(SANDBOX_MODE=True))


def test_unknown_environment_refuses_sandbox():
    with pytest.raises(RuntimeError, match="SANDBOX_MODE"):
        validate_startup_config(_cfg(ENVIRONMENT="prod", SANDBOX_MODE=True))


def test_sandbox_refuses_production_database_name():
    with pytest.raises(RuntimeError, match="production database"):
        validate_startup_config(_cfg(
            ENVIRONMENT="staging", SANDBOX_MODE=True, DB_NAME="pinguru",
            RAZORPAY_KEY_ID="rzp_test_example",
        ))


def test_sandbox_refuses_razorpay_live_keys():
    with pytest.raises(RuntimeError, match="live keys"):
        validate_startup_config(_cfg(
            ENVIRONMENT="staging", SANDBOX_MODE=True, DB_NAME="pinguru_staging",
            RAZORPAY_KEY_ID="rzp_live_example",
        ))


def test_staging_sandbox_with_test_keys_and_staging_db_boots():
    validate_startup_config(_cfg(
        ENVIRONMENT="staging", SANDBOX_MODE=True, DB_NAME="pinguru_staging",
        RAZORPAY_KEY_ID="rzp_test_example",
        FRONTEND_URL="https://staging.pinguru.me",
    ))


def test_sandbox_active_matrix():
    assert sandbox_active(_cfg(ENVIRONMENT="development", SANDBOX_MODE=True))
    assert sandbox_active(_cfg(ENVIRONMENT="staging", SANDBOX_MODE=True))
    assert sandbox_active(_cfg(ENVIRONMENT="test", SANDBOX_MODE=True))
    assert not sandbox_active(_cfg(ENVIRONMENT="production", SANDBOX_MODE=True))
    assert not sandbox_active(_cfg(ENVIRONMENT="staging", SANDBOX_MODE=False))
    assert not sandbox_active(_cfg(ENVIRONMENT="prod", SANDBOX_MODE=True))
    assert not sandbox_active(_cfg(ENVIRONMENT="development", SANDBOX_MODE=False))


def test_plan_selection_by_test_email():
    assert plan_for_test_email("free@test1234.com") == PlanType.Free
    assert plan_for_test_email("starter@test1234.com") == PlanType.Starter
    assert plan_for_test_email("pro@test1234.com") == PlanType.Pro
    assert plan_for_test_email("pro-alice@test1234.com") == PlanType.Pro
    assert plan_for_test_email("anyone@test1234.com") == PlanType.Free
    assert is_test_email("pro@test1234.com")
    assert not is_test_email("pro@test1234.com.evil.com")
    assert not is_test_email("pro@example.com")


def test_sandbox_card_matching():
    assert sandbox_card_matches("7878 7878 7878 7878", "12/34", "123")
    assert sandbox_card_matches("7878787878787878", "12/2034", "123")
    assert not sandbox_card_matches("7878 7878 7878 7879", "12/34", "123")
    assert not sandbox_card_matches("7878 7878 7878 7878", "11/34", "123")
    assert not sandbox_card_matches("7878 7878 7878 7878", "12/34", "124")
    assert not sandbox_card_matches("4111 1111 1111 1111", "12/34", "123")


# ── Sandbox OFF: everything refuses ───────────────────────────────────────────

def test_sandbox_off_refuses_test_login_and_simulators(no_sandbox_client):
    client, _db = no_sandbox_client
    assert client.get("/sandbox/status").status_code == 404
    assert _test_login(client, "pro@test1234.com").status_code == 404
    assert client.post(
        "/auth/verify-email", json={"email": "pro@test1234.com", "otp": "1234"}
    ).status_code == 400
    assert client.post(
        "/auth/register",
        json={"email": "pro@test1234.com", "password": "Str0ng!Pass"},
    ).status_code == 400
    assert client.post(
        "/auth/login", json={"email": "pro@test1234.com", "password": "whatever1!A"}
    ).status_code == 401
    assert client.post("/webhook/dev/simulate", json={"payload": {"entry": []}}).status_code == 404
    assert client.get("/webhook/dev/sample-payload").status_code == 404


def test_sandbox_off_authenticated_sandbox_endpoints_404(no_sandbox_client):
    client, db = no_sandbox_client
    user_id = ObjectId()
    db.users.docs.append({
        "_id": user_id, "email": "real@example.com", "plan": "free",
        "email_verified": True, "is_active": True, "session_version": 0,
        "hashed_password": hash_password("Str0ng!Pass"),
    })
    client.cookies.set("pg_token", create_jwt(str(user_id), 0))
    client.cookies.set("pg_csrf", "csrf-token")
    headers = {"X-CSRF-Token": "csrf-token"}
    assert client.post("/sandbox/pay", json={
        "card_number": "7878 7878 7878 7878", "expiry": "12/34", "cvv": "123",
    }, headers=headers).status_code == 404
    assert client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.activated",
    }, headers=headers).status_code == 404
    assert client.post("/sandbox/instagram/simulate", json={
        "event_type": "comment", "text": "LINK",
    }, headers=headers).status_code == 404
    assert client.post("/sandbox/seed", headers=headers).status_code == 404


def test_test_account_token_rejected_when_sandbox_off(sandbox_client, monkeypatch):
    client, _db = sandbox_client
    assert _test_login(client, "pro@test1234.com").status_code == 200
    assert client.get("/auth/me").status_code == 200
    # Turning sandbox off (e.g. staging DB pointed at prod) kills access.
    monkeypatch.setattr(settings, "SANDBOX_MODE", False)
    assert client.get("/auth/me").status_code == 401
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "SANDBOX_MODE", True)
    assert client.get("/auth/me").status_code == 401


# ── Sandbox ON: test login + plan selection ───────────────────────────────────

@pytest.mark.parametrize("email,plan_name", [
    ("free@test1234.com", "Free"),
    ("starter@test1234.com", "Starter"),
    ("pro@test1234.com", "Pro"),
    ("anyone@test1234.com", "Free"),
])
def test_test_login_plan_selection(sandbox_client, email, plan_name):
    client, db = sandbox_client
    resp = _test_login(client, email)
    assert resp.status_code == 200, resp.text
    assert resp.json()["plan"] == plan_name
    assert resp.json()["is_test_account"] is True
    me = client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["plan"] == plan_name
    assert me.json()["is_test_account"] is True
    stored = asyncio.run(db.users.find_one({"email": email}))
    assert stored["is_test_account"] is True
    # Demo data seeded on login.
    rules = asyncio.run(db.automation_rules.find({"user_id": str(stored["_id"])}).to_list(10))
    assert len(rules) >= 2
    # Audit logged, without the OTP value.
    assert any(a["action"] == "test_login" for a in db.sandbox_audit.docs)


def test_test_login_wrong_otp_and_real_email_refused(sandbox_client):
    client, db = sandbox_client
    assert _test_login(client, "pro@test1234.com", otp="9999").status_code == 400
    assert _test_login(client, "someone@example.com").status_code == 400
    assert asyncio.run(db.users.find_one({"email": "pro@test1234.com"})) is None
    assert any(a["action"] == "test_login_failed" for a in db.sandbox_audit.docs)


def test_verify_email_flow_with_sandbox_otp(sandbox_client):
    client, _db = sandbox_client
    reg = client.post("/auth/register", json={
        "email": "starter@test1234.com", "password": "Str0ng!Pass",
    })
    assert reg.status_code == 200
    assert reg.json()["sandbox"] is True
    verify = client.post("/auth/verify-email", json={
        "email": "starter@test1234.com", "otp": "1234",
    })
    assert verify.status_code == 200
    assert verify.json()["plan"] == "Starter"
    # Password login never works for test accounts, even in sandbox.
    client.cookies.clear()
    assert client.post("/auth/login", json={
        "email": "starter@test1234.com", "password": "Str0ng!Pass",
    }).status_code == 401


def test_sandbox_status_endpoint(sandbox_client):
    client, _db = sandbox_client
    resp = client.get("/sandbox/status")
    assert resp.status_code == 200
    assert resp.json()["sandbox"] is True
    assert resp.json()["payment_provider"] == "sandbox"


# ── Sandbox payments end-to-end ───────────────────────────────────────────────

def test_sandbox_purchase_activates_plan(sandbox_client):
    client, db = sandbox_client
    assert _test_login(client, "free@test1234.com").status_code == 200

    checkout = client.post(
        "/billing/create-checkout",
        json={"plan": "starter", "billing_cycle": "monthly"},
        headers=_csrf(client),
    )
    assert checkout.status_code == 200, checkout.text
    body = checkout.json()
    assert body["provider"] == "sandbox"
    assert body["subscription_id"].startswith("sub_sandbox_")

    # Wrong card declines and does not activate.
    declined = client.post("/sandbox/pay", json={
        "subscription_id": body["subscription_id"],
        "card_number": "4111 1111 1111 1111", "expiry": "12/34", "cvv": "123",
    }, headers=_csrf(client))
    assert declined.status_code == 402
    status = client.get("/billing/status")
    assert status.json()["current_plan"] == "free"
    assert status.json()["is_checkout_pending"] is True

    # Sandbox test card completes the purchase through the real
    # webhook handler (activated + charged).
    paid = client.post("/sandbox/pay", json={
        "subscription_id": body["subscription_id"],
        "card_number": "7878 7878 7878 7878", "expiry": "12/34", "cvv": "123",
        "cardholder_name": "Sandbox Tester",
    }, headers=_csrf(client))
    assert paid.status_code == 200, paid.text
    billing = paid.json()["billing"]
    assert billing["current_plan"] == "starter"
    assert billing["is_active_paid"] is True
    assert billing["payment_provider"] == "sandbox"
    assert billing["pending_plan"] is None

    stored = asyncio.run(db.users.find_one({"email": "free@test1234.com"}))
    assert stored["plan"] == "starter"
    assert stored["subscription_status"] == "active"
    assert stored.get("subscription_last_charged_at") is not None
    # Full PAN/CVV are never persisted anywhere.
    assert "7878787878787878" not in str(db.users.docs)
    assert "7878787878787878" not in str(db.sandbox_audit.docs)
    assert "7878 7878" not in str(db.sandbox_audit.docs)

    # Upgrade Starter → Pro the same way.
    checkout2 = client.post(
        "/billing/create-checkout",
        json={"plan": "pro", "billing_cycle": "monthly"},
        headers=_csrf(client),
    )
    assert checkout2.status_code == 200, checkout2.text
    paid2 = client.post("/sandbox/pay", json={
        "card_number": "7878787878787878", "expiry": "12/2034", "cvv": "123",
    }, headers=_csrf(client))
    assert paid2.status_code == 200, paid2.text
    assert paid2.json()["billing"]["current_plan"] == "pro"


def test_real_user_checkout_never_uses_sandbox_provider(sandbox_client):
    client, db = sandbox_client
    user_id = ObjectId()
    db.users.docs.append({
        "_id": user_id, "email": "real@example.com", "plan": "free",
        "email_verified": True, "is_active": True, "session_version": 0,
        "hashed_password": hash_password("Str0ng!Pass"),
    })
    client.cookies.set("pg_token", create_jwt(str(user_id), 0))
    client.cookies.set("pg_csrf", "csrf-token")
    resp = client.post(
        "/billing/create-checkout",
        json={"plan": "starter", "billing_cycle": "monthly"},
        headers={"X-CSRF-Token": "csrf-token"},
    )
    # Razorpay is unconfigured in this fixture → 503, never a sandbox
    # checkout for a real account.
    assert resp.status_code == 503
    # And sandbox endpoints refuse real accounts outright.
    assert client.post("/sandbox/pay", json={
        "card_number": "7878 7878 7878 7878", "expiry": "12/34", "cvv": "123",
    }, headers={"X-CSRF-Token": "csrf-token"}).status_code == 403


# ── Simulated billing webhooks transition plans ───────────────────────────────

def test_simulated_webhooks_halted_resumed_cancelled(sandbox_client):
    client, db = sandbox_client
    assert _test_login(client, "pro@test1234.com").status_code == 200

    charged = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.charged",
    }, headers=_csrf(client))
    assert charged.status_code == 200, charged.text
    assert charged.json()["billing"]["current_plan"] == "pro"

    halted = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.halted",
    }, headers=_csrf(client))
    assert halted.status_code == 200, halted.text
    assert halted.json()["billing"]["current_plan"] == "free"

    resumed = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.resumed",
    }, headers=_csrf(client))
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["billing"]["current_plan"] == "pro"

    cancelled = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.cancelled",
    }, headers=_csrf(client))
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["billing"]["current_plan"] == "free"
    stored = asyncio.run(db.users.find_one({"email": "pro@test1234.com"}))
    assert stored["razorpay_subscription_id"] is None
    assert stored["terminal_razorpay_subscription_ids"]

    bad = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "payment.captured",
    }, headers=_csrf(client))
    assert bad.status_code == 400


def test_simulated_activation_without_checkout(sandbox_client):
    client, _db = sandbox_client
    assert _test_login(client, "free@test1234.com").status_code == 200
    resp = client.post("/sandbox/billing/simulate-webhook", json={
        "event_type": "subscription.activated", "plan": "starter",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    assert resp.json()["billing"]["current_plan"] == "starter"


# ── Instagram simulator + isolation ───────────────────────────────────────────

def test_instagram_simulator_comment_to_dm(sandbox_client):
    client, db = sandbox_client
    assert _test_login(client, "pro@test1234.com").status_code == 200
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "comment", "text": "LINK please",
        "commenter_username": "sandbox.fan.one", "commenter_id": "sandbox_fan_1",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["processed_events"] == 1
    assert body["recent_dm_logs"], "expected a DM log from the seeded LINK rule"
    assert "pinguru.me" in body["recent_dm_logs"][0]["message_sent"]
    # Contact was created for the commenter under the test account only.
    pro = asyncio.run(db.users.find_one({"email": "pro@test1234.com"}))
    contacts = asyncio.run(
        db.contacts.find({"user_id": str(pro["_id"]), "ig_user_id": "sandbox_fan_1"}).to_list(5)
    )
    assert contacts


def test_instagram_simulator_dm_keyword(sandbox_client):
    client, _db = sandbox_client
    assert _test_login(client, "starter@test1234.com").status_code == 200
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "dm", "text": "PRICE", "commenter_id": "sandbox_fan_2",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    assert resp.json()["processed_events"] == 1
    assert resp.json()["recent_dm_logs"]


def test_test_user_isolation(sandbox_client):
    client, db = sandbox_client
    assert _test_login(client, "pro@test1234.com").status_code == 200
    pro = asyncio.run(db.users.find_one({"email": "pro@test1234.com"}))
    pro_logs_before = len([l for l in db.dm_logs.docs if l["user_id"] == str(pro["_id"])])

    # Switch to the free test account; its simulation must not touch
    # the pro account's data.
    client.cookies.clear()
    assert _test_login(client, "free@test1234.com").status_code == 200
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "comment", "text": "LINK", "commenter_id": "sandbox_fan_9",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    pro_logs_after = len([l for l in db.dm_logs.docs if l["user_id"] == str(pro["_id"])])
    assert pro_logs_after == pro_logs_before
    free = asyncio.run(db.users.find_one({"email": "free@test1234.com"}))
    assert free["_id"] != pro["_id"]
    # Free plan footer branding applies to the free account's DM.
    free_logs = [l for l in db.dm_logs.docs if l["user_id"] == str(free["_id"])]
    assert free_logs and "© PinGuru" in free_logs[-1]["message_sent"]


def test_dev_simulate_available_only_in_sandbox(sandbox_client):
    client, _db = sandbox_client
    resp = client.post("/webhook/dev/simulate", json={"payload": {"entry": []}})
    assert resp.status_code == 200
    assert client.get("/webhook/dev/sample-payload").status_code == 200


def test_instagram_simulator_stop_opt_out_blocks_comment_dm(sandbox_client):
    """Sandbox simulate still delivers, and STOP via the simulator opts
    the contact out so a later simulated comment sends no DM."""
    client, db = sandbox_client
    assert _test_login(client, "pro@test1234.com").status_code == 200

    # Baseline: simulated comment -> private-reply DM is delivered/logged.
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "comment", "text": "LINK please",
        "commenter_id": "sandbox_fan_stop",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    assert resp.json()["recent_dm_logs"]
    logs_before = len(db.dm_logs.docs)
    assert logs_before >= 1

    # STOP as a simulated DM opts the contact out (no reply to STOP).
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "dm", "text": "STOP", "commenter_id": "sandbox_fan_stop",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    assert len(db.dm_logs.docs) == logs_before
    pro = asyncio.run(db.users.find_one({"email": "pro@test1234.com"}))
    contact = asyncio.run(db.contacts.find_one(
        {"user_id": str(pro["_id"]), "ig_user_id": "sandbox_fan_stop"}))
    assert contact and contact.get("opted_out") is True

    # A later simulated comment from the same person sends nothing.
    resp = client.post("/sandbox/instagram/simulate", json={
        "event_type": "comment", "text": "LINK again",
        "commenter_id": "sandbox_fan_stop",
    }, headers=_csrf(client))
    assert resp.status_code == 200, resp.text
    assert len(db.dm_logs.docs) == logs_before
