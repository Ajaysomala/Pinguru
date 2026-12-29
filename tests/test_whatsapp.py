"""Tests for WhatsApp handoff: service, routes, plan gating, webhook."""

import asyncio
import hashlib
import hmac
import json
from types import SimpleNamespace

import httpx
import pytest
from bson import ObjectId
from fastapi import HTTPException

from app.config import settings
from app.routes.whatsapp import (
    WhatsAppSendRequest,
    WhatsAppSettingsUpdate,
    get_handoff_link,
    get_whatsapp_settings,
    handle_whatsapp_webhook,
    list_whatsapp_leads,
    send_whatsapp_to_lead,
    update_whatsapp_settings,
    verify_whatsapp_webhook,
)
from app.services.whatsapp import (
    WhatsAppNotConfiguredError,
    WhatsAppSendError,
    build_wa_link,
    cloud_api_configured,
    normalize_phone,
    send_whatsapp_message,
)


# ── Phone normalization ───────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "raw,expected",
    [
        ("9876543210", "919876543210"),
        ("09876543210", "919876543210"),
        ("919876543210", "919876543210"),
        ("+91 98765 43210", "919876543210"),
        ("+91-98765-43210", "919876543210"),
        ("+1 415 555 0132", "14155550132"),
        ("12345", None),
        ("1234567890", None),  # Indian mobile cannot start with 1
        ("", None),
        (None, None),
        ("not a number", None),
    ],
)
def test_normalize_phone(raw, expected):
    assert normalize_phone(raw) == expected


def test_build_wa_link_with_message():
    link = build_wa_link("9876543210", "Hi there!")
    assert link == "https://wa.me/919876543210?text=Hi%20there%21"


def test_build_wa_link_without_message_and_invalid():
    assert build_wa_link("+91 98765 43210") == "https://wa.me/919876543210"
    assert build_wa_link("123") is None


# ── Cloud API sender (config-gated, mocked HTTP) ──────────────────────────────

def _cfg(token="", phone_id=""):
    return SimpleNamespace(
        WHATSAPP_ACCESS_TOKEN=token,
        WHATSAPP_PHONE_NUMBER_ID=phone_id,
        WHATSAPP_API_VERSION="v22.0",
    )


def test_cloud_api_configured_requires_both_values():
    assert not cloud_api_configured(_cfg())
    assert not cloud_api_configured(_cfg(token="t"))
    assert not cloud_api_configured(_cfg(phone_id="123"))
    assert cloud_api_configured(_cfg(token="t", phone_id="123"))


def test_send_raises_when_not_configured():
    with pytest.raises(WhatsAppNotConfiguredError):
        asyncio.run(send_whatsapp_message("9876543210", "hi", cfg=_cfg()))


def test_send_via_cloud_api_mocked():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"messages": [{"id": "wamid.123"}]})

    transport = httpx.MockTransport(handler)

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            return await send_whatsapp_message(
                "9876543210", "Hello!", cfg=_cfg("secret-token", "55501"), client=client
            )

    result = asyncio.run(run())
    assert result == {"message_id": "wamid.123", "to": "919876543210", "status": "sent"}
    assert captured["url"] == "https://graph.facebook.com/v22.0/55501/messages"
    assert captured["auth"] == "Bearer secret-token"
    assert captured["body"]["to"] == "919876543210"
    assert captured["body"]["text"]["body"] == "Hello!"


def test_send_cloud_api_error_raises_send_error():
    transport = httpx.MockTransport(lambda request: httpx.Response(400, json={}))

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            return await send_whatsapp_message(
                "9876543210", "Hello!", cfg=_cfg("t", "55501"), client=client
            )

    with pytest.raises(WhatsAppSendError):
        asyncio.run(run())


# ── Fake DB ───────────────────────────────────────────────────────────────────

class _FakeCursor:
    def __init__(self, docs):
        self._docs = docs

    def sort(self, *_args):
        return self

    def skip(self, n):
        self._docs = self._docs[n:]
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __aiter__(self):
        self._iter = iter(self._docs)
        return self

    async def __anext__(self):
        try:
            return next(self._iter)
        except StopIteration:
            raise StopAsyncIteration


class _FakeContacts:
    def __init__(self, docs):
        self.docs = docs
        self.updates = []

    async def count_documents(self, _query):
        return len(self.docs)

    def find(self, _query):
        return _FakeCursor(list(self.docs))

    async def find_one(self, query):
        for doc in self.docs:
            if doc["_id"] == query["_id"] and doc["user_id"] == query["user_id"]:
                return doc
        return None

    async def update_one(self, query, update):
        self.updates.append((query, update))
        for doc in self.docs:
            if doc["_id"] == query["_id"]:
                doc.update(update.get("$set", {}))
        return SimpleNamespace(modified_count=1)

    async def update_many(self, query, update):
        count = 0
        for doc in self.docs:
            if doc.get("whatsapp_number") == query.get("whatsapp_number"):
                doc.update(update.get("$set", {}))
                count += 1
        return SimpleNamespace(modified_count=count)


class _FakeUsers:
    def __init__(self):
        self.updates = []

    async def update_one(self, query, update):
        self.updates.append((query, update))
        return SimpleNamespace(modified_count=1)


class _FakeEvents:
    def __init__(self):
        self.inserted = []

    async def insert_one(self, doc):
        self.inserted.append(doc)
        return SimpleNamespace(inserted_id=ObjectId())


def _make_db(contacts):
    return SimpleNamespace(
        contacts=_FakeContacts(contacts),
        users=_FakeUsers(),
        whatsapp_events=_FakeEvents(),
    )


def _lead(user_id, **overrides):
    doc = {
        "_id": ObjectId(),
        "user_id": str(user_id),
        "ig_user_id": "ig-1",
        "ig_username": "lead_one",
        "display_name": "Lead One",
        "captured_phone": "+919876543210",
        "phone_captured_at": None,
        "tags": [],
    }
    doc.update(overrides)
    return doc


# ── Plan gating ───────────────────────────────────────────────────────────────

def test_free_plan_blocked_from_whatsapp_endpoints():
    free_user = {"_id": ObjectId(), "plan": "free"}
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_whatsapp_settings(user=free_user))
    assert exc.value.status_code == 403

    db = _make_db([])
    with pytest.raises(HTTPException) as exc:
        asyncio.run(list_whatsapp_leads(user=free_user, db=db))
    assert exc.value.status_code == 403


def test_starter_and_pro_can_read_settings():
    for plan in ("starter", "pro"):
        user = {"_id": ObjectId(), "plan": plan}
        result = asyncio.run(get_whatsapp_settings(user=user))
        assert result["settings"]["enabled"] is True
        assert "cloud_api_configured" in result["settings"]


def test_update_settings_validates_business_number():
    user = {"_id": ObjectId(), "plan": "starter"}
    db = _make_db([])
    result = asyncio.run(
        update_whatsapp_settings(
            data=WhatsAppSettingsUpdate(business_number="+91 98765 43210"),
            user=user,
            db=db,
        )
    )
    assert result["settings"]["business_number"] == "919876543210"
    assert db.users.updates

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            update_whatsapp_settings(
                data=WhatsAppSettingsUpdate(business_number="123"),
                user=user,
                db=db,
            )
        )
    assert exc.value.status_code == 422


# ── Leads / handoff link / send ───────────────────────────────────────────────

def test_list_leads_derives_whatsapp_fields_for_legacy_contact():
    user = {"_id": ObjectId(), "plan": "starter"}
    legacy = _lead(user["_id"])  # no whatsapp_* fields at all
    db = _make_db([legacy])
    result = asyncio.run(list_whatsapp_leads(user=user, db=db))
    assert result["total"] == 1
    lead = result["leads"][0]
    assert lead["whatsapp_number"] == "919876543210"
    assert lead["whatsapp_opt_in"] is True
    assert lead["whatsapp_handoff_status"] == "ready"
    assert lead["wa_link"].startswith("https://wa.me/919876543210?text=")


def test_handoff_link_marks_contact():
    user = {"_id": ObjectId(), "plan": "pro"}
    contact = _lead(user["_id"])
    db = _make_db([contact])
    result = asyncio.run(
        get_handoff_link(contact_id=str(contact["_id"]), user=user, db=db)
    )
    assert result["wa_link"].startswith("https://wa.me/919876543210")
    assert contact["whatsapp_handoff_status"] == "link_generated"
    assert contact["whatsapp_opt_in"] is True


def test_send_falls_back_to_wa_link_when_cloud_api_unconfigured(monkeypatch):
    monkeypatch.setattr(settings, "WHATSAPP_ACCESS_TOKEN", "")
    monkeypatch.setattr(settings, "WHATSAPP_PHONE_NUMBER_ID", "")
    user = {"_id": ObjectId(), "plan": "starter"}
    contact = _lead(user["_id"])
    db = _make_db([contact])
    result = asyncio.run(
        send_whatsapp_to_lead(
            contact_id=str(contact["_id"]),
            data=WhatsAppSendRequest(message="Hi!"),
            user=user,
            db=db,
        )
    )
    assert result["sent"] is False
    assert result["channel"] == "wa_me_link"
    assert result["wa_link"].startswith("https://wa.me/919876543210")
    assert contact["whatsapp_handoff_status"] == "link_generated"


def test_send_uses_cloud_api_when_configured(monkeypatch):
    import app.routes.whatsapp as whatsapp_routes

    async def fake_send(number, text):
        return {"message_id": "wamid.999", "to": number, "status": "sent"}

    monkeypatch.setattr(whatsapp_routes, "send_whatsapp_message", fake_send)
    user = {"_id": ObjectId(), "plan": "pro"}
    contact = _lead(user["_id"])
    db = _make_db([contact])
    result = asyncio.run(
        send_whatsapp_to_lead(
            contact_id=str(contact["_id"]),
            data=WhatsAppSendRequest(message="Hello"),
            user=user,
            db=db,
        )
    )
    assert result["sent"] is True
    assert result["channel"] == "cloud_api"
    assert result["message_id"] == "wamid.999"
    assert contact["whatsapp_handoff_status"] == "sent"
    assert contact["whatsapp_last_message_at"] is not None


def test_send_rejects_contact_without_number():
    user = {"_id": ObjectId(), "plan": "starter"}
    contact = _lead(user["_id"], captured_phone=None)
    db = _make_db([contact])
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            send_whatsapp_to_lead(
                contact_id=str(contact["_id"]), data=None, user=user, db=db
            )
        )
    assert exc.value.status_code == 422


def test_send_rejects_other_users_contact():
    user = {"_id": ObjectId(), "plan": "starter"}
    contact = _lead(ObjectId())  # belongs to someone else
    db = _make_db([contact])
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            send_whatsapp_to_lead(
                contact_id=str(contact["_id"]), data=None, user=user, db=db
            )
        )
    assert exc.value.status_code == 404


# ── Webhook verification + receipt ────────────────────────────────────────────

def test_webhook_verification(monkeypatch):
    monkeypatch.setattr(settings, "WHATSAPP_WEBHOOK_VERIFY_TOKEN", "verify-me")
    response = asyncio.run(
        verify_whatsapp_webhook(
            hub_mode="subscribe",
            hub_verify_token="verify-me",
            hub_challenge="challenge-123",
        )
    )
    assert response.body == b"challenge-123"

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            verify_whatsapp_webhook(
                hub_mode="subscribe",
                hub_verify_token="wrong",
                hub_challenge="challenge-123",
            )
        )
    assert exc.value.status_code == 403


def test_webhook_verification_fails_when_token_unset(monkeypatch):
    monkeypatch.setattr(settings, "WHATSAPP_WEBHOOK_VERIFY_TOKEN", "")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            verify_whatsapp_webhook(
                hub_mode="subscribe",
                hub_verify_token="anything",
                hub_challenge="challenge-123",
            )
        )
    assert exc.value.status_code == 403


class _FakeRequest:
    def __init__(self, body: bytes, headers: dict):
        self._body = body
        self.headers = headers

    async def body(self):
        return self._body

    async def json(self):
        return json.loads(self._body)


def test_webhook_receipt_marks_contact_replied(monkeypatch):
    monkeypatch.setattr(settings, "DISABLE_WEBHOOK_SIGNATURE", False)
    user_id = ObjectId()
    contact = _lead(user_id, whatsapp_number="919876543210", whatsapp_opt_in=True)
    db = _make_db([contact])
    payload = {
        "entry": [
            {
                "changes": [
                    {
                        "value": {
                            "messages": [
                                {"from": "919876543210", "type": "text",
                                 "text": {"body": "Hi, interested!"}}
                            ]
                        }
                    }
                ]
            }
        ]
    }
    raw = json.dumps(payload).encode()
    signature = hmac.new(
        settings.META_APP_SECRET.encode(), raw, hashlib.sha256
    ).hexdigest()
    request = _FakeRequest(raw, {"X-Hub-Signature-256": f"sha256={signature}"})
    result = asyncio.run(handle_whatsapp_webhook(request=request, db=db))
    assert result == {"status": "ok", "inbound_messages": 1}
    assert contact["whatsapp_handoff_status"] == "replied"
    assert db.whatsapp_events.inserted


def test_webhook_receipt_rejects_bad_signature(monkeypatch):
    monkeypatch.setattr(settings, "DISABLE_WEBHOOK_SIGNATURE", False)
    db = _make_db([])
    raw = b'{"entry": []}'
    request = _FakeRequest(raw, {"X-Hub-Signature-256": "sha256=deadbeef"})
    with pytest.raises(HTTPException) as exc:
        asyncio.run(handle_whatsapp_webhook(request=request, db=db))
    assert exc.value.status_code == 403
