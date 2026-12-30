"""Salvage 3/4 from draft PR #2: /admin/alerts endpoints.

Adapted from draft #2's test_admin_alerts.py to current main's admin
auth (dependency override for get_admin_user, in-memory collections).
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

import app.main as main_module
from app.database import get_db
from app.routes.admin import get_admin_user
from tests.test_billing_completion import FakeCollection

NOW = datetime.now(timezone.utc)


def make_alert(alert_type="razorpay_cancel_failed", resolved=False, minutes_ago=0, **extra):
    return {
        "_id": ObjectId(),
        "type": alert_type,
        "resolved": resolved,
        "created_at": NOW - timedelta(minutes=minutes_ago),
        "subscription_id": "sub_old",
        **extra,
    }


@pytest.fixture
def setup():
    alerts = [
        make_alert(minutes_ago=30),
        make_alert("unmatched_subscription_activation", minutes_ago=10),
        make_alert(resolved=True, minutes_ago=5),
        make_alert("razorpay_plan_id_mismatch", minutes_ago=1),
    ]
    db = SimpleNamespace(
        admin_alerts=FakeCollection(alerts),
        admin_audit=FakeCollection(),
    )
    app = main_module.app
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_admin_user] = lambda: {"email": "admin@example.com"}
    client = TestClient(app, raise_server_exceptions=False)
    yield client, db, alerts
    app.dependency_overrides.clear()


def test_alert_endpoints_require_admin(setup):
    client, db, alerts = setup
    main_module.app.dependency_overrides.pop(get_admin_user)
    assert client.get("/admin/alerts").status_code == 401
    assert client.post(f"/admin/alerts/{alerts[0]['_id']}/resolve").status_code == 401


def test_list_alerts_paginated_newest_first(setup):
    client, db, alerts = setup
    resp = client.get("/admin/alerts", params={"page": 1, "limit": 2})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 4 and body["page"] == 1 and body["limit"] == 2
    assert [a["type"] for a in body["alerts"]] == [
        "razorpay_plan_id_mismatch", "razorpay_cancel_failed",
    ]
    assert body["alerts"][0]["id"] == str(alerts[3]["_id"])
    page2 = client.get("/admin/alerts", params={"page": 2, "limit": 2}).json()
    assert len(page2["alerts"]) == 2


def test_list_alerts_filters_by_type_and_resolved(setup):
    client, db, alerts = setup
    body = client.get("/admin/alerts", params={"type": "razorpay_cancel_failed"}).json()
    assert body["total"] == 2
    body = client.get(
        "/admin/alerts", params={"type": "razorpay_cancel_failed", "resolved": "false"}
    ).json()
    assert body["total"] == 1 and body["alerts"][0]["resolved"] is False
    body = client.get("/admin/alerts", params={"resolved": "true"}).json()
    assert body["total"] == 1


def test_list_alerts_rejects_unknown_type_and_bad_paging(setup):
    client, db, alerts = setup
    assert client.get("/admin/alerts", params={"type": "nope"}).status_code == 400
    assert client.get("/admin/alerts", params={"page": 0}).status_code == 422
    assert client.get("/admin/alerts", params={"limit": 101}).status_code == 422


def test_resolve_alert_marks_resolved_and_audits(setup):
    client, db, alerts = setup
    alert_id = str(alerts[0]["_id"])
    resp = client.post(f"/admin/alerts/{alert_id}/resolve")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"id": alert_id, "resolved": True, "already_resolved": False}
    assert alerts[0]["resolved"] is True
    assert alerts[0]["resolved_by"] == "admin@example.com"
    assert db.admin_audit.docs and "razorpay_cancel_failed" in db.admin_audit.docs[0]["action"]
    again = client.post(f"/admin/alerts/{alert_id}/resolve")
    assert again.json()["already_resolved"] is True


def test_resolve_unknown_alert_404(setup):
    client, db, alerts = setup
    assert client.post(f"/admin/alerts/{ObjectId()}/resolve").status_code == 404
    assert client.post("/admin/alerts/not-an-id/resolve").status_code == 404
