"""Salvage PR 4: CSRF + __Host- cookies + trusted client IP.

Adapted from draft PR #2 (S3) to current main: pre-auth Origin
allowlists, route-relevant CSRF cookie choice, sandbox test login and
WhatsApp webhook already exist here and must keep working.
"""

from types import SimpleNamespace

import pytest
from bson import ObjectId
from fastapi import Response
from fastapi.testclient import TestClient
from starlette.requests import Request

import app.main as main_module
from app.config import settings
from app.database import get_db
from app.routes import admin as admin_module
from app.routes.auth import create_jwt
from app.security import (
    clear_session_cookies,
    client_ip,
    cookie_name,
    get_cookie,
    limiter,
    set_session_cookie,
)


def _request(peer="203.0.113.9", headers=None, cookies=None):
    raw_headers = [
        (k.lower().encode(), v.encode()) for k, v in (headers or {}).items()
    ]
    if cookies:
        raw_headers.append(
            (b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode())
        )
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/auth/login",
            "headers": raw_headers,
            "client": (peer, 12345),
        }
    )


@pytest.fixture
def proxy_settings(monkeypatch):
    """Reset all client-IP settings; each test opts in explicitly."""
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "")
    monkeypatch.setattr(settings, "TRUSTED_PROXY_COUNT", 1)
    return monkeypatch


# ── Trusted client IP ─────────────────────────────────────────────────────────


def test_forged_xff_ignored_without_opt_in(proxy_settings):
    req = _request(headers={"x-forwarded-for": "1.2.3.4"})
    assert client_ip(req) == "203.0.113.9"


def test_xff_ignored_from_untrusted_peer(proxy_settings):
    proxy_settings.setattr(settings, "CLIENT_IP_HEADER", "x-forwarded-for")
    proxy_settings.setattr(settings, "TRUSTED_PROXY_IPS", "10.0.0.0/8")
    req = _request(peer="203.0.113.9", headers={"x-forwarded-for": "1.2.3.4"})
    assert client_ip(req) == "203.0.113.9"


def test_xff_right_read_from_trusted_peer(proxy_settings):
    proxy_settings.setattr(settings, "CLIENT_IP_HEADER", "x-forwarded-for")
    proxy_settings.setattr(settings, "TRUSTED_PROXY_IPS", "10.0.0.0/8")
    # Client forged the left entry; the trusted proxy appended the real one.
    req = _request(
        peer="10.0.0.5", headers={"x-forwarded-for": "1.2.3.4, 198.51.100.7"}
    )
    assert client_ip(req) == "198.51.100.7"
    # Two trusted proxies appending: read two from the right.
    proxy_settings.setattr(settings, "TRUSTED_PROXY_COUNT", 2)
    assert client_ip(req) == "1.2.3.4"


def test_xff_fewer_hops_than_trusted_count_falls_back_to_peer(proxy_settings):
    proxy_settings.setattr(settings, "CLIENT_IP_HEADER", "x-forwarded-for")
    proxy_settings.setattr(settings, "TRUSTED_PROXY_COUNT", 2)
    req = _request(peer="10.0.0.5", headers={"x-forwarded-for": "198.51.100.7"})
    assert client_ip(req) == "10.0.0.5"


def test_client_ip_header_honoured_only_from_trusted_proxy(proxy_settings):
    proxy_settings.setattr(settings, "CLIENT_IP_HEADER", "cf-connecting-ip")
    proxy_settings.setattr(settings, "TRUSTED_PROXY_IPS", "10.0.0.0/8, 2001:db8::/32")
    trusted = _request(peer="10.1.2.3", headers={"cf-connecting-ip": "198.51.100.7"})
    assert client_ip(trusted) == "198.51.100.7"
    untrusted = _request(peer="203.0.113.9", headers={"cf-connecting-ip": "198.51.100.7"})
    assert client_ip(untrusted) == "203.0.113.9"
    invalid = _request(peer="10.1.2.3", headers={"cf-connecting-ip": "not-an-ip"})
    assert client_ip(invalid) == "10.1.2.3"


def test_legacy_trust_proxy_headers_still_works_but_right_reads(proxy_settings):
    # Existing TRUST_PROXY_HEADERS=true setups keep working; the value is
    # now read from the right instead of the spoofable left-most entry.
    proxy_settings.setattr(settings, "TRUST_PROXY_HEADERS", True)
    req = _request(
        peer="10.0.0.5", headers={"x-forwarded-for": "1.2.3.4, 198.51.100.7"}
    )
    assert client_ip(req) == "198.51.100.7"


def test_client_ip_header_takes_precedence_over_legacy_flag(proxy_settings):
    proxy_settings.setattr(settings, "TRUST_PROXY_HEADERS", True)
    proxy_settings.setattr(settings, "CLIENT_IP_HEADER", "x-real-ip")
    req = _request(
        peer="10.0.0.5",
        headers={"x-forwarded-for": "1.2.3.4", "x-real-ip": "198.51.100.7"},
    )
    assert client_ip(req) == "198.51.100.7"


def test_rate_limiter_keys_on_resolved_client_ip(proxy_settings):
    assert limiter._key_func is client_ip


# ── Cookie modes ──────────────────────────────────────────────────────────────


def _set_cookie_headers(response):
    return response.headers.getlist("set-cookie")


def _cookie_header(headers, name):
    # The live cookie, not a Max-Age=0 deletion of another variant.
    for header in headers:
        if header.startswith(f"{name}=") and "Max-Age=0" not in header:
            return header
    return None


@pytest.fixture
def cookie_settings(monkeypatch):
    monkeypatch.setattr(settings, "FRONTEND_URL", "https://pinguru.me")
    monkeypatch.setattr(settings, "BASE_URL", "https://api.pinguru.me")
    return monkeypatch


def test_host_cookies_in_production_when_legacy_off(cookie_settings):
    cookie_settings.setattr(settings, "ENVIRONMENT", "production")
    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", False)
    assert cookie_name("pg_token") == "__Host-pg_token"
    response = Response()
    set_session_cookie(response, "pg_token", "tok", max_age=3600, httponly=True)
    header = _cookie_header(_set_cookie_headers(response), "__Host-pg_token")
    assert header is not None
    # __Host- prefix rules: Secure, Path=/, and no Domain attribute.
    assert "Secure" in header
    assert "Path=/" in header
    assert "Domain=" not in header
    assert "HttpOnly" in header
    # Stale legacy variants are deleted so they cannot shadow the session.
    deletions = [
        h for h in _set_cookie_headers(response) if h.startswith("pg_token=")
    ]
    assert deletions and all("Max-Age=0" in h for h in deletions)


def test_legacy_shared_cookies_when_flag_on(cookie_settings):
    cookie_settings.setattr(settings, "ENVIRONMENT", "production")
    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", True)
    assert cookie_name("pg_token") == "pg_token"
    response = Response()
    set_session_cookie(response, "pg_csrf", "csrf", max_age=3600, httponly=False)
    header = _cookie_header(_set_cookie_headers(response), "pg_csrf")
    assert header is not None and "csrf" in header
    assert "Domain=.pinguru.me" in header
    assert "Secure" in header
    assert "Path=/" in header
    assert "HttpOnly" not in header


def test_dev_cookies_are_plain_host_only(cookie_settings):
    cookie_settings.setattr(settings, "ENVIRONMENT", "development")
    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", False)
    # __Host- requires Secure, so localhost dev keeps plain names.
    assert cookie_name("pg_token") == "pg_token"
    response = Response()
    set_session_cookie(response, "pg_token", "tok", max_age=3600, httponly=True)
    header = _cookie_header(_set_cookie_headers(response), "pg_token")
    assert header is not None and "tok" in header
    assert "Secure" not in header
    assert "Domain=" not in header


def test_get_cookie_is_strict_about_mode(cookie_settings):
    cookie_settings.setattr(settings, "ENVIRONMENT", "production")
    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", False)
    legacy_only = _request(cookies={"pg_token": "legacy"})
    assert get_cookie(legacy_only, "pg_token") is None
    host = _request(cookies={"__Host-pg_token": "host", "pg_token": "legacy"})
    assert get_cookie(host, "pg_token") == "host"

    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", True)
    assert get_cookie(host, "pg_token") == "legacy"


def test_clear_session_cookies_deletes_all_variants(cookie_settings):
    cookie_settings.setattr(settings, "ENVIRONMENT", "production")
    cookie_settings.setattr(settings, "LEGACY_SHARED_COOKIES", False)
    response = Response()
    clear_session_cookies(response, "pg_token", "pg_csrf")
    headers = _set_cookie_headers(response)
    for name in ("__Host-pg_token", "pg_token", "__Host-pg_csrf", "pg_csrf"):
        assert any(
            h.startswith(f"{name}=") and "Max-Age=0" in h for h in headers
        ), name


# ── Middleware integration ────────────────────────────────────────────────────


@pytest.fixture
def client(monkeypatch):
    async def _noop():
        return None

    async def _fake_db_override():
        yield SimpleNamespace()

    monkeypatch.setattr(main_module, "connect_db", _noop)
    monkeypatch.setattr(main_module, "disconnect_db", _noop)
    monkeypatch.setattr(main_module, "allowed_user_origins", ["https://app.pinguru.me"])
    monkeypatch.setattr(
        main_module, "allowed_admin_origins", ["https://admin-pinguru.pages.dev"]
    )
    monkeypatch.setattr(
        main_module,
        "allowed_origins",
        ["https://app.pinguru.me", "https://admin-pinguru.pages.dev"],
    )
    main_module.app.dependency_overrides[get_db] = _fake_db_override
    with TestClient(main_module.app) as test_client:
        yield test_client
    main_module.app.dependency_overrides.clear()


def test_csrf_rejected_without_token_accepted_with(client):
    cookies = {"pg_token": "dummy", "pg_csrf": "csrf_value"}
    rejected = client.post("/billing/cancel-pending", cookies=cookies)
    assert rejected.status_code == 403
    assert rejected.json()["detail"] == "Invalid CSRF token"

    mismatched = client.post(
        "/billing/cancel-pending",
        cookies=cookies,
        headers={"X-CSRF-Token": "wrong"},
    )
    assert mismatched.status_code == 403

    accepted = client.post(
        "/billing/cancel-pending",
        cookies=cookies,
        headers={"X-CSRF-Token": "csrf_value"},
    )
    # Dummy session still fails auth, but CSRF middleware let it through.
    assert accepted.status_code != 403


def test_bearer_client_exempt_from_csrf_even_with_cookie(client):
    response = client.post(
        "/billing/cancel-pending",
        cookies={"pg_token": "dummy", "pg_csrf": "csrf_value"},
        headers={"Authorization": "Bearer some-api-token"},
    )
    assert response.status_code != 403


def test_webhooks_exempt_from_csrf_and_origin(client, monkeypatch):
    # Stray session cookie + foreign Origin must not block signature
    # verification on any webhook; the signature check decides.
    # CI runs with DISABLE_WEBHOOK_SIGNATURE=true, so force signature
    # verification on here to make the invalid-signature assertions
    # deterministic.
    monkeypatch.setattr(settings, "DISABLE_WEBHOOK_SIGNATURE", False)
    cookies = {"pg_token": "dummy", "pg_csrf": "csrf_value"}
    headers = {"Origin": "https://evil.example"}

    meta = client.post(
        "/webhook/instagram",
        json={"entry": []},
        cookies=cookies,
        headers={**headers, "X-Hub-Signature-256": "sha256=invalid"},
    )
    assert meta.status_code == 403
    assert meta.json()["detail"] not in {"Invalid CSRF token", "Invalid request origin"}

    razorpay = client.post(
        "/billing/razorpay-webhook",
        json={"event": "subscription.activated", "payload": {}},
        cookies=cookies,
        headers={**headers, "X-Razorpay-Signature": "invalid"},
    )
    assert razorpay.status_code == 400
    assert razorpay.json()["detail"] == "Invalid webhook signature"

    whatsapp = client.post(
        "/whatsapp/webhook",
        json={},
        cookies=cookies,
        headers={**headers, "X-Hub-Signature-256": "sha256=invalid"},
    )
    assert whatsapp.status_code == 403
    assert whatsapp.json()["detail"] not in {
        "Invalid CSRF token",
        "Invalid request origin",
    }


def test_admin_csrf_uses_admin_cookie_only(client):
    rejected = client.post(
        "/admin/alerts/some-id/resolve",
        cookies={"pg_admin_token": "dummy", "pg_admin_csrf": "admin_csrf"},
    )
    assert rejected.status_code == 403
    assert rejected.json()["detail"] == "Invalid CSRF token"

    accepted = client.post(
        "/admin/alerts/some-id/resolve",
        cookies={"pg_admin_token": "dummy", "pg_admin_csrf": "admin_csrf"},
        headers={"X-CSRF-Token": "admin_csrf"},
    )
    assert accepted.status_code != 403

    # Holding only a user session on an admin route is a plain auth
    # failure, not a CSRF failure.
    user_only = client.post(
        "/admin/alerts/some-id/resolve",
        cookies={"pg_token": "dummy", "pg_csrf": "csrf_value"},
    )
    assert user_only.status_code != 403


def test_host_cookie_mode_middleware(client, monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "LEGACY_SHARED_COOKIES", False)

    accepted = client.post(
        "/billing/cancel-pending",
        cookies={"__Host-pg_token": "dummy", "__Host-pg_csrf": "csrf_value"},
        headers={"X-CSRF-Token": "csrf_value"},
    )
    assert accepted.status_code != 403

    rejected = client.post(
        "/billing/cancel-pending",
        cookies={"__Host-pg_token": "dummy", "__Host-pg_csrf": "csrf_value"},
    )
    assert rejected.status_code == 403
    assert rejected.json()["detail"] == "Invalid CSRF token"

    # Legacy cookies are not recognised in __Host- mode: no CSRF check,
    # and auth fails as unauthenticated (one-time sign-out on flip).
    legacy = client.post(
        "/billing/cancel-pending",
        cookies={"pg_token": "dummy", "pg_csrf": "csrf_value"},
        headers={"X-CSRF-Token": "csrf_value"},
    )
    assert legacy.status_code == 401


def test_rate_limit_buckets_keyed_by_resolved_ip(client, monkeypatch):
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", "x-forwarded-for")
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "")
    monkeypatch.setattr(settings, "ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setattr(
        settings,
        "ADMIN_PASSWORD_HASH",
        "$2b$12$e80yVjJ8.VbI8hN8PuhN0.0XU6E.C1L.7lY0w/aR7s2wR1m6B8y1.",
    )
    # Wrong-email attempts are rate-limited per IP without tripping the
    # per-account admin lockout.
    payload = {"email": "wrong@example.com", "password": "wrong"}
    first_ip = {"X-Forwarded-For": "198.51.100.77"}
    responses = [
        client.post("/admin/login", json=payload, headers=first_ip) for _ in range(6)
    ]
    assert [r.status_code for r in responses[:5]] == [401] * 5
    assert responses[5].status_code == 429

    # A different resolved client IP has its own bucket.
    other = client.post(
        "/admin/login", json=payload, headers={"X-Forwarded-For": "198.51.100.78"}
    )
    assert other.status_code == 401


# ── /auth/csrf endpoint ───────────────────────────────────────────────────────


@pytest.fixture
def authed_client(monkeypatch):
    async def _noop():
        return None

    user_id = ObjectId()
    user = {
        "_id": user_id,
        "email": "user@example.com",
        "is_active": True,
        "email_verified": True,
        "session_version": 0,
        "plan": "free",
    }

    class _Users:
        async def find_one(self, query):
            return dict(user) if query.get("_id") == user_id else None

    async def _db_override():
        yield SimpleNamespace(users=_Users())

    monkeypatch.setattr(main_module, "connect_db", _noop)
    monkeypatch.setattr(main_module, "disconnect_db", _noop)
    main_module.app.dependency_overrides[get_db] = _db_override
    with TestClient(main_module.app) as test_client:
        test_client.cookies.set("pg_token", create_jwt(str(user_id), 0))
        yield test_client
    main_module.app.dependency_overrides.clear()


def test_auth_csrf_returns_existing_cookie_token(authed_client):
    authed_client.cookies.set("pg_csrf", "existing-csrf")
    response = authed_client.get("/auth/csrf")
    assert response.status_code == 200
    assert response.json() == {"csrf_token": "existing-csrf"}


def test_auth_csrf_mints_token_when_cookie_missing(authed_client):
    response = authed_client.get("/auth/csrf")
    assert response.status_code == 200
    token = response.json()["csrf_token"]
    assert token
    assert authed_client.cookies.get("pg_csrf") == token


def test_auth_csrf_requires_auth(client):
    response = client.get("/auth/csrf")
    assert response.status_code == 401


def test_admin_csrf_endpoint(client, monkeypatch):
    # Distinct resolved IP so this login does not consume the shared
    # per-IP admin-login rate-limit bucket other tests rely on.
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", "x-forwarded-for")
    monkeypatch.setattr(settings, "ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setattr(
        settings, "ADMIN_PASSWORD_HASH", admin_module.pwd_ctx.hash("AdminPass123!")
    )
    login = client.post(
        "/admin/login",
        json={"email": "admin@example.com", "password": "AdminPass123!"},
        headers={"X-Forwarded-For": "198.51.100.99"},
    )
    assert login.status_code == 200
    # Login response carries the token for the host-only-cookie world.
    assert login.json()["csrf_token"]
    assert login.json()["csrf_token"] == client.cookies.get("pg_admin_csrf")

    response = client.get("/admin/auth/csrf")
    assert response.status_code == 200
    assert response.json()["csrf_token"] == login.json()["csrf_token"]
