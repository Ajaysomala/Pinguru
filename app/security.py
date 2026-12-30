"""Trusted client-IP resolution, rate limiting, and session cookies.

Salvaged from draft PR #2 (S3) and adapted to current main:

- Client IP: proxy headers are honoured only when the operator opts in
  (``CLIENT_IP_HEADER``, or the legacy ``TRUST_PROXY_HEADERS=true`` which
  is treated as ``CLIENT_IP_HEADER=x-forwarded-for``). When
  ``TRUSTED_PROXY_IPS`` is set, the direct peer must be inside one of
  those CIDRs or the header is ignored. ``X-Forwarded-For`` is read
  from the RIGHT (``TRUSTED_PROXY_COUNT`` hops), never the
  client-controlled left side. See docs/CSRF_TRUSTED_IP_ROLLOUT.md.
- Cookies: in production/staging the session + CSRF cookies are
  ``__Host-`` prefixed, host-only (no ``Domain``), ``Secure``,
  ``Path=/`` — so a sibling subdomain cannot toss/overwrite them.
  ``LEGACY_SHARED_COOKIES=true`` (the safe default during rollout)
  restores the old shared parent-domain cookies until the frontend
  that sends ``X-CSRF-Token`` is live everywhere; then set it false.
- Rate limiting keys on the resolved client IP and can use a shared
  store (``RATE_LIMIT_STORAGE_URI``) instead of per-process memory.
"""

import ipaddress
import logging
import re
import secrets
from urllib.parse import urlparse

from fastapi import Request, Response
from slowapi import Limiter

from app.config import settings

logger = logging.getLogger(__name__)


# ── Client IP ─────────────────────────────────────────────────────────────────


def _trusted_proxy_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for raw in (getattr(settings, "TRUSTED_PROXY_IPS", "") or "").split(","):
        value = raw.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid TRUSTED_PROXY_IPS entry: %s", value)
    return networks


def _peer_is_trusted_proxy(peer: str) -> bool:
    networks = _trusted_proxy_networks()
    if not networks:
        # No allowlist configured: the header is trusted only because the
        # operator explicitly opted in via CLIENT_IP_HEADER (or the legacy
        # TRUST_PROXY_HEADERS). That opt-in asserts the proxy overwrites /
        # appends the header itself and clients cannot reach the app
        # directly with a forged one. Set TRUSTED_PROXY_IPS to enforce a
        # peer allowlist as well.
        return True
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(peer_ip in network for network in networks)


def _valid_ip(value: str) -> str | None:
    value = (value or "").strip().strip('"')
    if not value:
        return None
    # Some proxies emit "ip:port" (IPv4) or "[ipv6]:port".
    if value.startswith("[") and "]" in value:
        value = value[1 : value.index("]")]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if value.count(":") == 1:
        host, _, port = value.rpartition(":")
        if port.isdigit():
            try:
                return str(ipaddress.ip_address(host))
            except ValueError:
                return None
    return None


def _configured_client_ip_header() -> str:
    header = (getattr(settings, "CLIENT_IP_HEADER", "") or "").strip().lower()
    if header:
        return header
    if getattr(settings, "TRUST_PROXY_HEADERS", False):
        # Backward compatibility: the old boolean meant "trust
        # X-Forwarded-For". It now goes through the same right-read /
        # trusted-peer machinery instead of taking the spoofable
        # left-most entry. Migrate to CLIENT_IP_HEADER when convenient.
        return "x-forwarded-for"
    return ""


def client_ip(request: Request) -> str:
    """Return the real client IP for rate limits and login lockouts.

    Proxy headers are honoured only when configured (see module
    docstring) and, when TRUSTED_PROXY_IPS is set, only from a trusted
    peer. For X-Forwarded-For we count TRUSTED_PROXY_COUNT entries from
    the right — the entries appended by our own proxies — never the
    client-controlled left side. Anything malformed falls back to the
    direct peer address (fail safe: shared bucket, not spoofable).
    """
    peer = request.client.host if request.client else "127.0.0.1"
    header = _configured_client_ip_header()
    if not header or not _peer_is_trusted_proxy(peer):
        return peer

    raw = request.headers.get(header)
    if not raw:
        return peer

    if header == "x-forwarded-for":
        hops = [part.strip() for part in raw.split(",") if part.strip()]
        try:
            count = int(getattr(settings, "TRUSTED_PROXY_COUNT", 1) or 1)
        except (TypeError, ValueError):
            count = 1
        count = max(1, count)
        if len(hops) < count:
            return peer
        return _valid_ip(hops[-count]) or peer

    # Single-value headers set by the proxy itself
    # (cf-connecting-ip, x-real-ip, ...). Take the first value only.
    return _valid_ip(raw.split(",")[0]) or peer


def _rate_limit_storage_uri() -> str:
    uri = (getattr(settings, "RATE_LIMIT_STORAGE_URI", "") or "").strip()
    if not uri:
        return "memory://"
    if not re.match(r"^(memory|redis|rediss|mongodb|memcached)://", uri):
        logger.warning(
            "RATE_LIMIT_STORAGE_URI has an unsupported scheme; "
            "falling back to memory:// (per-process limits)"
        )
        return "memory://"
    return uri


# The limiter is built once at import: changing RATE_LIMIT_STORAGE_URI
# requires a restart/redeploy. Client-IP settings are read per-request.
limiter = Limiter(
    key_func=client_ip,
    default_limits=[],
    storage_uri=_rate_limit_storage_uri(),
    in_memory_fallback_enabled=True,
)


# ── Cookies ───────────────────────────────────────────────────────────────────

# Environments served over HTTPS where Secure cookies work. Staging is
# included (current main already sets Secure + shared-domain cookies
# there); development/test stay plain so http://localhost works.
SECURE_COOKIE_ENVIRONMENTS = {"production", "staging"}


def _environment() -> str:
    return str(getattr(settings, "ENVIRONMENT", "production") or "production").strip().lower()


def secure_cookies() -> bool:
    return _environment() in SECURE_COOKIE_ENVIRONMENTS


def use_host_cookies() -> bool:
    """True when __Host- host-only cookies are in force.

    __Host- requires Secure + Path=/ + no Domain, so it only applies in
    production/staging, and only once LEGACY_SHARED_COOKIES is turned
    off after the coordinated frontend is live everywhere.
    """
    return secure_cookies() and not bool(getattr(settings, "LEGACY_SHARED_COOKIES", True))


def cookie_name(base: str) -> str:
    """Map a logical cookie name (pg_token, pg_csrf, ...) to its wire name."""
    return f"__Host-{base}" if use_host_cookies() else base


def legacy_shared_cookie_domain() -> str | None:
    """Parent domain (e.g. .pinguru.me) used by the old shared scheme."""
    if not secure_cookies():
        return None
    host = (urlparse((settings.FRONTEND_URL or "").strip()).hostname or "").strip().lower()
    if not host or host in {"localhost", "127.0.0.1"}:
        return None
    host_parts = host.split(".")
    if len(host_parts) < 2:
        return None
    return f".{'.'.join(host_parts[-2:])}"


def _cleanup_domains() -> list[str | None]:
    domains: set[str] = set()
    shared = legacy_shared_cookie_domain()
    if shared:
        domains.add(shared)
        domains.add(shared.lstrip("."))
    for source in (settings.FRONTEND_URL, settings.BASE_URL):
        host = (urlparse(source or "").hostname or "").strip().lower()
        if not host or host in {"localhost", "127.0.0.1"}:
            continue
        domains.add(host)
        if host.startswith("www."):
            domains.add(host[4:])
    return [None, *sorted(domains)]


def _delete_cookie_variants(response: Response, base: str, *, keep_current: bool) -> None:
    """Delete every variant of ``base`` except (optionally) the current one.

    Browsers key cookies by (name, domain, path), so the __Host-,
    host-only plain, and shared-domain plain cookies are three distinct
    cookies. Deleting the non-current variants on login/logout stops a
    stale (or subdomain-tossed) legacy cookie from shadowing the real
    session after the LEGACY_SHARED_COOKIES flip.
    """
    current = cookie_name(base)
    if secure_cookies() and not (keep_current and current == f"__Host-{base}"):
        response.delete_cookie(key=f"__Host-{base}", path="/", secure=True, samesite="lax")
    for domain in _cleanup_domains():
        is_current = (
            keep_current
            and current == base
            and domain == (legacy_shared_cookie_domain() if secure_cookies() else None)
        )
        if is_current:
            continue
        response.delete_cookie(
            key=base,
            path="/",
            domain=domain,
            secure=secure_cookies(),
            samesite="lax",
        )


def set_session_cookie(
    response: Response, base: str, value: str, max_age: int, httponly: bool
) -> None:
    """Set a session/CSRF cookie in the currently configured mode."""
    _delete_cookie_variants(response, base, keep_current=True)
    response.set_cookie(
        key=cookie_name(base),
        value=value,
        httponly=httponly,
        secure=secure_cookies(),
        samesite="lax",
        max_age=max_age,
        path="/",
        # __Host- forbids Domain; legacy mode shares across subdomains;
        # dev/test is host-only plain (localhost).
        domain=legacy_shared_cookie_domain()
        if (secure_cookies() and not use_host_cookies())
        else None,
    )


def clear_session_cookies(response: Response, *bases: str) -> None:
    """Delete current and legacy variants of the given cookies."""
    for base in bases:
        _delete_cookie_variants(response, base, keep_current=False)


def get_cookie(request: Request, base: str) -> str | None:
    """Read a cookie in the current mode only.

    Deliberately no fallback to the other mode's name: accepting the
    legacy shared-domain cookie while __Host- is in force would defeat
    the prefix's anti-tossing guarantee. Flipping
    LEGACY_SHARED_COOKIES therefore signs everyone out once (they log
    back in and get cookies in the new mode).
    """
    return request.cookies.get(cookie_name(base))


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)
