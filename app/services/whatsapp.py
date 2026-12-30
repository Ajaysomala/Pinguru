"""WhatsApp handoff helpers.

Two delivery paths, in order of preference:

1. WhatsApp Cloud API (Meta Graph API) — only when both
   ``WHATSAPP_ACCESS_TOKEN`` and ``WHATSAPP_PHONE_NUMBER_ID`` are configured
   AND ``WHATSAPP_SHARED_NUMBER_ACK`` is explicitly true. Those credentials
   belong to one shared business number, so without the acknowledgement
   every customer would send from that single number; the default is
   links-only until per-user numbers exist.
2. ``wa.me`` deep links — always available, no configuration needed. The
   creator taps the link and the chat opens with the message prefilled.

When the Cloud API is not configured nothing here crashes: callers fall
back to the wa.me link. Secrets are read from settings/env only and are
never hardcoded or logged.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from typing import Any

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

HTTP_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


class WhatsAppNotConfiguredError(RuntimeError):
    """Raised when a Cloud API send is attempted without configuration."""


class WhatsAppSendError(RuntimeError):
    """Raised when the WhatsApp Cloud API rejects or fails a send."""


def normalize_phone(raw: str | None, default_country_code: str = "91") -> str | None:
    """Normalize a phone number to international digits (no ``+``).

    Handles Indian formats: ``9876543210``, ``09876543210``,
    ``919876543210``, ``+91 98765 43210``. Other international numbers
    given with a country code (10-15 digits) pass through as digits.
    Returns None when the value cannot be a valid number.
    """
    if not raw:
        return None
    text = str(raw).strip()
    has_plus = text.startswith("+")
    digits = re.sub(r"\D", "", text)
    if not digits:
        return None

    if has_plus:
        # Explicit international format.
        if 10 <= len(digits) <= 15:
            return digits
        return None

    # Indian trunk prefix: 0 + 10-digit mobile.
    if len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]

    if len(digits) == 10:
        # Indian mobiles start with 6-9.
        if digits[0] not in "6789":
            return None
        return f"{default_country_code}{digits}"

    if len(digits) == 12 and digits.startswith(default_country_code):
        subscriber = digits[len(default_country_code):]
        if subscriber[0] not in "6789":
            return None
        return digits

    # Already includes some other country code.
    if 11 <= len(digits) <= 15:
        return digits
    return None


def is_valid_phone(raw: str | None) -> bool:
    return normalize_phone(raw) is not None


def build_wa_link(phone: str | None, message: str | None = None) -> str | None:
    """Build a wa.me deep link with an optional prefilled message."""
    normalized = normalize_phone(phone)
    if not normalized:
        return None
    link = f"https://wa.me/{normalized}"
    text = (message or "").strip()
    if text:
        link = f"{link}?text={urllib.parse.quote(text)}"
    return link


def shared_number_acknowledged(cfg: Any = None) -> bool:
    """True only when the operator explicitly opted into shared-number sends."""
    cfg = cfg or settings
    ack = getattr(cfg, "WHATSAPP_SHARED_NUMBER_ACK", False)
    if isinstance(ack, str):
        return ack.strip().lower() in {"1", "true", "yes", "on"}
    return bool(ack)


def cloud_api_configured(cfg: Any = None) -> bool:
    """True only with both credentials AND the shared-number acknowledgement.

    The configured phone number is a single shared business number: without
    ``WHATSAPP_SHARED_NUMBER_ACK=true`` no customer message may be sent from
    it, and callers fall back to wa.me handoff links.
    """
    cfg = cfg or settings
    token = str(getattr(cfg, "WHATSAPP_ACCESS_TOKEN", "") or "").strip()
    phone_number_id = str(getattr(cfg, "WHATSAPP_PHONE_NUMBER_ID", "") or "").strip()
    return bool(token and phone_number_id and shared_number_acknowledged(cfg))


async def send_whatsapp_message(
    to_phone: str,
    message: str,
    cfg: Any = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Send a text message via the WhatsApp Cloud API.

    Raises WhatsAppNotConfiguredError when credentials are unset (callers
    should fall back to a wa.me link) and WhatsAppSendError on API or
    network failure. Only message users who opted in by providing their
    number through lead capture — that check lives in the route layer.
    """
    cfg = cfg or settings
    if not cloud_api_configured(cfg):
        raise WhatsAppNotConfiguredError(
            "WhatsApp Cloud API sending is not enabled "
            "(credentials unset or WHATSAPP_SHARED_NUMBER_ACK not true; "
            "use the wa.me handoff link instead)"
        )

    normalized = normalize_phone(to_phone)
    if not normalized:
        raise WhatsAppSendError("Invalid WhatsApp number")

    text = (message or "").strip()
    if not text:
        raise WhatsAppSendError("Message must not be empty")

    api_version = str(getattr(cfg, "WHATSAPP_API_VERSION", "") or "v22.0").strip()
    phone_number_id = str(cfg.WHATSAPP_PHONE_NUMBER_ID).strip()
    url = f"https://graph.facebook.com/{api_version}/{phone_number_id}/messages"
    payload = {
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": normalized,
        "type": "text",
        "text": {"preview_url": True, "body": text[:4096]},
    }
    headers = {
        "Authorization": f"Bearer {str(cfg.WHATSAPP_ACCESS_TOKEN).strip()}",
        "Content-Type": "application/json",
    }

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=HTTP_TIMEOUT)
    try:
        response = await http_client.post(url, json=payload, headers=headers)
    except httpx.RequestError as exc:
        logger.warning("WhatsApp Cloud API request failed: %s", exc.__class__.__name__)
        raise WhatsAppSendError("WhatsApp Cloud API request failed") from exc
    finally:
        if owns_client:
            await http_client.aclose()

    if response.status_code >= 400:
        # Log status only — never the token or full payload.
        logger.warning("WhatsApp Cloud API send rejected: status=%s", response.status_code)
        raise WhatsAppSendError(
            f"WhatsApp Cloud API send failed with status {response.status_code}"
        )

    data: dict[str, Any] = {}
    try:
        data = response.json() or {}
    except ValueError:
        data = {}
    messages = data.get("messages") or []
    message_id = messages[0].get("id") if messages and isinstance(messages[0], dict) else None
    return {"message_id": message_id, "to": normalized, "status": "sent"}
