"""Monthly contact-limit accounting.

Plans sell contacts per month (Free: 500/month), so only contacts
first seen in the current calendar month count toward the limit;
existing contacts from earlier months stay DM-able and do not block
new ones after the month rolls over.

Legacy contacts without a ``first_seen_at`` timestamp count as
current-month (fail-closed): their age cannot be proven, and silently
not counting them could grant unlimited contacts to pre-timestamp
accounts. They remain fully DM-able; only new-contact creation is
gated, exactly as before this change for those rows.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def monthly_contact_query(user_id: Any, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if month_start.month == 12:
        next_month = month_start.replace(year=month_start.year + 1, month=1)
    else:
        next_month = month_start.replace(month=month_start.month + 1)
    return {
        "user_id": str(user_id),
        "$or": [
            {"first_seen_at": {"$gte": month_start, "$lt": next_month}},
            # Legacy rows with no timestamp: counted (see module doc).
            {"first_seen_at": None},
            {"first_seen_at": {"$exists": False}},
        ],
    }


async def count_contacts_this_month(db, user_id: Any, now: datetime | None = None) -> int:
    return await db.contacts.count_documents(monthly_contact_query(user_id, now))
