from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING
from app.config import settings
import logging

logger = logging.getLogger(__name__)

class Database:
    client: AsyncIOMotorClient | None = None
    db: AsyncIOMotorDatabase | None = None

db_instance = Database()

async def _safe_create_index(collection, keys, **kwargs):
    """Create an index, logging failures.

    Unique-index failures are re-raised: silently missing a unique index
    (users.email, contacts pair) lets duplicate accounts/contacts
    accumulate undetected, which is worse than failing startup loudly.
    """
    try:
        return await collection.create_index(keys, **kwargs)
    except Exception as exc:
        col_name = getattr(collection, "name", str(collection))
        logger.error("Failed to create index %s on %s: %s", keys, col_name, exc)
        if kwargs.get("unique"):
            raise
        return None


async def _create_indexes(db) -> None:
    # ── users ──────────────────────────────────────────────────────────────────
    await _safe_create_index(db.users, "email", unique=True)
    await _safe_create_index(db.users, "instagram_user_id", sparse=True)
    await _safe_create_index(db.users, "instagram_account_ids", sparse=True)
    await _safe_create_index(db.users, "razorpay_subscription_id", sparse=True)
    await _safe_create_index(db.users, "pending_razorpay_subscription_id", sparse=True)
    await _safe_create_index(db.users, [("created_at", DESCENDING)])
    await _safe_create_index(
        db.users, [("ig_connection_status", ASCENDING), ("ig_token_expires_at", ASCENDING)]
    )
    # TTL: auto-delete unverified user records when unverified_expires_at is reached
    await _safe_create_index(db.users, "unverified_expires_at", expireAfterSeconds=0)

    # ── automation_rules ───────────────────────────────────────────────────────
    await _safe_create_index(db.automation_rules, "user_id")
    await _safe_create_index(db.automation_rules, [("user_id", ASCENDING), ("is_active", ASCENDING)])
    await _safe_create_index(db.automation_rules, [("user_id", ASCENDING), ("trigger_type", ASCENDING)])

    # ── dm_logs ────────────────────────────────────────────────────────────────
    await _safe_create_index(db.dm_logs, "user_id")
    await _safe_create_index(db.dm_logs, [("user_id", ASCENDING), ("sent_at", DESCENDING)])
    await _safe_create_index(db.dm_logs, [("sent_at", DESCENDING)])
    await _safe_create_index(db.dm_logs, "status")
    # Drop legacy/conflicting sent_at index before creating distinct ASCENDING TTL index
    if hasattr(db.dm_logs, "drop_index"):
        try:
            await db.dm_logs.drop_index("sent_at_1")
        except Exception as exc:
            logger.debug("Old sent_at_1 index drop skipped or not present: %s", exc)
        try:
            await db.dm_logs.drop_index("sent_at_ttl")
        except Exception as exc:
            logger.debug("Old sent_at_ttl index drop skipped or not present: %s", exc)
    # Distinct ASCENDING TTL index: auto-delete DM log records after 90 days (7,776,000 seconds)
    await _safe_create_index(
        db.dm_logs,
        [("sent_at", ASCENDING)],
        expireAfterSeconds=7776000,
        name="sent_at_ttl_asc",
    )

    # ── contacts ───────────────────────────────────────────────────────────────
    await _safe_create_index(
        db.contacts,
        [("user_id", ASCENDING), ("ig_user_id", ASCENDING)],
        unique=True,
    )
    await _safe_create_index(db.contacts, [("user_id", ASCENDING), ("last_seen_at", DESCENDING)])
    await _safe_create_index(
        db.contacts,
        [("user_id", ASCENDING), ("tags", ASCENDING), ("last_seen_at", DESCENDING)],
    )

    # ── webhook_events (dedup store) ───────────────────────────────────────────
    # TTL: auto-delete dedup records after 48 hours — keeps collection lean
    await _safe_create_index(
        db.webhook_events,
        "received_at",
        expireAfterSeconds=172800,  # 48 hours
    )
    # Internal retry sweep: due failed Instagram events.
    await _safe_create_index(
        db.webhook_events,
        [("status", ASCENDING), ("next_retry_at", ASCENDING)],
    )

    # ── comment_dm_history (one private reply per comment) ─────────────
    await _safe_create_index(
        db.comment_dm_history,
        [("user_id", ASCENDING), ("comment_id", ASCENDING)],
        unique=True,
        name="user_comment_unique",
    )
    await _safe_create_index(
        db.comment_dm_history, [("user_id", ASCENDING), ("sent_at", DESCENDING)]
    )
    # Keep claims well past Meta's 7-day private-reply window, then expire.
    await _safe_create_index(
        db.comment_dm_history, "claimed_at", expireAfterSeconds=30 * 86400
    )

    # ── dm_retry_queue (429 / error 613 / hourly-cap retries) ──────────
    await _safe_create_index(
        db.dm_retry_queue, [("status", ASCENDING), ("next_run_at", ASCENDING)]
    )
    await _safe_create_index(
        db.dm_retry_queue, "created_at", expireAfterSeconds=14 * 86400
    )
    await _safe_create_index(db.dm_logs, "retry_job_id", sparse=True)

    # ── admin_alerts (billing money alerts; see routes/billing.py) ────
    await _safe_create_index(
        db.admin_alerts,
        [("type", ASCENDING), ("resolved", ASCENDING), ("created_at", DESCENDING)],
    )
    await _safe_create_index(db.admin_alerts, [("created_at", DESCENDING)])

    # ── data_deletion_requests ─────────────────────────────────────────────────
    await _safe_create_index(db.data_deletion_requests, "confirmation_code", unique=True)
    await _safe_create_index(db.data_deletion_requests, [("requested_at", DESCENDING)])

    # ── refund_requests ────────────────────────────────────────────────────────
    await _safe_create_index(db.refund_requests, "user_id")
    await _safe_create_index(db.refund_requests, [("created_at", DESCENDING)])

    # ── admin_audit ────────────────────────────────────────────────────────────
    await _safe_create_index(db.admin_audit, [("createdAt", DESCENDING)])

    # ── sandbox (test accounts + audit; only populated in sandbox mode) ──────
    await _safe_create_index(db.users, "is_test_account", sparse=True)
    await _safe_create_index(db.sandbox_audit, [("created_at", DESCENDING)])
    await _safe_create_index(db.sandbox_audit, [("email", ASCENDING), ("created_at", DESCENDING)])

    logger.info("✅ MongoDB indexes created")


async def connect_db():
    db_instance.client = AsyncIOMotorClient(
        settings.MONGODB_URI,
        serverSelectionTimeoutMS=5000,
        connectTimeoutMS=5000,
    )
    db_instance.db = db_instance.client[settings.DB_NAME]
    # Fail startup loudly if MongoDB is unreachable instead of booting
    # "healthy" and 500ing every request.
    await db_instance.client.admin.command("ping")
    await _create_indexes(db_instance.db)
    logger.info(f"Connected to MongoDB: {settings.DB_NAME}")

async def disconnect_db():
    if db_instance.client:
        db_instance.client.close()

def get_db():
    return db_instance.db