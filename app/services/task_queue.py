"""Durable Task Queue & External-Cron Tick Engine (Section XI, XX).

Designed specifically for Render Free resilience:
- Persists every expiry backup, retry, retention cleanup, and alert job in Turso 03 (`task_queue`).
- Survives Render sleeps and container restarts without losing pending tasks.
- Executed safely via an external authenticated cron calling `POST /api/v1/internal/scheduler/tick`
  (or triggered manually by an Admin).
"""

from __future__ import annotations

import json
import logging
import socket
from datetime import timedelta
from typing import Any, Dict, List, Optional

from app.core.crypto import generate_short_id
from app.core.timezone import format_vn, parse_utc, utc_after_iso, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.services.backup_engine import BackupEngine
from app.services.billing_service import BillingService
from app.services.quota_engine import QuotaEngine
from app.services.telegram_service import TelegramService
from app.services.turso_platform import TursoPlatformService

logger = logging.getLogger("datarin.tasks")


class TaskQueueService:
    def __init__(
        self,
        db: DatabaseManager,
        quota: QuotaEngine,
        billing: BillingService,
        backup_engine: BackupEngine,
        telegram: TelegramService,
        turso_pool: TursoPlatformService,
    ) -> None:
        self.db = db
        self.quota = quota
        self.billing = billing
        self.backup_engine = backup_engine
        self.telegram = telegram
        self.turso_pool = turso_pool
        self._worker_id = f"worker-{socket.gethostname()[:24]}"

    async def enqueue(
        self,
        *,
        task_type: str,
        idempotency_key: str,
        payload: Dict[str, Any],
        delay_seconds: int = 0,
        max_attempts: int = 5,
    ) -> Optional[str]:
        now = utc_now_iso()
        run_after = utc_after_iso(seconds=delay_seconds)
        tid = generate_short_id("tsk")
        await self.db.system_db.execute(
            """
            INSERT OR IGNORE INTO task_queue (
                id, task_type, idempotency_key, payload_json, status,
                attempts, max_attempts, run_after, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?)
            """,
            [tid, task_type, idempotency_key, json.dumps(payload), max_attempts, run_after, now, now],
        )
        return tid

    async def scan_subscription_lifecycle(self) -> Dict[str, int]:
        """Scan active subscriptions for 3-day warning, 1-day warning, and expiry backup enqueue."""
        now = utc_now()
        now_iso = utc_now_iso()
        res = await self.db.billing_db.execute(
            "SELECT * FROM subscriptions WHERE status = 'ACTIVE'"
        )
        subs = res.to_dicts()
        warned_3d = 0
        warned_1d = 0
        expired_count = 0
        backups_enqueued = 0

        for sub in subs:
            exp = parse_utc(sub["expires_at"])
            if exp is None:
                continue
            remaining = exp - now
            uid = sub["user_id"]

            u_res = await self.db.auth_db.execute(
                "SELECT telegram_id, username FROM users WHERE id = ?", [uid]
            )
            urow = u_res.first_dict() or {}
            tg_id = urow.get("telegram_id")

            # 1. Expired subscription -> mark GRACE_BACKUP, lock DBs, enqueue verified backup per DB!
            if remaining <= timedelta(0):
                await self.db.billing_db.execute(
                    "UPDATE subscriptions SET status = 'GRACE_BACKUP', expired_notified = 1, updated_at = ? WHERE id = ?",
                    [now_iso, sub["id"]],
                )
                expired_count += 1

                if tg_id:
                    await self.telegram.send_message(
                        str(tg_id),
                        (
                            f"⏰ Gói {sub['plan_code']} của bạn đã hết hạn ({format_vn(sub['expires_at'])}).\n"
                            "Hệ thống đang khóa ghi và tự động sao lưu mã hóa toàn bộ database gửi qua Telegram. "
                            "Dữ liệu gốc vẫn được giữ tối thiểu 72 giờ sau khi backup thành công."
                        ),
                    )

                dbs_res = await self.db.system_db.execute(
                    "SELECT id FROM customer_databases WHERE user_id = ? AND status NOT IN ('DELETED', 'GRACE_RETENTION')",
                    [uid],
                )
                for (db_id,) in dbs_res.rows:
                    await self.db.system_db.execute(
                        "UPDATE customer_databases SET status = 'EXPIRED_LOCKED', updated_at = ? WHERE id = ?",
                        [now_iso, db_id],
                    )
                    await self.enqueue(
                        task_type="EXPIRY_BACKUP",
                        idempotency_key=f"exp_bkp:{sub['id']}:{db_id}",
                        payload={"user_id": uid, "db_id": db_id, "subscription_id": sub["id"]},
                    )
                    backups_enqueued += 1
                continue

            # 2. <= 1 day warning
            if remaining <= timedelta(days=1) and not sub.get("warn_1d_sent"):
                await self.db.billing_db.execute(
                    "UPDATE subscriptions SET warn_1d_sent = 1, updated_at = ? WHERE id = ?",
                    [now_iso, sub["id"]],
                )
                warned_1d += 1
                if tg_id:
                    await self.telegram.send_message(
                        str(tg_id),
                        (
                            f"⚠️ Gói {sub['plan_code']} của bạn chỉ còn chưa đầy 1 ngày (hết hạn {format_vn(sub['expires_at'])}).\n"
                            "Gia hạn sớm bằng /renew để tránh gián đoạn kết nối API."
                        ),
                    )

            # 3. <= 3 days warning
            elif remaining <= timedelta(days=3) and not sub.get("warn_3d_sent"):
                await self.db.billing_db.execute(
                    "UPDATE subscriptions SET warn_3d_sent = 1, updated_at = ? WHERE id = ?",
                    [now_iso, sub["id"]],
                )
                warned_3d += 1
                if tg_id:
                    await self.telegram.send_message(
                        str(tg_id),
                        (
                            f"🔔 Nhắc nhở: Gói {sub['plan_code']} của bạn còn dưới 3 ngày "
                            f"(hết hạn {format_vn(sub['expires_at'])}). Dùng /renew để gia hạn."
                        ),
                    )

        return {
            "warned_3d": warned_3d,
            "warned_1d": warned_1d,
            "expired": expired_count,
            "backups_enqueued": backups_enqueued,
        }

    async def process_due_tasks(self, limit: int = 10) -> Dict[str, int]:
        """Claim and execute due tasks with crash-recovery timeout and exponential backoff retries."""
        now_iso = utc_now_iso()
        stale_lock = utc_after_iso(minutes=-10)

        # Recover stale RUNNING tasks left behind by a sudden Render restart
        await self.db.system_db.execute(
            """
            UPDATE task_queue
            SET status = 'PENDING', locked_by = NULL, locked_at = NULL, updated_at = ?
            WHERE status = 'RUNNING' AND locked_at IS NOT NULL AND locked_at <= ?
            """,
            [now_iso, stale_lock],
        )

        res = await self.db.system_db.execute(
            """
            SELECT * FROM task_queue
            WHERE status IN ('PENDING', 'FAILED') AND run_after <= ? AND attempts < max_attempts
            ORDER BY run_after ASC
            LIMIT ?
            """,
            [now_iso, max(1, min(25, limit))],
        )
        tasks = res.to_dicts()
        completed = 0
        failed = 0

        for task in tasks:
            tid = task["id"]
            await self.db.system_db.execute(
                """
                UPDATE task_queue
                SET status = 'RUNNING', attempts = attempts + 1,
                    locked_by = ?, locked_at = ?, updated_at = ?
                WHERE id = ?
                """,
                [self._worker_id, now_iso, now_iso, tid],
            )
            payload = json.loads(task["payload_json"] or "{}")
            try:
                if task["task_type"] == "EXPIRY_BACKUP":
                    await self.backup_engine.create_backup(
                        user_id=payload["user_id"],
                        db_id=payload["db_id"],
                        trigger_type="EXPIRY_AUTO",
                        lock_for_expiry=True,
                    )
                elif task["task_type"] == "MANUAL_BACKUP":
                    await self.backup_engine.create_backup(
                        user_id=payload["user_id"],
                        db_id=payload["db_id"],
                        trigger_type="MANUAL",
                        lock_for_expiry=False,
                    )
                else:
                    logger.warning("Unknown task_type=%s", task["task_type"])

                await self.db.system_db.execute(
                    "UPDATE task_queue SET status = 'COMPLETED', locked_by = NULL, last_error = NULL, updated_at = ? WHERE id = ?",
                    [utc_now_iso(), tid],
                )
                completed += 1
            except Exception as exc:
                attempts_now = int(task["attempts"]) + 1
                next_status = "DEAD" if attempts_now >= int(task["max_attempts"]) else "FAILED"
                backoff_s = min(3600, 30 * (2 ** min(attempts_now, 6)))
                await self.db.system_db.execute(
                    """
                    UPDATE task_queue
                    SET status = ?, locked_by = NULL, run_after = ?, last_error = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    [
                        next_status,
                        utc_after_iso(seconds=backoff_s),
                        str(exc)[:300],
                        utc_now_iso(),
                        tid,
                    ],
                )
                failed += 1

        return {"processed": len(tasks), "completed": completed, "failed": failed}

    async def run_scheduler_tick(self, *, include_health_checks: bool = False) -> Dict[str, Any]:
        """Single idempotent tick invoked by external cron or admin panel."""
        flushed_quotas = await self.quota.flush_all()
        lifecycle = await self.scan_subscription_lifecycle()
        queue_res = await self.process_due_tasks(limit=10)
        reclaim_res = await self.backup_engine.reclaim_eligible_expired_databases()
        bank_res = await self.billing.poll_bank_api_for_pending_orders()

        health_checked = 0
        if include_health_checks:
            sources = await self.turso_pool.list_sources_public()
            for s in sources:
                if s["status"] in ("ACTIVE", "FULL", "DRAINING"):
                    await self.turso_pool.health_check_source(s["id"])
                    health_checked += 1

        return {
            "ok": True,
            "timestamp_utc": utc_now_iso(),
            "flushed_quota_users": flushed_quotas,
            "lifecycle": lifecycle,
            "task_queue": queue_res,
            "retention_reclaim": reclaim_res,
            "bank_poll": bank_res,
            "sources_health_checked": health_checked,
        }
