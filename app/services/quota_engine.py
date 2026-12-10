"""Atomic Quota Engine (Section VII & VIII).

Guarantees:
- Strictly distinguishes: rows_read, rows_written, rows_returned, api_requests.
- Per-user atomic lock prevents race conditions under concurrent load.
- Batches frequent counter updates in memory to avoid hammering Turso 03 on every
  single request, while flushing on threshold/interval AND on graceful shutdown so
  Render restarts do NOT lose counters.
- Enforces:
  * Read quota exhausted -> blocks READ queries
  * Write quota exhausted -> flips customer DBs to READ_ONLY_QUOTA
  * Storage quota exhausted -> flips customer DBs to STORAGE_FULL (still allowing
    reads, exports, and controlled cleanup DELETE/DROP/VACUUM)
  * Never auto-deletes customer data due to quota overage!
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Callable, Coroutine, Dict, List, Optional

from app.core.timezone import current_hour_bucket_utc, parse_utc, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode

logger = logging.getLogger("datarin.quota")


@dataclass
class EffectiveEntitlements:
    subscription_id: str
    plan_code: str
    status: str
    starts_at: str
    expires_at: str
    storage_limit_mb: int
    storage_limit_bytes: int
    rows_read_limit: int
    rows_written_limit: int
    max_databases: int
    max_tokens: int
    rate_limit_rps: int


@dataclass
class PendingDelta:
    rows_read: int = 0
    rows_written: int = 0
    rows_returned: int = 0
    api_requests: int = 0
    bytes_transferred: int = 0
    dirty_ops: int = 0
    reserved_reads: int = 0
    reserved_writes: int = 0


def warning_level(percent: float) -> str:
    """Section VIII color thresholds:
    < 70%: normal | >= 70%: yellow | >= 85%: orange | >= 95%: red | >= 100%: locked
    """
    if percent >= 100.0:
        return "locked"
    if percent >= 95.0:
        return "red"
    if percent >= 85.0:
        return "orange"
    if percent >= 70.0:
        return "yellow"
    return "normal"


class QuotaEngine:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self._user_locks: Dict[str, asyncio.Lock] = {}
        self._pending: Dict[str, PendingDelta] = {}
        self._flush_batch_threshold = 5
        self._notify_telegram: Optional[
            Callable[[str, str], Coroutine[Any, Any, bool]]
        ] = None

    def set_telegram_notifier(
        self, fn: Callable[[str, str], Coroutine[Any, Any, bool]]
    ) -> None:
        self._notify_telegram = fn

    def _lock_for(self, user_id: str) -> asyncio.Lock:
        lock = self._user_locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._user_locks[user_id] = lock
        return lock

    async def get_active_entitlements(self, user_id: str) -> Optional[EffectiveEntitlements]:
        res = await self.db.billing_db.execute(
            """
            SELECT * FROM subscriptions
            WHERE user_id = ? AND status IN ('ACTIVE', 'GRACE_BACKUP', 'EXPIRED')
            ORDER BY created_at DESC
            LIMIT 1
            """,
            [user_id],
        )
        sub = res.first_dict()
        if not sub:
            return None

        # Sum active non-expired add-ons for this subscription
        now_iso = utc_now_iso()
        addon_res = await self.db.billing_db.execute(
            """
            SELECT resource_type, COALESCE(SUM(quantity), 0) AS qty
            FROM subscription_addons
            WHERE subscription_id = ? AND status = 'ACTIVE' AND expires_at > ?
            GROUP BY resource_type
            """,
            [sub["id"], now_iso],
        )
        extra = {r[0]: int(r[1]) for r in addon_res.rows}

        storage_mb = int(sub["snapshot_storage_mb"]) + extra.get("STORAGE_MB", 0)
        rows_read = int(sub["snapshot_rows_read_limit"]) + extra.get("ROWS_READ", 0)
        rows_written = int(sub["snapshot_rows_written_limit"]) + extra.get("ROWS_WRITTEN", 0)
        max_dbs = int(sub["snapshot_max_databases"]) + extra.get("EXTRA_DB", 0)

        # Check live expiry status
        exp_dt = parse_utc(sub["expires_at"])
        live_status = sub["status"]
        if live_status == "ACTIVE" and exp_dt is not None and exp_dt <= utc_now():
            live_status = "EXPIRED"

        return EffectiveEntitlements(
            subscription_id=sub["id"],
            plan_code=sub["plan_code"],
            status=live_status,
            starts_at=sub["starts_at"],
            expires_at=sub["expires_at"],
            storage_limit_mb=storage_mb,
            storage_limit_bytes=storage_mb * 1024 * 1024,
            rows_read_limit=rows_read,
            rows_written_limit=rows_written,
            max_databases=max_dbs,
            max_tokens=int(sub["snapshot_max_tokens"]),
            rate_limit_rps=int(sub["snapshot_rate_limit_rps"]),
        )

    async def ensure_usage_row(self, user_id: str, ent: EffectiveEntitlements) -> Dict[str, Any]:
        res = await self.db.system_db.execute(
            "SELECT * FROM quota_usage WHERE user_id = ?", [user_id]
        )
        row = res.first_dict()
        now = utc_now_iso()
        if row and row["subscription_id"] == ent.subscription_id and row["cycle_start"] == ent.starts_at:
            return row

        # New subscription cycle -> initialize cleanly while keeping actual measured storage
        storage_sum_res = await self.db.system_db.execute(
            "SELECT COALESCE(SUM(storage_bytes_used), 0) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
            [user_id],
        )
        storage_bytes = int(storage_sum_res.rows[0][0]) if storage_sum_res.rows else 0
        await self.db.system_db.execute(
            """
            INSERT INTO quota_usage (
                user_id, subscription_id, cycle_start, cycle_end,
                rows_read, rows_written, rows_returned, api_requests,
                storage_bytes, bytes_transferred,
                warn_85_sent, warn_95_sent, warn_100_sent, last_synced_at
            ) VALUES (?, ?, ?, ?, 0, 0, 0, 0, ?, 0, 0, 0, 0, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                subscription_id = excluded.subscription_id,
                cycle_start = excluded.cycle_start,
                cycle_end = excluded.cycle_end,
                rows_read = 0,
                rows_written = 0,
                rows_returned = 0,
                api_requests = 0,
                storage_bytes = excluded.storage_bytes,
                bytes_transferred = 0,
                warn_85_sent = 0,
                warn_95_sent = 0,
                warn_100_sent = 0,
                last_synced_at = excluded.last_synced_at
            """,
            [user_id, ent.subscription_id, ent.starts_at, ent.expires_at, storage_bytes, now],
        )
        self._pending.pop(user_id, None)
        res2 = await self.db.system_db.execute("SELECT * FROM quota_usage WHERE user_id = ?", [user_id])
        return res2.first_dict() or {}

    async def get_usage_snapshot(self, user_id: str) -> Dict[str, Any]:
        ent = await self.get_active_entitlements(user_id)
        if not ent:
            return {
                "has_plan": False,
                "plan_code": None,
                "status": "NONE",
                "metrics": {},
            }
        row = await self.ensure_usage_row(user_id, ent)
        delta = self._pending.get(user_id, PendingDelta())
        rows_read = int(row["rows_read"]) + delta.rows_read
        rows_written = int(row["rows_written"]) + delta.rows_written
        rows_returned = int(row["rows_returned"]) + delta.rows_returned
        api_requests = int(row["api_requests"]) + delta.api_requests
        storage_bytes = int(row["storage_bytes"])

        read_pct = round(min(100.0, (rows_read / max(1, ent.rows_read_limit)) * 100.0), 2)
        write_pct = round(min(100.0, (rows_written / max(1, ent.rows_written_limit)) * 100.0), 2)
        storage_pct = round(min(100.0, (storage_bytes / max(1, ent.storage_limit_bytes)) * 100.0), 2)

        return {
            "has_plan": True,
            "subscription_id": ent.subscription_id,
            "plan_code": ent.plan_code,
            "status": ent.status,
            "starts_at": ent.starts_at,
            "expires_at": ent.expires_at,
            "rate_limit_rps": ent.rate_limit_rps,
            "max_databases": ent.max_databases,
            "max_tokens": ent.max_tokens,
            "last_synced_at": row["last_synced_at"],
            "metrics": {
                "rows_read": {
                    "used": rows_read,
                    "limit": ent.rows_read_limit,
                    "percent": read_pct,
                    "level": warning_level(read_pct),
                },
                "rows_written": {
                    "used": rows_written,
                    "limit": ent.rows_written_limit,
                    "percent": write_pct,
                    "level": warning_level(write_pct),
                },
                "storage": {
                    "used_bytes": storage_bytes,
                    "used_mb": round(storage_bytes / (1024 * 1024), 3),
                    "limit_bytes": ent.storage_limit_bytes,
                    "limit_mb": ent.storage_limit_mb,
                    "percent": storage_pct,
                    "level": warning_level(storage_pct),
                },
                "rows_returned": rows_returned,
                "api_requests": api_requests,
                "bytes_transferred": int(row["bytes_transferred"]) + delta.bytes_transferred,
            },
        }

    async def preflight_reserve(
        self,
        *,
        user_id: str,
        ent: EffectiveEntitlements,
        needs_read: bool,
        needs_write: bool,
        is_cleanup: bool = False,
        est_reads: int = 1,
        est_writes: int = 1,
    ) -> tuple[int, int]:
        """Atomic pre-flight quota check + in-flight reservation preventing TOCTOU race conditions.

        Returns (reserved_reads, reserved_writes) which MUST be reconciled via record_usage()
        or released via release_reservation() in a finally block.
        """
        res_r = max(1, est_reads) if needs_read else 0
        res_w = max(1, est_writes) if needs_write else 0

        async with self._lock_for(user_id):
            row = await self.ensure_usage_row(user_id, ent)
            delta = self._pending.setdefault(user_id, PendingDelta())
            cur_read = int(row["rows_read"]) + delta.rows_read + delta.reserved_reads
            cur_write = int(row["rows_written"]) + delta.rows_written + delta.reserved_writes
            cur_storage = int(row["storage_bytes"])

            if needs_read and cur_read + res_r > ent.rows_read_limit:
                raise DatarinError(
                    ErrorCode.READ_QUOTA_EXCEEDED,
                    "Đã đạt 100% hạn mức dòng đọc của gói. Vui lòng mua thêm dòng đọc hoặc nâng cấp gói.",
                    status_code=429,
                )

            if needs_write and not is_cleanup:
                if cur_write + res_w > ent.rows_written_limit:
                    await self._mark_user_dbs_status(user_id, "READ_ONLY_QUOTA")
                    raise DatarinError(
                        ErrorCode.WRITE_QUOTA_EXCEEDED,
                        "Đã đạt 100% hạn mức dòng ghi. Database đã chuyển sang chế độ chỉ đọc (không xóa dữ liệu).",
                        status_code=429,
                    )
                if cur_storage >= ent.storage_limit_bytes:
                    await self._mark_user_dbs_status(user_id, "STORAGE_FULL")
                    raise DatarinError(
                        ErrorCode.STORAGE_QUOTA_EXCEEDED,
                        "Đã đạt 100% dung lượng lưu trữ. Các thao tác ghi thêm bị chặn; bạn vẫn có thể xuất dữ liệu hoặc chạy DELETE/DROP/VACUUM để giải phóng dung lượng.",
                        status_code=429,
                    )

            if is_cleanup and cur_write + res_w > ent.rows_written_limit:
                # Allow controlled cleanup when storage is full, unless write quota itself is depleted while storage isn't full
                if cur_storage < ent.storage_limit_bytes:
                    raise DatarinError(
                        ErrorCode.WRITE_QUOTA_EXCEEDED,
                        "Đã đạt 100% hạn mức dòng ghi. Database đang ở chế độ chỉ đọc.",
                        status_code=429,
                    )

            # Atomically hold provisional reservation before releasing lock
            delta.reserved_reads += res_r
            delta.reserved_writes += res_w
            return res_r, res_w

    async def release_reservation(self, user_id: str, reserved_reads: int, reserved_writes: int) -> None:
        if reserved_reads <= 0 and reserved_writes <= 0:
            return
        async with self._lock_for(user_id):
            delta = self._pending.get(user_id)
            if delta:
                delta.reserved_reads = max(0, delta.reserved_reads - reserved_reads)
                delta.reserved_writes = max(0, delta.reserved_writes - reserved_writes)

    async def record_usage(
        self,
        *,
        user_id: str,
        db_id: str,
        ent: EffectiveEntitlements,
        rows_read: int,
        rows_written: int,
        rows_returned: int,
        api_requests: int = 1,
        bytes_transferred: int = 0,
        latency_ms: float = 0.0,
        measured_db_storage_bytes: Optional[int] = None,
        release_reserved_reads: int = 0,
        release_reserved_writes: int = 0,
    ) -> Dict[str, Any]:
        """Atomically reconcile reservations with actual engine metrics, flush when needed, and emit 85/95/100% alerts."""
        async with self._lock_for(user_id):
            row = await self.ensure_usage_row(user_id, ent)
            delta = self._pending.setdefault(user_id, PendingDelta())
            delta.reserved_reads = max(0, delta.reserved_reads - release_reserved_reads)
            delta.reserved_writes = max(0, delta.reserved_writes - release_reserved_writes)
            delta.rows_read += max(0, int(rows_read))
            delta.rows_written += max(0, int(rows_written))
            delta.rows_returned += max(0, int(rows_returned))
            delta.api_requests += max(0, int(api_requests))
            delta.bytes_transferred += max(0, int(bytes_transferred))
            delta.dirty_ops += 1

            total_read = int(row["rows_read"]) + delta.rows_read
            total_write = int(row["rows_written"]) + delta.rows_written

            # Update per-DB counters & storage if measured
            if measured_db_storage_bytes is not None:
                await self.db.system_db.execute(
                    """
                    UPDATE customer_databases
                    SET storage_bytes_used = ?,
                        rows_read_total = rows_read_total + ?,
                        rows_written_total = rows_written_total + ?,
                        rows_returned_total = rows_returned_total + ?,
                        requests_total = requests_total + ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    [
                        max(0, measured_db_storage_bytes),
                        max(0, rows_read),
                        max(0, rows_written),
                        max(0, rows_returned),
                        max(0, api_requests),
                        utc_now_iso(),
                        db_id,
                    ],
                )
                # Recompute user's total pooled storage across all active DBs
                sres = await self.db.system_db.execute(
                    "SELECT COALESCE(SUM(storage_bytes_used), 0) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
                    [user_id],
                )
                total_storage = int(sres.rows[0][0]) if sres.rows else 0
                await self.db.system_db.execute(
                    "UPDATE quota_usage SET storage_bytes = ?, last_synced_at = ? WHERE user_id = ?",
                    [total_storage, utc_now_iso(), user_id],
                )
            else:
                total_storage = int(row["storage_bytes"])
                await self.db.system_db.execute(
                    """
                    UPDATE customer_databases
                    SET rows_read_total = rows_read_total + ?,
                        rows_written_total = rows_written_total + ?,
                        rows_returned_total = rows_returned_total + ?,
                        requests_total = requests_total + ?
                    WHERE id = ?
                    """,
                    [max(0, rows_read), max(0, rows_written), max(0, rows_returned), max(0, api_requests), db_id],
                )

            # Record hourly activity bucket for dashboard charts
            bucket = current_hour_bucket_utc()
            await self.db.system_db.execute(
                """
                INSERT INTO quota_events (id, user_id, db_id, bucket_hour, rows_read, rows_written, rows_returned, api_requests, total_latency_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, db_id, bucket_hour) DO UPDATE SET
                    rows_read = rows_read + excluded.rows_read,
                    rows_written = rows_written + excluded.rows_written,
                    rows_returned = rows_returned + excluded.rows_returned,
                    api_requests = api_requests + excluded.api_requests,
                    total_latency_ms = total_latency_ms + excluded.total_latency_ms
                """,
                [
                    f"{user_id}:{db_id}:{bucket}",
                    user_id,
                    db_id,
                    bucket,
                    max(0, rows_read),
                    max(0, rows_written),
                    max(0, rows_returned),
                    max(0, api_requests),
                    max(0.0, float(latency_ms)),
                ],
            )

            # Compute highest utilization percentage
            read_pct = (total_read / max(1, ent.rows_read_limit)) * 100.0
            write_pct = (total_write / max(1, ent.rows_written_limit)) * 100.0
            storage_pct = (total_storage / max(1, ent.storage_limit_bytes)) * 100.0
            max_pct = max(read_pct, write_pct, storage_pct)

            # Flush immediately if hitting threshold, storage updated, or batch size reached
            should_flush = (
                delta.dirty_ops >= self._flush_batch_threshold
                or max_pct >= 85.0
                or measured_db_storage_bytes is not None
            )
            if should_flush:
                await self._flush_user_locked(user_id)

            # Enforce post-query state transitions without deleting data
            if total_write >= ent.rows_written_limit:
                await self._mark_user_dbs_status(user_id, "READ_ONLY_QUOTA")
            elif total_storage >= ent.storage_limit_bytes:
                await self._mark_user_dbs_status(user_id, "STORAGE_FULL")
            elif measured_db_storage_bytes is not None and total_storage < ent.storage_limit_bytes:
                # Re-activate DBs that were STORAGE_FULL after user freed space!
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'ACTIVE', updated_at = ? WHERE user_id = ? AND status = 'STORAGE_FULL'",
                    [utc_now_iso(), user_id],
                )

            # Trigger threshold notifications (85%, 95%, 100%)
            await self._maybe_notify_thresholds(user_id, row, max_pct, read_pct, write_pct, storage_pct)

            return {
                "rows_read_used": total_read,
                "rows_written_used": total_write,
                "storage_bytes_used": total_storage,
                "max_percent": round(min(100.0, max_pct), 2),
            }

    async def _mark_user_dbs_status(self, user_id: str, new_status: str) -> None:
        await self.db.system_db.execute(
            """
            UPDATE customer_databases
            SET status = ?, updated_at = ?
            WHERE user_id = ? AND status IN ('ACTIVE', 'STORAGE_FULL', 'READ_ONLY_QUOTA')
            """,
            [new_status, utc_now_iso(), user_id],
        )

    async def _maybe_notify_thresholds(
        self,
        user_id: str,
        row: Dict[str, Any],
        max_pct: float,
        read_pct: float,
        write_pct: float,
        storage_pct: float,
    ) -> None:
        thresholds = [
            (100.0, "warn_100_sent", "🔴 CẢNH BÁO 100% — Tài nguyên đã đạt giới hạn"),
            (95.0, "warn_95_sent", "🚨 CẢNH BÁO 95% — Sắp hết tài nguyên"),
            (85.0, "warn_85_sent", "🟠 CẢNH BÁO 85% — Tài nguyên đang ở mức cao"),
        ]
        for limit_pct, col, headline in thresholds:
            if max_pct >= limit_pct and not row.get(col):
                await self.db.system_db.execute(
                    f"UPDATE quota_usage SET {col} = 1 WHERE user_id = ?", [user_id]
                )
                row[col] = 1
                if self._notify_telegram:
                    u_res = await self.db.auth_db.execute(
                        "SELECT telegram_id FROM users WHERE id = ?", [user_id]
                    )
                    tg_id = u_res.rows[0][0] if u_res.rows else None
                    if tg_id:
                        msg = (
                            f"{headline}\n"
                            f"• Dòng đọc: {min(100, round(read_pct, 1))}%\n"
                            f"• Dòng ghi: {min(100, round(write_pct, 1))}%\n"
                            f"• Dung lượng: {min(100, round(storage_pct, 1))}%\n"
                            "Dữ liệu của bạn KHÔNG bị tự động xóa. Vui lòng mua thêm tài nguyên hoặc nâng cấp gói."
                        )
                        try:
                            await self._notify_telegram(str(tg_id), msg)
                        except Exception:
                            pass
                break

    async def _flush_user_locked(self, user_id: str) -> None:
        delta = self._pending.get(user_id)
        if not delta or delta.dirty_ops == 0:
            return
        await self.db.system_db.execute(
            """
            UPDATE quota_usage
            SET rows_read = rows_read + ?,
                rows_written = rows_written + ?,
                rows_returned = rows_returned + ?,
                api_requests = api_requests + ?,
                bytes_transferred = bytes_transferred + ?,
                last_synced_at = ?
            WHERE user_id = ?
            """,
            [
                delta.rows_read,
                delta.rows_written,
                delta.rows_returned,
                delta.api_requests,
                delta.bytes_transferred,
                utc_now_iso(),
                user_id,
            ],
        )
        delta.rows_read = 0
        delta.rows_written = 0
        delta.rows_returned = 0
        delta.api_requests = 0
        delta.bytes_transferred = 0
        delta.dirty_ops = 0
        if delta.reserved_reads == 0 and delta.reserved_writes == 0:
            self._pending.pop(user_id, None)

    async def flush_all(self) -> int:
        """Flush all pending in-memory counters to Turso 03 (called periodically & on graceful shutdown)."""
        flushed = 0
        for uid in list(self._pending.keys()):
            async with self._lock_for(uid):
                if uid in self._pending and self._pending[uid].dirty_ops > 0:
                    await self._flush_user_locked(uid)
                    flushed += 1
        return flushed

    async def restore_active_db_statuses_if_within_quota(self, user_id: str) -> None:
        """Re-enable customer DBs after user upgrades plan or buys extra add-on quota."""
        ent = await self.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            return
        snap = await self.get_usage_snapshot(user_id)
        m = snap["metrics"]
        if (
            m["rows_written"]["used"] < ent.rows_written_limit
            and m["storage"]["used_bytes"] < ent.storage_limit_bytes
        ):
            await self.db.system_db.execute(
                """
                UPDATE customer_databases
                SET status = 'ACTIVE', updated_at = ?
                WHERE user_id = ? AND status IN ('READ_ONLY_QUOTA', 'STORAGE_FULL', 'EXPIRED_LOCKED')
                """,
                [utc_now_iso(), user_id],
            )
