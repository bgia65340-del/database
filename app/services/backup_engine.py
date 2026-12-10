"""Encrypted Backup Engine (Section XI).

Implements the exact 11-step safe expiry & manual backup lifecycle:
1. Lock writes (for expiry backups)
2. Wait for in-flight writes to finish
3. Consistent SQLite snapshot
4. PRAGMA integrity_check verification
5. Streaming gzip + AES-256-GCM envelope encryption (persistent wrapped DEK)
6. SHA-256 checksum
7. Store in encrypted backup storage + send via Telegram (direct <42MB, or chunked + signed download URL for large files)
8. Verify restorable (decrypt -> decompress -> SQLite magic & integrity_check)
9. Save VERIFIED_RESTORABLE backup status
10. Keep source DB untouched for >= 72 hours (GRACE_RETENTION)
11. Reclaim source DB ONLY after retention expires AND verified backup exists
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import Settings
from app.core.crypto import KeyRingCipher, generate_short_id, hmac_sha256_hex
from app.core.timezone import format_vn, parse_utc, utc_after_iso, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.backup_storage import (
    BackupStorageBackend,
    stream_compress_and_encrypt,
    stream_decrypt_and_decompress,
)
from app.services.database_service import DatabaseService
from app.services.gateway_service import GatewayService
from app.services.telegram_service import TelegramService
from app.services.turso_platform import TursoPlatformService

logger = logging.getLogger("datarin.backup")
SQLITE_MAGIC = b"SQLite format 3\x00"


class BackupEngine:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        cipher: KeyRingCipher,
        storage: BackupStorageBackend,
        databases: DatabaseService,
        gateway: GatewayService,
        telegram: TelegramService,
        turso_pool: TursoPlatformService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.cipher = cipher
        self.storage = storage
        self.databases = databases
        self.gateway = gateway
        self.telegram = telegram
        self.turso_pool = turso_pool

    async def create_backup(
        self,
        *,
        user_id: str,
        db_id: str,
        trigger_type: str = "MANUAL",  # MANUAL | EXPIRY_AUTO | PRE_RESTORE
        lock_for_expiry: bool = False,
    ) -> Dict[str, Any]:
        db_res = await self.db.system_db.execute(
            "SELECT * FROM customer_databases WHERE id = ? AND user_id = ? AND status != 'DELETED' LIMIT 1",
            [db_id, user_id],
        )
        db_row = db_res.first_dict()
        if not db_row:
            raise DatarinError(ErrorCode.DATABASE_NOT_FOUND, "Không tìm thấy database cần sao lưu.", 404)

        u_res = await self.db.auth_db.execute("SELECT id, username, telegram_id FROM users WHERE id = ?", [user_id])
        user = u_res.first_dict() or {}
        tg_id = user.get("telegram_id")

        backup_id = generate_short_id("bkp")
        now = utc_now_iso()
        retention_hours = max(72, int(self.settings.backup_retention_hours))
        retention_until = utc_after_iso(hours=retention_hours)
        orig_status = db_row["status"]

        await self.db.system_db.execute(
            """
            INSERT INTO backups (
                id, user_id, db_id, db_name, trigger_type, status,
                storage_backend, telegram_chat_id, retention_until, created_at
            ) VALUES (?, ?, ?, ?, ?, 'RUNNING', 'PENDING', ?, ?, ?)
            """,
            [backup_id, user_id, db_id, db_row["name"], trigger_type, str(tg_id) if tg_id else None, retention_until, now],
        )

        tmp_sqlite: Optional[Path] = None
        tmp_enc: Optional[Path] = None
        tmp_verify: Optional[Path] = None
        chunk_paths: List[Path] = []

        try:
            # STEP 1 & 2: Lock writes & wait for in-flight writes to drain cleanly
            if lock_for_expiry:
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'BACKING_UP', updated_at = ? WHERE id = ?",
                    [utc_now_iso(), db_id],
                )
            await self.gateway.wait_inflight_writes(db_id, timeout_s=10.0)

            # STEP 3 & 4: Consistent snapshot + PRAGMA integrity_check
            tmp_sqlite = await self.databases.export_to_sqlite_tempfile(user_id, db_id)
            await self._set_backup_status(backup_id, "VERIFYING")

            # STEP 5 & 6: Streaming gzip + AES-256-GCM envelope encryption + SHA-256
            dek = self.cipher.generate_dek()
            aad = f"backup:{backup_id}:{user_id}"
            wrapped_dek = self.cipher.wrap_dek(dek, aad=aad)

            fd_enc, enc_str = tempfile.mkstemp(prefix=f"datarin_{backup_id}_", suffix=".drnbk")
            os.close(fd_enc)
            tmp_enc = Path(enc_str)

            plain_bytes, enc_bytes, sha256_val = stream_compress_and_encrypt(
                tmp_sqlite, tmp_enc, dek, aad
            )
            await self._set_backup_status(backup_id, "ENCRYPTED")

            # STEP 7: Persist to primary encrypted backup store (not relying solely on Telegram!)
            object_key = f"{user_id}/{db_id}/{backup_id}.drnbk"
            backend_name = await self.storage.put_file(object_key, tmp_enc, sha256_val)

            # Generate time-limited signed download token (valid 72h)
            dl_token = generate_short_id("bdl", nbytes=16)
            dl_hash = hmac_sha256_hex(self.settings.token_hash_secret, dl_token)
            dl_exp = utc_after_iso(hours=retention_hours)
            dl_url = f"{self.settings.public_base_url}/api/v1/databases/{db_id}/backups/{backup_id}/download"

            # Deliver to Telegram (handles both small direct upload & large chunked/link delivery)
            tg_msg_id: Optional[str] = None
            tg_file_id: Optional[str] = None
            chunk_manifest: Optional[List[Dict[str, Any]]] = None

            if tg_id:
                caption = (
                    f"🛡️ DATARIN Encrypted Backup ({trigger_type})\n"
                    f"• DB: {db_row['name']} ({db_id})\n"
                    f"• Backup ID: {backup_id}\n"
                    f"• Size: {round(plain_bytes / 1024, 1)} KB -> {round(enc_bytes / 1024, 1)} KB (AES-256-GCM)\n"
                    f"• SHA-256: {sha256_val[:24]}...\n"
                    f"• Reply tin nhắn này với lệnh: /up MA_GOI để khôi phục."
                )
                if enc_bytes <= self.settings.telegram_max_direct_upload_bytes:
                    up = await self.telegram.send_document(
                        str(tg_id),
                        tmp_enc,
                        f"{db_row['name']}_{backup_id}.drnbk",
                        caption,
                    )
                    tg_msg_id = up.get("message_id")
                    tg_file_id = up.get("file_id")
                else:
                    # Large backup > 42 MB: split into encrypted chunks & also notify signed object-store link
                    chunk_manifest = []
                    chunk_size = self.settings.backup_chunk_size_bytes
                    with tmp_enc.open("rb") as f_in:
                        idx = 0
                        while True:
                            part = f_in.read(chunk_size)
                            if not part:
                                break
                            idx += 1
                            cp = tmp_enc.with_suffix(f".part{idx:03d}")
                            cp.write_bytes(part)
                            chunk_paths.append(cp)
                            part_up = await self.telegram.send_document(
                                str(tg_id),
                                cp,
                                f"{db_row['name']}_{backup_id}.part{idx:03d}",
                                f"📦 Backup {backup_id} — Phần {idx} (SHA256 tổng: {sha256_val[:16]}...)",
                            )
                            chunk_manifest.append(
                                {
                                    "part": idx,
                                    "size": len(part),
                                    "message_id": part_up.get("message_id"),
                                    "file_id": part_up.get("file_id"),
                                }
                            )
                            if idx == 1:
                                tg_msg_id = part_up.get("message_id")
                                tg_file_id = part_up.get("file_id")
                    await self.telegram.send_message(
                        str(tg_id),
                        (
                            f"🛡️ Backup dung lượng lớn ({round(enc_bytes / (1024 * 1024), 2)} MB) đã chia {len(chunk_manifest)} phần "
                            f"và đồng bộ lên kho lưu trữ mã hóa.\n"
                            f"• Backup ID: {backup_id}\n"
                            f"• SHA-256: {sha256_val}\n"
                            f"• Tải bảo mật qua Dashboard (hiệu lực đến {format_vn(dl_exp)}): {dl_url}\n"
                            "• Reply vào phần 1 với lệnh /up MA_GOI để khôi phục."
                        ),
                    )
                    backend_name = f"{backend_name}+TELEGRAM_CHUNKED"

            await self._set_backup_status(backup_id, "DELIVERED")

            # STEP 8: Verify backup is genuinely restorable (round-trip decrypt + integrity_check)
            fd_v, verify_str = tempfile.mkstemp(prefix=f"datarin_v_{backup_id}_", suffix=".sqlite")
            os.close(fd_v)
            tmp_verify = Path(verify_str)

            unwrapped_dek = self.cipher.unwrap_dek(wrapped_dek, aad=aad)
            stream_decrypt_and_decompress(
                tmp_enc,
                tmp_verify,
                unwrapped_dek,
                aad,
                expected_sha256=sha256_val,
                max_decompressed_bytes=max(plain_bytes + 4 * 1024 * 1024, 64 * 1024 * 1024),
            )
            with tmp_verify.open("rb") as fv:
                magic = fv.read(16)
            if magic != SQLITE_MAGIC:
                raise DatarinError(ErrorCode.BACKUP_FAILED, "Xác minh khôi phục thất bại: sai header SQLite.", 500)
            vconn = sqlite3.connect(f"file:{tmp_verify.as_posix()}?mode=ro", uri=True)
            try:
                chk = vconn.execute("PRAGMA integrity_check;").fetchone()
                if not chk or chk[0] != "ok":
                    raise DatarinError(ErrorCode.BACKUP_FAILED, "Xác minh PRAGMA integrity_check thất bại.", 500)
            finally:
                vconn.close()

            # STEP 9 & 10: Persist VERIFIED_RESTORABLE + set source DB to GRACE_RETENTION (>= 72h) if expiry
            completed_at = utc_now_iso()
            await self.db.system_db.execute(
                """
                UPDATE backups
                SET status = 'VERIFIED_RESTORABLE',
                    storage_backend = ?,
                    telegram_message_id = ?,
                    telegram_file_id = ?,
                    storage_object_key = ?,
                    chunk_manifest_json = ?,
                    sha256_checksum = ?,
                    plain_size_bytes = ?,
                    encrypted_size_bytes = ?,
                    encryption_key_id = ?,
                    wrapped_dek_enc = ?,
                    restore_verified = 1,
                    download_token_hash = ?,
                    download_expires_at = ?,
                    retention_until = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                [
                    backend_name,
                    tg_msg_id,
                    tg_file_id,
                    object_key,
                    json.dumps(chunk_manifest) if chunk_manifest else None,
                    sha256_val,
                    plain_bytes,
                    enc_bytes,
                    self.cipher.primary_key_id,
                    wrapped_dek,
                    dl_hash,
                    dl_exp,
                    retention_until,
                    completed_at,
                    backup_id,
                ],
            )

            if lock_for_expiry:
                await self.db.system_db.execute(
                    """
                    UPDATE customer_databases
                    SET status = 'GRACE_RETENTION', retention_until = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    [retention_until, completed_at, db_id],
                )

            return {
                "ok": True,
                "backup_id": backup_id,
                "db_id": db_id,
                "db_name": db_row["name"],
                "status": "VERIFIED_RESTORABLE",
                "storage_backend": backend_name,
                "sha256_checksum": sha256_val,
                "plain_size_bytes": plain_bytes,
                "encrypted_size_bytes": enc_bytes,
                "restore_verified": True,
                "telegram_message_id": tg_msg_id,
                "retention_until": retention_until,
                "retention_until_vn": format_vn(retention_until),
                "completed_at": completed_at,
            }

        except Exception as exc:
            err_msg = exc.message if isinstance(exc, DatarinError) else f"Backup error: {type(exc).__name__}"
            logger.error("Backup %s failed for db=%s: %s", backup_id, db_id, err_msg)
            await self.db.system_db.execute(
                """
                UPDATE backups
                SET status = 'FAILED', retry_count = retry_count + 1, last_error = ?
                WHERE id = ?
                """,
                [err_msg[:300], backup_id],
            )
            # NEVER delete the source database when backup fails! Keep safely locked if expiry, or restore status.
            if lock_for_expiry:
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'EXPIRED_LOCKED', updated_at = ? WHERE id = ?",
                    [utc_now_iso(), db_id],
                )
            elif orig_status:
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = ?, updated_at = ? WHERE id = ?",
                    [orig_status, utc_now_iso(), db_id],
                )
            if isinstance(exc, DatarinError):
                raise
            raise DatarinError(ErrorCode.BACKUP_FAILED, "Tạo bản sao lưu thất bại. Hệ thống sẽ tự động thử lại.", 500) from exc
        finally:
            for p in [tmp_sqlite, tmp_enc, tmp_verify, *chunk_paths]:
                if p and p.exists():
                    p.unlink(missing_ok=True)

    async def _set_backup_status(self, backup_id: str, status: str) -> None:
        await self.db.system_db.execute(
            "UPDATE backups SET status = ? WHERE id = ?", [status, backup_id]
        )

    async def list_backups(self, user_id: str, db_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if db_id:
            res = await self.db.system_db.execute(
                """
                SELECT id, db_id, db_name, trigger_type, status, storage_backend,
                       sha256_checksum, plain_size_bytes, encrypted_size_bytes,
                       restore_verified, telegram_message_id, retention_until,
                       retry_count, last_error, created_at, completed_at
                FROM backups
                WHERE user_id = ? AND db_id = ?
                ORDER BY created_at DESC LIMIT 50
                """,
                [user_id, db_id],
            )
        else:
            res = await self.db.system_db.execute(
                """
                SELECT id, db_id, db_name, trigger_type, status, storage_backend,
                       sha256_checksum, plain_size_bytes, encrypted_size_bytes,
                       restore_verified, telegram_message_id, retention_until,
                       retry_count, last_error, created_at, completed_at
                FROM backups
                WHERE user_id = ?
                ORDER BY created_at DESC LIMIT 50
                """,
                [user_id],
            )
        return res.to_dicts()

    async def reclaim_eligible_expired_databases(self) -> Dict[str, int]:
        """STEP 11: Reclaim GRACE_RETENTION databases ONLY when ALL safety invariants hold:
        1. retention_until <= now (at least 72h elapsed after verified backup)
        2. At least one VERIFIED_RESTORABLE backup with restore_verified=1 exists for this DB
        3. User has NOT renewed to an ACTIVE subscription in the meantime
        """
        now_iso = utc_now_iso()
        res = await self.db.system_db.execute(
            """
            SELECT * FROM customer_databases
            WHERE status = 'GRACE_RETENTION' AND retention_until IS NOT NULL AND retention_until <= ?
            """,
            [now_iso],
        )
        candidates = res.to_dicts()
        reclaimed = 0
        skipped = 0

        for db_row in candidates:
            # Safety invariant A: verify user did not renew!
            sub_res = await self.db.billing_db.execute(
                "SELECT id FROM subscriptions WHERE user_id = ? AND status = 'ACTIVE' AND expires_at > ? LIMIT 1",
                [db_row["user_id"], now_iso],
            )
            if sub_res.rows:
                # User renewed! Reactivate DB instead of deleting!
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'ACTIVE', retention_until = NULL, updated_at = ? WHERE id = ?",
                    [now_iso, db_row["id"]],
                )
                skipped += 1
                continue

            # Safety invariant B: verify a restorable backup truly exists!
            bkp_res = await self.db.system_db.execute(
                """
                SELECT id FROM backups
                WHERE db_id = ? AND user_id = ? AND status = 'VERIFIED_RESTORABLE' AND restore_verified = 1
                LIMIT 1
                """,
                [db_row["id"], db_row["user_id"]],
            )
            if not bkp_res.rows:
                logger.warning("Refusing to reclaim DB %s: no VERIFIED_RESTORABLE backup found!", db_row["id"])
                skipped += 1
                continue

            # All invariants verified -> safe to reclaim remote/local database
            await self.turso_pool.destroy_isolated_database(db_row=db_row, released_storage_mb=36)
            await self.db.system_db.execute(
                "UPDATE customer_databases SET status = 'DELETED', storage_bytes_used = 0, deleted_at = ?, updated_at = ? WHERE id = ?",
                [now_iso, now_iso, db_row["id"]],
            )
            reclaimed += 1

        return {"checked": len(candidates), "reclaimed": reclaimed, "skipped": skipped}
