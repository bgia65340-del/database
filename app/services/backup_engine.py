"""Telegram-Native Encrypted Chunked Backup Engine (DATARIN V1.1 NO-R2).

Zero Cloudflare R2 / S3 dependencies. Zero permanent Render disk storage.
Implements the complete verified backup lifecycle:
1. Require linked Telegram account (transport channel)
2. Lock writes (for expiry) & drain in-flight writes
3. Create consistent ephemeral SQLite snapshot + PRAGMA integrity_check
4. Stream-compress (gzip) + stream-encrypt (AES-256-GCM, per-backup wrapped DEK)
   + split into <= 15 MB parts (safely under Telegram Bot API's 20 MB getFile download limit)
5. Upload each part to Telegram (with retry & 429 backoff), persist part metadata
   (telegram_file_id, telegram_message_id, part_index, chunk_sha256, backup_id) in Turso 03
   `backup_chunks`, and immediately delete the temp part file
6. Build & upload a signed JSON Manifest file to Telegram + save manifest metadata in Turso 03
7. MANDATORY end-to-end re-download & restore verification:
   re-download manifest + every chunk from Telegram, verify checksums & HMAC signature,
   stream-decrypt & gunzip into ephemeral staging SQLite file, verify PRAGMA integrity_check == 'ok'
8. Only after BOTH download_verified=1 AND restore_verified=1 mark VERIFIED_RESTORABLE
   and set source DB to GRACE_RETENTION (>= 72 hours)
9. Reclaim expired source DB ONLY after >= 72 hours AND verified downloadable + restorable backup exists
10. Stream encrypted backup & manifest directly from Telegram chunks to user device on demand
    (zero persistent disk storage on Render)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional

from app.config import Settings
from app.core.crypto import KeyRingCipher, generate_short_id, hmac_sha256_hex
from app.core.timezone import format_vn, utc_after_iso, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.backup_storage import (
    HARD_MAX_PART_BYTES,
    build_signed_manifest,
    stream_compress_and_encrypt_to_parts,
    stream_decrypt_and_decompress_from_chunks,
    verify_signed_manifest,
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
        databases: DatabaseService,
        gateway: GatewayService,
        telegram: TelegramService,
        turso_pool: TursoPlatformService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.cipher = cipher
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
        if not tg_id:
            raise DatarinError(
                ErrorCode.TELEGRAM_LINK_REQUIRED,
                "Cần liên kết tài khoản Telegram để vận chuyển và lưu giữ bản sao lưu mã hóa.",
                status_code=400,
            )

        backup_id = generate_short_id("bkp")
        now = utc_now_iso()
        retention_hours = max(72, int(self.settings.backup_retention_hours))
        retention_until = utc_after_iso(hours=retention_hours)
        orig_status = db_row["status"]
        max_part_bytes = min(int(self.settings.backup_chunk_size_bytes), HARD_MAX_PART_BYTES)

        await self.db.system_db.execute(
            """
            INSERT INTO backups (
                id, user_id, db_id, db_name, trigger_type, status,
                storage_backend, telegram_chat_id, retention_until,
                total_parts, download_verified, restore_verified, created_at
            ) VALUES (?, ?, ?, ?, ?, 'RUNNING', 'TELEGRAM_CHUNKED_MANIFEST', ?, ?, 0, 0, 0, ?)
            """,
            [backup_id, user_id, db_id, db_row["name"], trigger_type, str(tg_id), retention_until, now],
        )

        tmp_sqlite: Optional[Path] = None
        tmp_manifest: Optional[Path] = None
        tmp_verify_sqlite: Optional[Path] = None

        try:
            # STEP 1 & 2: Lock writes (if expiry) & drain active writes
            if lock_for_expiry:
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'BACKING_UP', updated_at = ? WHERE id = ?",
                    [utc_now_iso(), db_id],
                )
            await self.gateway.wait_inflight_writes(db_id, timeout_s=10.0)

            # STEP 3 & 4: Consistent SQLite snapshot + PRAGMA integrity_check
            tmp_sqlite = await self.databases.export_to_sqlite_tempfile(user_id, db_id)
            await self._set_backup_status(backup_id, "VERIFYING")

            # STEP 5 & 6: Stream gzip + AES-256-GCM + split <= 15 MB parts + upload each part to Telegram
            dek = self.cipher.generate_dek()
            aad = f"backup:{backup_id}:{user_id}"
            wrapped_dek = self.cipher.wrap_dek(dek, aad=aad)

            uploaded_parts: List[Dict[str, Any]] = []

            async def _upload_one_part(part_idx: int, part_path: Path, part_size: int, part_sha256: str) -> None:
                filename = f"{db_row['name']}_{backup_id}.part{part_idx:04d}.drnbk"
                caption = (
                    f"[DATARIN Backup Part #{part_idx}]\n"
                    f"Backup ID: {backup_id} | DB: {db_row['name']}\n"
                    f"Size: {round(part_size / (1024 * 1024), 2)} MB | SHA-256: {part_sha256[:16]}...\n"
                    "Giữ tin nhắn này — chỉ cần reply vào tệp Manifest cuối cùng với lệnh /up CODE_GOI để khôi phục."
                )
                up = await self.telegram.send_document(str(tg_id), part_path, filename, caption)
                part_rec = {
                    "part_index": part_idx,
                    "size_bytes": part_size,
                    "sha256": part_sha256,
                    "telegram_message_id": up["message_id"],
                    "telegram_file_id": up["file_id"],
                }
                uploaded_parts.append(part_rec)
                # Persist each uploaded chunk immediately into Turso 03 (resilient to mid-run restarts)
                await self.db.system_db.execute(
                    """
                    INSERT INTO backup_chunks (
                        id, backup_id, part_index, total_parts, chunk_size_bytes,
                        chunk_sha256, telegram_chat_id, telegram_message_id, telegram_file_id, uploaded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        generate_short_id("chk"),
                        backup_id,
                        part_idx,
                        part_idx,  # updated to final total_parts once stream ends
                        part_size,
                        part_sha256,
                        str(tg_id),
                        up["message_id"],
                        up["file_id"],
                        utc_now_iso(),
                    ],
                )

            plain_bytes, enc_bytes, total_sha256, _ = await stream_compress_and_encrypt_to_parts(
                src_sqlite_path=tmp_sqlite,
                dek=dek,
                aad_str=aad,
                max_part_bytes=max_part_bytes,
                on_part_ready=_upload_one_part,
                temp_prefix=f"datarin_{backup_id}",
            )
            # Free source snapshot temp file early to keep Render ephemeral disk usage minimal!
            if tmp_sqlite:
                for suf in ("", "-wal", "-shm", "-journal"):
                    Path(f"{tmp_sqlite}{suf}").unlink(missing_ok=True)
                tmp_sqlite = None

            total_parts = len(uploaded_parts)
            if total_parts < 1:
                raise DatarinError(ErrorCode.BACKUP_FAILED, "Không tạo được phần dữ liệu backup nào.", 500)

            await self.db.system_db.execute(
                "UPDATE backup_chunks SET total_parts = ? WHERE backup_id = ?",
                [total_parts, backup_id],
            )
            await self._set_backup_status(backup_id, "ENCRYPTED")

            # STEP 7: Build & upload signed JSON Manifest file to Telegram
            owner_hash = hmac_sha256_hex(self.settings.token_hash_secret, user_id)
            manifest_obj, manifest_bytes, manifest_sha256 = build_signed_manifest(
                signing_secret=self.settings.token_hash_secret,
                backup_id=backup_id,
                db_id=db_id,
                db_name=db_row["name"],
                user_id_hash=owner_hash,
                created_at_utc=now,
                plain_size_bytes=plain_bytes,
                encrypted_size_bytes=enc_bytes,
                total_sha256=total_sha256,
                max_part_bytes=max_part_bytes,
                parts=uploaded_parts,
            )

            fd_m, m_str = tempfile.mkstemp(prefix=f"datarin_{backup_id}_", suffix=".manifest.json")
            os.close(fd_m)
            tmp_manifest = Path(m_str)
            tmp_manifest.write_bytes(manifest_bytes)

            manifest_caption = (
                f"[DATARIN BACKUP MANIFEST — {trigger_type}]\n"
                f"• DB: {db_row['name']} ({db_id})\n"
                f"• Backup ID: {backup_id}\n"
                f"• Tổng số phần (<=15 MB/phần): {total_parts}\n"
                f"• Dung lượng gốc -> mã hóa: {round(plain_bytes / (1024 * 1024), 2)} MB -> {round(enc_bytes / (1024 * 1024), 2)} MB\n"
                f"• SHA-256 tổng: {total_sha256[:24]}...\n"
                f"• Khôi phục tự động: Reply trực tiếp vào file MANIFEST này với lệnh: /up CODE_GOI\n"
                "Lưu ý: Telegram KHÔNG phải kho lưu trữ có độ bền được đảm bảo. Hãy tải thêm bản sao về thiết bị cá nhân tại Dashboard."
            )
            manifest_up = await self.telegram.send_document(
                str(tg_id),
                tmp_manifest,
                f"{db_row['name']}_{backup_id}.manifest.json",
                manifest_caption,
            )
            tmp_manifest.unlink(missing_ok=True)
            tmp_manifest = None

            await self._set_backup_status(backup_id, "DELIVERED")

            # STEP 8: MANDATORY Re-download + Decrypt + SQLite Integrity Verification directly from Telegram!
            # We NEVER mark VERIFIED_RESTORABLE or allow source DB deletion unless ALL parts + manifest
            # can actually be downloaded back from Telegram and decrypted into a valid SQLite DB!
            dl_manifest_bytes = await self.telegram.download_file_bytes(
                manifest_up["file_id"], max_bytes=2 * 1024 * 1024
            )
            verified_manifest = verify_signed_manifest(
                dl_manifest_bytes,
                signing_secret=self.settings.token_hash_secret,
                expected_backup_id=backup_id,
                expected_manifest_sha256=manifest_sha256,
            )

            fd_v, v_str = tempfile.mkstemp(prefix=f"datarin_v_{backup_id}_", suffix=".sqlite")
            os.close(fd_v)
            tmp_verify_sqlite = Path(v_str)

            unwrapped_dek = self.cipher.unwrap_dek(wrapped_dek, aad=aad)
            await stream_decrypt_and_decompress_from_chunks(
                chunk_stream=self._iter_verified_telegram_parts(verified_manifest["parts"]),
                dst_sqlite_path=tmp_verify_sqlite,
                dek=unwrapped_dek,
                aad_str=aad,
                expected_total_sha256=total_sha256,
                max_decompressed_bytes=max(plain_bytes + 8 * 1024 * 1024, 64 * 1024 * 1024),
            )

            with tmp_verify_sqlite.open("rb") as fv:
                magic = fv.read(16)
            if magic != SQLITE_MAGIC:
                raise DatarinError(ErrorCode.BACKUP_FAILED, "Xác minh khôi phục thất bại: sai header SQLite.", 500)
            vconn = sqlite3.connect(f"file:{tmp_verify_sqlite.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                chk = vconn.execute("PRAGMA integrity_check;").fetchone()
                if not chk or chk[0] != "ok":
                    raise DatarinError(ErrorCode.BACKUP_FAILED, "Xác minh PRAGMA integrity_check thất bại.", 500)
            finally:
                vconn.close()

            # STEP 9 & 10: Persist VERIFIED_RESTORABLE + download_verified=1 + restore_verified=1 + >=72h retention
            completed_at = utc_now_iso()
            await self.db.system_db.execute(
                """
                UPDATE backups
                SET status = 'VERIFIED_RESTORABLE',
                    storage_backend = 'TELEGRAM_CHUNKED_MANIFEST',
                    telegram_message_id = ?,
                    telegram_file_id = ?,
                    manifest_message_id = ?,
                    manifest_file_id = ?,
                    manifest_sha256 = ?,
                    total_parts = ?,
                    chunk_manifest_json = ?,
                    sha256_checksum = ?,
                    plain_size_bytes = ?,
                    encrypted_size_bytes = ?,
                    encryption_key_id = ?,
                    wrapped_dek_enc = ?,
                    download_verified = 1,
                    restore_verified = 1,
                    retention_until = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                [
                    manifest_up["message_id"],
                    manifest_up["file_id"],
                    manifest_up["message_id"],
                    manifest_up["file_id"],
                    manifest_sha256,
                    total_parts,
                    json.dumps(uploaded_parts),
                    total_sha256,
                    plain_bytes,
                    enc_bytes,
                    self.cipher.primary_key_id,
                    wrapped_dek,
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
                "storage_backend": "TELEGRAM_CHUNKED_MANIFEST",
                "total_parts": total_parts,
                "max_part_bytes": max_part_bytes,
                "sha256_checksum": total_sha256,
                "manifest_sha256": manifest_sha256,
                "manifest_message_id": manifest_up["message_id"],
                "manifest_file_id": manifest_up["file_id"],
                "plain_size_bytes": plain_bytes,
                "encrypted_size_bytes": enc_bytes,
                "download_verified": True,
                "restore_verified": True,
                "telegram_message_id": manifest_up["message_id"],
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
            # NEVER delete source database when backup or verification fails!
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
            for p in (tmp_sqlite, tmp_manifest, tmp_verify_sqlite):
                if p:
                    for suf in ("", "-wal", "-shm", "-journal"):
                        Path(f"{p}{suf}").unlink(missing_ok=True)

    async def _iter_verified_telegram_parts(self, parts: List[Dict[str, Any]]) -> AsyncIterator[bytes]:
        """Stream parts 1..N sequentially from Telegram, verifying each chunk's SHA-256 on the fly."""
        ordered = sorted(parts, key=lambda x: int(x["part_index"]))
        for part in ordered:
            part_hasher = hashlib.sha256()
            part_bytes = 0
            async for blk in self.telegram.iter_download_file(
                part["telegram_file_id"],
                max_bytes=self.settings.telegram_bot_api_download_cap_bytes,
            ):
                part_hasher.update(blk)
                part_bytes += len(blk)
                yield blk
            expected_sha = str(part.get("sha256") or part.get("chunk_sha256") or "").lower()
            if expected_sha and part_hasher.hexdigest().lower() != expected_sha:
                raise DatarinError(
                    ErrorCode.RESTORE_FAILED,
                    f"Kiểm tra SHA-256 phần #{part['part_index']} thất bại (tệp trên Telegram bị hỏng hoặc thay đổi).",
                    status_code=400,
                )
            expected_sz = int(part.get("size_bytes") or part.get("chunk_size_bytes") or 0)
            if expected_sz and part_bytes != expected_sz:
                raise DatarinError(
                    ErrorCode.RESTORE_FAILED,
                    f"Kích thước phần #{part['part_index']} tải từ Telegram không khớp.",
                    status_code=400,
                )

    async def get_backup_chunks(self, backup_id: str) -> List[Dict[str, Any]]:
        res = await self.db.system_db.execute(
            """
            SELECT part_index, total_parts, chunk_size_bytes AS size_bytes,
                   chunk_sha256 AS sha256, telegram_chat_id, telegram_message_id, telegram_file_id, uploaded_at
            FROM backup_chunks
            WHERE backup_id = ?
            ORDER BY part_index ASC
            """,
            [backup_id],
        )
        return res.to_dicts()

    async def stream_encrypted_backup_to_user(self, user_id: str, db_id: str, backup_id: str) -> tuple[Dict[str, Any], AsyncIterator[bytes]]:
        """Stream the full encrypted .drnbk archive straight from Telegram parts to the user's device.

        Zero persistent Render disk storage, minimal RAM!
        """
        b_res = await self.db.system_db.execute(
            "SELECT * FROM backups WHERE id = ? AND db_id = ? LIMIT 1", [backup_id, db_id]
        )
        bkp = b_res.first_dict()
        if not bkp or bkp["user_id"] != user_id:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy bản backup hoặc không có quyền tải.", 404)
        chunks = await self.get_backup_chunks(backup_id)
        if not chunks:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Bản backup không có danh sách phần hợp lệ trên Turso.", 404)
        return bkp, self._iter_verified_telegram_parts(chunks)

    async def download_manifest_for_user(self, user_id: str, db_id: str, backup_id: str) -> tuple[Dict[str, Any], bytes]:
        b_res = await self.db.system_db.execute(
            "SELECT * FROM backups WHERE id = ? AND db_id = ? LIMIT 1", [backup_id, db_id]
        )
        bkp = b_res.first_dict()
        if not bkp or bkp["user_id"] != user_id:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy tệp manifest hoặc không có quyền tải.", 404)
        if not bkp.get("manifest_file_id"):
            raise DatarinError(ErrorCode.NOT_FOUND, "Bản backup chưa có tệp manifest.", 404)
        raw = await self.telegram.download_file_bytes(bkp["manifest_file_id"], max_bytes=2 * 1024 * 1024)
        verify_signed_manifest(
            raw,
            signing_secret=self.settings.token_hash_secret,
            expected_backup_id=backup_id,
            expected_manifest_sha256=bkp.get("manifest_sha256"),
        )
        return bkp, raw

    async def _set_backup_status(self, backup_id: str, status: str) -> None:
        await self.db.system_db.execute("UPDATE backups SET status = ? WHERE id = ?", [status, backup_id])

    async def list_backups(self, user_id: str, db_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if db_id:
            res = await self.db.system_db.execute(
                """
                SELECT id, db_id, db_name, trigger_type, status, storage_backend,
                       total_parts, sha256_checksum, plain_size_bytes, encrypted_size_bytes,
                       download_verified, restore_verified, manifest_message_id, telegram_message_id,
                       retention_until, retry_count, last_error, created_at, completed_at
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
                       total_parts, sha256_checksum, plain_size_bytes, encrypted_size_bytes,
                       download_verified, restore_verified, manifest_message_id, telegram_message_id,
                       retention_until, retry_count, last_error, created_at, completed_at
                FROM backups
                WHERE user_id = ?
                ORDER BY created_at DESC LIMIT 50
                """,
                [user_id],
            )
        return res.to_dicts()

    async def reclaim_eligible_expired_databases(self) -> Dict[str, int]:
        """Reclaim GRACE_RETENTION databases ONLY when ALL safety invariants hold:
        1. retention_until <= now (>= 72 hours elapsed after verified backup)
        2. User has NOT renewed to an ACTIVE subscription
        3. At least one VERIFIED_RESTORABLE backup exists with BOTH download_verified=1 AND restore_verified=1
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
            sub_res = await self.db.billing_db.execute(
                "SELECT id FROM subscriptions WHERE user_id = ? AND status = 'ACTIVE' AND expires_at > ? LIMIT 1",
                [db_row["user_id"], now_iso],
            )
            if sub_res.rows:
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'ACTIVE', retention_until = NULL, updated_at = ? WHERE id = ?",
                    [now_iso, db_row["id"]],
                )
                skipped += 1
                continue

            bkp_res = await self.db.system_db.execute(
                """
                SELECT id FROM backups
                WHERE db_id = ? AND user_id = ?
                  AND status = 'VERIFIED_RESTORABLE'
                  AND download_verified = 1
                  AND restore_verified = 1
                LIMIT 1
                """,
                [db_row["id"], db_row["user_id"]],
            )
            if not bkp_res.rows:
                logger.warning("Refusing to reclaim DB %s: no download+restore verified backup found!", db_row["id"])
                skipped += 1
                continue

            await self.turso_pool.destroy_isolated_database(db_row=db_row, released_storage_mb=36)
            await self.db.system_db.execute(
                "UPDATE customer_databases SET status = 'DELETED', storage_bytes_used = 0, deleted_at = ?, updated_at = ? WHERE id = ?",
                [now_iso, now_iso, db_row["id"]],
            )
            reclaimed += 1

        return {"checked": len(candidates), "reclaimed": reclaimed, "skipped": skipped}
