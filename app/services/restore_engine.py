"""Encrypted Restore Engine — Telegram `/up CODE_GOI` & Web Restore (Section XII).

Security & data-integrity guarantees:
- Verifies Telegram ID, backup ownership, and one-time user-bound restore code expiry.
- Verifies new active plan storage headroom before allocating.
- Verifies SHA-256 checksum before decryption (blocks tampered backups).
- Decrypts with persistent wrapped DEK (works even after old plan/DB was deleted).
- Anti-zip-bomb streaming decompression, anti-path-traversal, SQLite header & PRAGMA integrity_check.
- Stages into temporary DB first, verifies integrity, then promotes to active isolated DB.
- NEVER overwrites an existing DB without explicit user confirmation + PRE_RESTORE backup.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import Settings
from app.core.crypto import KeyRingCipher, hmac_sha256_hex
from app.core.timezone import parse_utc, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.backup_engine import BackupEngine
from app.services.backup_storage import (
    BackupStorageBackend,
    stream_decrypt_and_decompress,
    validate_safe_object_key,
)
from app.services.database_service import DatabaseService
from app.services.quota_engine import QuotaEngine
from app.services.security_audit import SecurityAuditService
from app.services.sql_guard import analyze_single_statement

SQLITE_MAGIC = b"SQLite format 3\x00"


class RestoreEngine:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        cipher: KeyRingCipher,
        storage: BackupStorageBackend,
        databases: DatabaseService,
        backup_engine: BackupEngine,
        quota: QuotaEngine,
        audit: SecurityAuditService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.cipher = cipher
        self.storage = storage
        self.databases = databases
        self.backup_engine = backup_engine
        self.quota = quota
        self.audit = audit

    async def restore_via_telegram_reply(
        self,
        *,
        telegram_id: str,
        restore_code: str,
        chat_id: Optional[str],
        replied_message_id: Optional[str],
        replied_file_id: Optional[str],
    ) -> Dict[str, Any]:
        # 1. Verify Telegram user
        u_res = await self.db.auth_db.execute(
            "SELECT * FROM users WHERE telegram_id = ? AND status = 'ACTIVE' LIMIT 1",
            [str(telegram_id)],
        )
        user = u_res.first_dict()
        if not user:
            raise DatarinError(ErrorCode.ACCESS_DENIED, "Tài khoản Telegram không hợp lệ hoặc chưa liên kết.", 403)

        # 2. Locate backup referenced by replied Telegram message/file AND verify ownership!
        backup: Optional[Dict[str, Any]] = None
        if replied_message_id and chat_id:
            b_res = await self.db.system_db.execute(
                """
                SELECT * FROM backups
                WHERE telegram_chat_id = ? AND telegram_message_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                [str(chat_id), str(replied_message_id)],
            )
            backup = b_res.first_dict()
        if not backup and replied_file_id:
            b_res = await self.db.system_db.execute(
                "SELECT * FROM backups WHERE telegram_file_id = ? ORDER BY created_at DESC LIMIT 1",
                [replied_file_id],
            )
            backup = b_res.first_dict()

        if not backup:
            raise DatarinError(
                ErrorCode.RESTORE_FAILED,
                "Không tìm thấy bản backup hợp lệ tương ứng tin nhắn bạn đã reply.",
                status_code=404,
            )
        if backup["user_id"] != user["id"]:
            await self.audit.log_security(
                event_type="RESTORE_CROSS_TENANT_BLOCKED",
                severity="CRITICAL",
                user_id=user["id"],
                details={"backup_id": backup["id"], "telegram_id": str(telegram_id)},
            )
            raise DatarinError(
                ErrorCode.ACCESS_DENIED,
                "Bạn không có quyền khôi phục bản backup thuộc về tài khoản khác.",
                status_code=403,
            )

        return await self.restore_backup(
            user_id=user["id"],
            backup_id=backup["id"],
            restore_code=restore_code,
            target_db_id=None,
            confirm_overwrite=False,
        )

    async def restore_backup(
        self,
        *,
        user_id: str,
        backup_id: str,
        restore_code: Optional[str] = None,
        require_restore_code: bool = True,
        target_db_id: Optional[str] = None,
        confirm_overwrite: bool = False,
        override_encrypted_path: Optional[Path] = None,
        new_db_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        # 1. Fetch & verify backup ownership
        b_res = await self.db.system_db.execute(
            "SELECT * FROM backups WHERE id = ? LIMIT 1", [backup_id]
        )
        backup = b_res.first_dict()
        if not backup:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy bản backup.", 404)
        if backup["user_id"] != user_id:
            raise DatarinError(ErrorCode.ACCESS_DENIED, "Không có quyền truy cập bản backup của người khác.", 403)
        if backup["status"] not in ("VERIFIED_RESTORABLE", "DELIVERED"):
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Bản backup chưa hoàn tất hoặc bị lỗi.", 400)

        # 2. Verify one-time restore code (bound to exact user & active subscription)
        rc_row: Optional[Dict[str, Any]] = None
        if require_restore_code:
            if not restore_code or not restore_code.strip():
                raise DatarinError(ErrorCode.RESTORE_CODE_INVALID, "Thiếu mã gói khôi phục (/up CODE_GOI).", 400)
            code_hash = hmac_sha256_hex(self.settings.token_hash_secret, restore_code.strip().upper())
            rc_res = await self.db.system_db.execute(
                "SELECT * FROM restore_codes WHERE code_hash = ? LIMIT 1", [code_hash]
            )
            rc_row = rc_res.first_dict()
            if not rc_row or rc_row["user_id"] != user_id:
                raise DatarinError(
                    ErrorCode.RESTORE_CODE_INVALID,
                    "Mã khôi phục không hợp lệ hoặc không thuộc tài khoản của bạn.",
                    status_code=403,
                )
            if rc_row.get("used_at"):
                raise DatarinError(
                    ErrorCode.RESTORE_CODE_INVALID,
                    "Mã khôi phục này đã được sử dụng (chỉ dùng một lần).",
                    status_code=400,
                )
            rc_exp = parse_utc(rc_row["expires_at"])
            if rc_exp is None or rc_exp <= utc_now():
                raise DatarinError(ErrorCode.RESTORE_CODE_INVALID, "Mã khôi phục đã hết hạn.", 400)

        # 3. Verify active subscription & storage headroom
        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(
                ErrorCode.PLAN_REQUIRED,
                "Bạn cần kích hoạt gói dịch vụ mới trước khi khôi phục dữ liệu.",
                status_code=403,
            )
        if rc_row and rc_row["subscription_id"] != ent.subscription_id:
            raise DatarinError(
                ErrorCode.RESTORE_CODE_INVALID,
                "Mã khôi phục không khớp với gói dịch vụ đang hoạt động hiện tại.",
                status_code=400,
            )

        usage = await self.quota.get_usage_snapshot(user_id)
        used_bytes = int(usage["metrics"]["storage"]["used_bytes"])
        needed_bytes = int(backup.get("plain_size_bytes") or 0)
        if used_bytes + needed_bytes > ent.storage_limit_bytes:
            raise DatarinError(
                ErrorCode.STORAGE_QUOTA_EXCEEDED,
                (
                    f"Dung lượng gói hiện tại ({ent.storage_limit_mb} MB) không đủ để khôi phục bản backup "
                    f"({round(needed_bytes / (1024 * 1024), 2)} MB). Vui lòng nâng cấp gói hoặc mua thêm dung lượng."
                ),
                status_code=429,
            )

        # 4. Anti-overwrite protection: require explicit confirmation + automatic pre-restore backup!
        if target_db_id:
            if not confirm_overwrite:
                raise DatarinError(
                    ErrorCode.CONFLICT,
                    "Khôi phục đè lên database hiện tại yêu cầu xác nhận rõ ràng (confirm_overwrite=true) và tự động sao lưu trước.",
                    status_code=409,
                )
            await self.backup_engine.create_backup(
                user_id=user_id, db_id=target_db_id, trigger_type="PRE_RESTORE", lock_for_expiry=False
            )

        # 5. Fetch encrypted artifact, verify SHA-256, decrypt, anti-zip-bomb decompress & stage
        fd_e, tmp_enc_str = tempfile.mkstemp(prefix="datarin_rst_enc_", suffix=".drnbk")
        os.close(fd_e)
        tmp_enc = Path(tmp_enc_str)

        fd_s, tmp_stage_str = tempfile.mkstemp(prefix="datarin_rst_stage_", suffix=".sqlite")
        os.close(fd_s)
        tmp_stage = Path(tmp_stage_str)

        try:
            if override_encrypted_path is not None:
                validate_safe_object_key(override_encrypted_path.name)
                tmp_enc.write_bytes(override_encrypted_path.read_bytes())
            else:
                obj_key = validate_safe_object_key(backup.get("storage_object_key") or "")
                await self.storage.get_file_to_path(obj_key, tmp_enc)

            # Unwrap persistent DEK (works even if original DB/plan was deleted!)
            aad = f"backup:{backup['id']}:{user_id}"
            dek = self.cipher.unwrap_dek(backup["wrapped_dek_enc"], aad=aad)

            # Decrypt + SHA-256 verify + anti-zip-bomb streaming decompression bounded by plan storage limit
            decompressed_bytes = stream_decrypt_and_decompress(
                tmp_enc,
                tmp_stage,
                dek,
                aad,
                expected_sha256=backup.get("sha256_checksum"),
                max_decompressed_bytes=min(ent.storage_limit_bytes, 2 * 1024 * 1024 * 1024),
            )

            # Double-check actual decompressed size fits remaining plan storage
            if used_bytes + decompressed_bytes > ent.storage_limit_bytes:
                raise DatarinError(
                    ErrorCode.STORAGE_QUOTA_EXCEEDED,
                    "Dung lượng thực tế sau giải nén vượt quá giới hạn gói hiện tại.",
                    status_code=429,
                )

            # Anti-spoofing: check SQLite 3 magic header & full integrity check on staging DB
            with tmp_stage.open("rb") as fchk:
                magic = fchk.read(16)
            if magic != SQLITE_MAGIC:
                raise DatarinError(
                    ErrorCode.RESTORE_FAILED,
                    "Tệp sau giải mã không phải định dạng SQLite 3 hợp lệ (nghi ngờ tệp giả mạo).",
                    status_code=400,
                )

            stage_conn = sqlite3.connect(f"file:{tmp_stage.as_posix()}?mode=ro", uri=True)
            try:
                chk = stage_conn.execute("PRAGMA integrity_check;").fetchone()
                if not chk or chk[0] != "ok":
                    raise DatarinError(
                        ErrorCode.RESTORE_FAILED,
                        "Cơ sở dữ liệu khôi phục không vượt qua kiểm tra toàn vẹn SQLite.",
                        status_code=400,
                    )
                schema_items = stage_conn.execute(
                    """
                    SELECT type, name, sql FROM sqlite_master
                    WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
                    ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, name
                    """
                ).fetchall()

                # Validate every DDL statement in staging DB through SQLGuard before touching live DB
                for _, _, ssql in schema_items:
                    analyze_single_statement(ssql, max_sql_bytes=self.settings.max_gateway_sql_bytes)

                # 6. Provision fresh isolated DB (or clean target DB) and replay verified data
                if target_db_id:
                    dest_meta = await self.databases.get_database(user_id, target_db_id)
                else:
                    base_name = (new_db_name or f"{backup['db_name']}_restored")[:38]
                    # Ensure unique name
                    candidate = base_name
                    existing_names = {d["name"].lower() for d in await self.databases.list_databases(user_id)}
                    suffix = 1
                    while candidate.lower() in existing_names:
                        suffix += 1
                        candidate = f"{base_name}_{suffix}"
                    dest_meta = await self.databases.create_database(user_id, candidate)

                dest_row = await self.databases._get_owned_db(user_id, dest_meta["id"])
                await self.db.system_db.execute(
                    "UPDATE customer_databases SET status = 'RESTORING', updated_at = ? WHERE id = ?",
                    [utc_now_iso(), dest_row["id"]],
                )

                dest_client = self.databases._client_for(dest_row)
                if target_db_id:
                    # Drop existing user tables cleanly before replay
                    old_tbls = await dest_client.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                        read_only=True,
                    )
                    for (ot,) in old_tbls.rows:
                        await dest_client.execute(f'DROP TABLE IF EXISTS "{ot}"', read_only=False)

                table_names = []
                for stype, sname, ssql in schema_items:
                    await dest_client.execute(ssql, read_only=False)
                    if stype == "table":
                        table_names.append(sname)

                for tname in table_names:
                    cur = stage_conn.execute(f'SELECT * FROM "{tname}"')
                    cols = [d[0] for d in cur.description]
                    col_sql = ", ".join(f'"{c}"' for c in cols)
                    ph = ", ".join("?" for _ in cols)
                    ins = f'INSERT INTO "{tname}" ({col_sql}) VALUES ({ph})'
                    while True:
                        rows = cur.fetchmany(200)
                        if not rows:
                            break
                        await dest_client.execute_batch(
                            [(ins, list(r)) for r in rows], transactional=True, read_only=False
                        )

                # Final integrity check on active promoted DB
                final_chk = await dest_client.execute("PRAGMA integrity_check;", read_only=True)
                if not final_chk.rows or final_chk.rows[0][0] != "ok":
                    raise DatarinError(ErrorCode.RESTORE_FAILED, "Kiểm tra toàn vẹn database sau khôi phục thất bại.", 500)

                final_size = await dest_client.get_storage_bytes()
            finally:
                stage_conn.close()

            # 7. Promote DB to ACTIVE & burn one-time restore code
            now = utc_now_iso()
            await self.db.system_db.execute(
                "UPDATE customer_databases SET status = 'ACTIVE', storage_bytes_used = ?, updated_at = ? WHERE id = ?",
                [final_size, now, dest_row["id"]],
            )
            if rc_row:
                await self.db.system_db.execute(
                    "UPDATE restore_codes SET used_at = ?, used_backup_id = ? WHERE id = ?",
                    [now, backup_id, rc_row["id"]],
                )

            # Update user's pooled storage usage
            sres = await self.db.system_db.execute(
                "SELECT COALESCE(SUM(storage_bytes_used), 0) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
                [user_id],
            )
            await self.db.system_db.execute(
                "UPDATE quota_usage SET storage_bytes = ?, last_synced_at = ? WHERE user_id = ?",
                [int(sres.rows[0][0]) if sres.rows else 0, now, user_id],
            )

            return {
                "ok": True,
                "backup_id": backup_id,
                "database": await self.databases.get_database(user_id, dest_row["id"]),
                "restored_bytes": final_size,
            }
        finally:
            tmp_enc.unlink(missing_ok=True)
            tmp_stage.unlink(missing_ok=True)
