"""Database Management & Studio Service (Section IX).

Supports:
- Create, rename, delete (confirmed), clone (quota-checked)
- Schema inspection, create table, alter table
- Record CRUD, search, pagination, sorting
- Query history listing & opt-out toggle
- Streaming Import/Export in SQLite, SQL, JSON, and CSV formats
- Strict backend ownership verification on every single operation
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import Settings
from app.core.crypto import generate_short_id
from app.core.timezone import utc_now_iso
from app.db.client import DatabaseClient, LocalSQLiteClient
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.gateway_service import GatewayService
from app.services.quota_engine import QuotaEngine
from app.services.sql_guard import StatementKind, analyze_single_statement
from app.services.turso_platform import TursoPlatformService

DB_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-]{1,47}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
ALLOWED_COL_TYPES = {"INTEGER", "TEXT", "REAL", "BLOB", "NUMERIC"}
SQLITE_MAGIC = b"SQLite format 3\x00"


def _validate_ident(name: str, label: str = "Identifier") -> str:
    cleaned = (name or "").strip()
    if not IDENT_RE.match(cleaned) or cleaned.lower().startswith("sqlite_"):
        raise DatarinError(
            ErrorCode.INVALID_REQUEST,
            f"{label} không hợp lệ: chỉ cho phép chữ, số, dấu gạch dưới (bắt đầu bằng chữ/gạch dưới).",
            status_code=400,
        )
    return cleaned


def _split_sql_script_safe(script: str) -> List[str]:
    stmts: List[str] = []
    buff: List[str] = []
    in_s = False
    in_d = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if not in_s and not in_d and ch == "-" and i + 1 < n and script[i + 1] == "-":
            while i < n and script[i] != "\n":
                i += 1
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            buff.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buff.append(ch)
        elif ch == ";" and not in_s and not in_d:
            s = "".join(buff).strip()
            if s:
                stmts.append(s)
            buff = []
        else:
            buff.append(ch)
        i += 1
    tail = "".join(buff).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _sql_literal(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, (bytes, bytearray)):
        return f"X'{bytes(val).hex()}'"
    escaped = str(val).replace("'", "''")
    return f"'{escaped}'"


class DatabaseService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        turso_pool: TursoPlatformService,
        quota: QuotaEngine,
        gateway: GatewayService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.turso_pool = turso_pool
        self.quota = quota
        self.gateway = gateway

    async def _get_owned_db(self, user_id: str, db_id: str) -> Dict[str, Any]:
        res = await self.db.system_db.execute(
            """
            SELECT d.*, s.provider_mode, s.code AS source_code
            FROM customer_databases d
            JOIN turso_sources s ON s.id = d.source_id
            WHERE d.id = ? AND d.status != 'DELETED'
            LIMIT 1
            """,
            [db_id],
        )
        row = res.first_dict()
        if not row or row["user_id"] != user_id:
            raise DatarinError(
                ErrorCode.DATABASE_NOT_FOUND,
                "Không tìm thấy database hoặc bạn không có quyền truy cập.",
                status_code=404,
            )
        return row

    def _public_db_dict(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Strictly branded public metadata — NEVER includes Turso hostname, org, or tokens."""
        return {
            "id": row["id"],
            "name": row["name"],
            "status": row["status"],
            "database_url": self.gateway.branded_database_url(row["id"]),
            "storage_bytes_used": int(row.get("storage_bytes_used") or 0),
            "storage_mb_used": round(int(row.get("storage_bytes_used") or 0) / (1024 * 1024), 3),
            "rows_read_total": int(row.get("rows_read_total") or 0),
            "rows_written_total": int(row.get("rows_written_total") or 0),
            "rows_returned_total": int(row.get("rows_returned_total") or 0),
            "requests_total": int(row.get("requests_total") or 0),
            "query_history_enabled": bool(row.get("query_history_enabled", 1)),
            "retention_until": row.get("retention_until"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _client_for(self, db_row: Dict[str, Any]) -> DatabaseClient:
        return self.db.get_customer_client(
            db_id=db_row["id"],
            remote_hostname_enc=db_row["remote_hostname_enc"],
            remote_rw_token_enc=db_row["remote_rw_token_enc"],
            remote_ro_token_enc=db_row["remote_ro_token_enc"],
            provider_mode=db_row["provider_mode"],
        )

    async def list_databases(self, user_id: str) -> List[Dict[str, Any]]:
        res = await self.db.system_db.execute(
            """
            SELECT * FROM customer_databases
            WHERE user_id = ? AND status != 'DELETED'
            ORDER BY created_at DESC
            """,
            [user_id],
        )
        return [self._public_db_dict(r) for r in res.to_dicts()]

    async def get_database(self, user_id: str, db_id: str) -> Dict[str, Any]:
        row = await self._get_owned_db(user_id, db_id)
        return self._public_db_dict(row)

    async def create_database(self, user_id: str, name: str) -> Dict[str, Any]:
        clean_name = (name or "").strip()
        if not DB_NAME_RE.match(clean_name):
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Tên database phải từ 2–48 ký tự (chữ, số, gạch ngang, gạch dưới).",
                status_code=400,
            )

        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(
                ErrorCode.PLAN_REQUIRED,
                "Bạn cần kích hoạt gói dịch vụ đang hoạt động trước khi tạo database.",
                status_code=403,
            )

        # Enforce max_databases limit
        cnt_res = await self.db.system_db.execute(
            "SELECT COUNT(*) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
            [user_id],
        )
        cur_dbs = int(cnt_res.rows[0][0]) if cnt_res.rows else 0
        if cur_dbs >= ent.max_databases:
            raise DatarinError(
                ErrorCode.QUOTA_EXCEEDED,
                f"Đã đạt giới hạn tối đa {ent.max_databases} database của gói {ent.plan_code}.",
                status_code=403,
            )

        # Unique name per user
        dup = await self.db.system_db.execute(
            "SELECT id FROM customer_databases WHERE user_id = ? AND lower(name) = ? AND status != 'DELETED' LIMIT 1",
            [user_id, clean_name.lower()],
        )
        if dup.rows:
            raise DatarinError(ErrorCode.CONFLICT, "Bạn đã có một database trùng tên này.", 409)

        db_id = generate_short_id("db", nbytes=6)
        remote_db_name = f"drn-{db_id.replace('_', '-')}"
        # Reserve proportional share of plan storage on the source
        commit_mb = max(36, ent.storage_limit_mb // max(1, ent.max_databases))

        source_id, host_enc, rw_enc, ro_enc = await self.turso_pool.provision_isolated_database(
            db_id=db_id,
            remote_db_name=remote_db_name,
            committed_storage_mb=commit_mb,
        )

        now = utc_now_iso()
        await self.db.system_db.execute(
            """
            INSERT INTO customer_databases (
                id, user_id, source_id, name, remote_db_name,
                remote_hostname_enc, remote_rw_token_enc, remote_ro_token_enc,
                status, storage_bytes_used, query_history_enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, 1, ?, ?)
            """,
            [db_id, user_id, source_id, clean_name, remote_db_name, host_enc, rw_enc, ro_enc, now, now],
        )
        return await self.get_database(user_id, db_id)

    async def rename_database(self, user_id: str, db_id: str, new_name: str) -> Dict[str, Any]:
        row = await self._get_owned_db(user_id, db_id)
        clean = (new_name or "").strip()
        if not DB_NAME_RE.match(clean):
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Tên database mới không hợp lệ.", 400)
        dup = await self.db.system_db.execute(
            "SELECT id FROM customer_databases WHERE user_id = ? AND lower(name) = ? AND id != ? AND status != 'DELETED' LIMIT 1",
            [user_id, clean.lower(), db_id],
        )
        if dup.rows:
            raise DatarinError(ErrorCode.CONFLICT, "Tên database đã tồn tại.", 409)

        await self.db.system_db.execute(
            "UPDATE customer_databases SET name = ?, updated_at = ? WHERE id = ?",
            [clean, utc_now_iso(), row["id"]],
        )
        return await self.get_database(user_id, db_id)

    async def toggle_query_history(self, user_id: str, db_id: str, enabled: bool) -> Dict[str, Any]:
        row = await self._get_owned_db(user_id, db_id)
        await self.db.system_db.execute(
            "UPDATE customer_databases SET query_history_enabled = ?, updated_at = ? WHERE id = ?",
            [1 if enabled else 0, utc_now_iso(), row["id"]],
        )
        return await self.get_database(user_id, db_id)

    async def list_query_history(self, user_id: str, db_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        await self._get_owned_db(user_id, db_id)
        res = await self.db.system_db.execute(
            """
            SELECT id, sql_preview, statement_kind, status, duration_ms,
                   rows_read, rows_written, rows_returned, created_at
            FROM query_history
            WHERE user_id = ? AND db_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            [user_id, db_id, min(100, max(1, limit))],
        )
        return res.to_dicts()

    async def delete_database(self, user_id: str, db_id: str, confirm_name: str) -> None:
        row = await self._get_owned_db(user_id, db_id)
        if (confirm_name or "").strip() != row["name"]:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Tên xác nhận không khớp với tên database. Hủy thao tác xóa.",
                status_code=400,
            )

        ent = await self.quota.get_active_entitlements(user_id)
        release_mb = max(36, (ent.storage_limit_mb // max(1, ent.max_databases)) if ent else 36)
        await self.turso_pool.destroy_isolated_database(db_row=row, released_storage_mb=release_mb)

        now = utc_now_iso()
        await self.db.system_db.execute(
            "UPDATE customer_databases SET status = 'DELETED', storage_bytes_used = 0, deleted_at = ?, updated_at = ? WHERE id = ?",
            [now, now, db_id],
        )
        # Recompute pooled storage usage
        sres = await self.db.system_db.execute(
            "SELECT COALESCE(SUM(storage_bytes_used), 0) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
            [user_id],
        )
        total_bytes = int(sres.rows[0][0]) if sres.rows else 0
        await self.db.system_db.execute(
            "UPDATE quota_usage SET storage_bytes = ?, last_synced_at = ? WHERE user_id = ?",
            [total_bytes, now, user_id],
        )

    async def clone_database(self, user_id: str, source_db_id: str, new_name: str) -> Dict[str, Any]:
        src_row = await self._get_owned_db(user_id, source_db_id)
        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(ErrorCode.PLAN_REQUIRED, "Cần gói dịch vụ đang hoạt động để nhân bản database.", 403)

        usage = await self.quota.get_usage_snapshot(user_id)
        used_bytes = int(usage["metrics"]["storage"]["used_bytes"])
        src_bytes = int(src_row.get("storage_bytes_used") or 0)
        if used_bytes + src_bytes > ent.storage_limit_bytes:
            raise DatarinError(
                ErrorCode.STORAGE_QUOTA_EXCEEDED,
                "Không đủ dung lượng còn lại để nhân bản database này.",
                status_code=429,
            )

        new_db = await self.create_database(user_id, new_name)
        new_row = await self._get_owned_db(user_id, new_db["id"])

        # Dump SQL from source and replay cleanly into newly provisioned isolated DB
        sql_dump = await self.export_as_sql_text(user_id, source_db_id)
        if sql_dump.strip():
            dst_client = self._client_for(new_row)
            for stmt in _split_sql_script_safe(sql_dump):
                upper = stmt.strip().upper()
                if upper in ("BEGIN", "BEGIN TRANSACTION", "COMMIT", "END"):
                    continue
                analyze_single_statement(stmt, max_sql_bytes=self.settings.max_gateway_sql_bytes)
                await dst_client.execute(stmt, read_only=False)
            new_size = await dst_client.get_storage_bytes()
            await self.db.system_db.execute(
                "UPDATE customer_databases SET storage_bytes_used = ?, updated_at = ? WHERE id = ?",
                [new_size, utc_now_iso(), new_db["id"]],
            )
            sres = await self.db.system_db.execute(
                "SELECT COALESCE(SUM(storage_bytes_used), 0) FROM customer_databases WHERE user_id = ? AND status != 'DELETED'",
                [user_id],
            )
            await self.db.system_db.execute(
                "UPDATE quota_usage SET storage_bytes = ?, last_synced_at = ? WHERE user_id = ?",
                [int(sres.rows[0][0]) if sres.rows else 0, utc_now_iso(), user_id],
            )

        return await self.get_database(user_id, new_db["id"])

    # ---- Schema Browser & Table Builder ----
    async def list_tables(self, user_id: str, db_id: str) -> List[Dict[str, Any]]:
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)
        res = await client.execute(
            """
            SELECT name, type, sql FROM sqlite_master
            WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
            ORDER BY name ASC
            """,
            read_only=True,
        )
        tables = []
        for t in res.to_dicts():
            tname = t["name"]
            col_res = await client.execute(f'PRAGMA table_info("{tname}")', read_only=True)
            cnt_res = await client.execute(f'SELECT COUNT(*) FROM "{tname}"', read_only=True)
            tables.append(
                {
                    "name": tname,
                    "type": t["type"],
                    "sql": t["sql"],
                    "row_count": int(cnt_res.rows[0][0]) if cnt_res.rows else 0,
                    "columns": [
                        {
                            "cid": c[0],
                            "name": c[1],
                            "type": c[2],
                            "notnull": bool(c[3]),
                            "default": c[4],
                            "pk": bool(c[5]),
                        }
                        for c in col_res.rows
                    ],
                }
            )
        return tables

    async def create_table(
        self,
        *,
        user_id: str,
        db_id: str,
        table_name: str,
        columns: List[Dict[str, Any]],
        client_ip: str,
        request_id: str,
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        if not columns or len(columns) > 64:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Bảng phải có từ 1 đến 64 cột.", 400)

        col_defs: List[str] = []
        for col in columns:
            cname = _validate_ident(col.get("name", ""), "Tên cột")
            ctype = (col.get("type") or "TEXT").strip().upper()
            if ctype not in ALLOWED_COL_TYPES:
                raise DatarinError(ErrorCode.INVALID_REQUEST, f"Kiểu dữ liệu không hỗ trợ: {ctype}", 400)
            parts = [f'"{cname}"', ctype]
            if col.get("primary_key"):
                parts.append("PRIMARY KEY")
                if col.get("autoincrement") and ctype == "INTEGER":
                    parts.append("AUTOINCREMENT")
            if col.get("not_null"):
                parts.append("NOT NULL")
            if col.get("unique") and not col.get("primary_key"):
                parts.append("UNIQUE")
            if col.get("default") is not None and str(col.get("default")).strip() != "":
                parts.append(f"DEFAULT {_sql_literal(col['default'])}")
            col_defs.append(" ".join(parts))

        ddl = f'CREATE TABLE "{tname}" ({", ".join(col_defs)})'
        return await self.gateway.execute_for_dashboard_user(
            db_id=db_id,
            user_id=user_id,
            statements=[(ddl, None)],
            transactional=False,
            client_ip=client_ip,
            request_id=request_id,
        )

    async def alter_table(
        self,
        *,
        user_id: str,
        db_id: str,
        table_name: str,
        action: str,
        params: Dict[str, Any],
        client_ip: str,
        request_id: str,
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        act = (action or "").upper()
        if act == "ADD_COLUMN":
            cname = _validate_ident(params.get("column_name", ""), "Tên cột")
            ctype = (params.get("column_type") or "TEXT").upper()
            if ctype not in ALLOWED_COL_TYPES:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Kiểu cột không hợp lệ.", 400)
            clause = f'"{cname}" {ctype}'
            if params.get("default") is not None and str(params.get("default")) != "":
                clause += f" DEFAULT {_sql_literal(params['default'])}"
            ddl = f'ALTER TABLE "{tname}" ADD COLUMN {clause}'
        elif act == "RENAME_TABLE":
            new_t = _validate_ident(params.get("new_table_name", ""), "Tên bảng mới")
            ddl = f'ALTER TABLE "{tname}" RENAME TO "{new_t}"'
        elif act == "RENAME_COLUMN":
            old_c = _validate_ident(params.get("old_column_name", ""), "Tên cột cũ")
            new_c = _validate_ident(params.get("new_column_name", ""), "Tên cột mới")
            ddl = f'ALTER TABLE "{tname}" RENAME COLUMN "{old_c}" TO "{new_c}"'
        elif act == "DROP_COLUMN":
            cname = _validate_ident(params.get("column_name", ""), "Tên cột")
            ddl = f'ALTER TABLE "{tname}" DROP COLUMN "{cname}"'
        elif act == "DROP_TABLE":
            ddl = f'DROP TABLE "{tname}"'
        else:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Hành động chỉnh sửa bảng không hợp lệ.", 400)

        return await self.gateway.execute_for_dashboard_user(
            db_id=db_id,
            user_id=user_id,
            statements=[(ddl, None)],
            transactional=False,
            client_ip=client_ip,
            request_id=request_id,
        )

    # ---- Record CRUD, Search, Pagination, Sorting ----
    async def browse_rows(
        self,
        *,
        user_id: str,
        db_id: str,
        table_name: str,
        search: str = "",
        sort_by: Optional[str] = None,
        sort_dir: str = "ASC",
        page: int = 1,
        page_size: int = 50,
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)

        col_res = await client.execute(f'PRAGMA table_info("{tname}")', read_only=True)
        if not col_res.rows:
            raise DatarinError(ErrorCode.NOT_FOUND, "Bảng không tồn tại.", 404)
        col_names = [c[1] for c in col_res.rows]

        where_sql = ""
        bind_params: List[Any] = []
        if search and search.strip():
            like_val = f"%{search.strip()}%"
            clauses = [f'CAST("{c}" AS TEXT) LIKE ?' for c in col_names]
            where_sql = "WHERE " + " OR ".join(clauses)
            bind_params.extend([like_val] * len(col_names))

        order_sql = "ORDER BY rowid DESC"
        if sort_by and sort_by in col_names:
            direction = "DESC" if (sort_dir or "").upper() == "DESC" else "ASC"
            order_sql = f'ORDER BY "{sort_by}" {direction}'

        safe_page = max(1, int(page))
        safe_size = min(200, max(1, int(page_size)))
        offset = (safe_page - 1) * safe_size

        cnt_res = await client.execute(
            f'SELECT COUNT(*) FROM "{tname}" {where_sql}', bind_params, read_only=True
        )
        total = int(cnt_res.rows[0][0]) if cnt_res.rows else 0

        data_res = await client.execute(
            f'SELECT rowid AS __rowid__, * FROM "{tname}" {where_sql} {order_sql} LIMIT ? OFFSET ?',
            [*bind_params, safe_size, offset],
            read_only=True,
        )
        return {
            "table": tname,
            "columns": col_names,
            "rows": data_res.to_dicts(),
            "page": safe_page,
            "page_size": safe_size,
            "total": total,
            "total_pages": max(1, (total + safe_size - 1) // safe_size),
        }

    async def insert_row(
        self, *, user_id: str, db_id: str, table_name: str, values: Dict[str, Any], client_ip: str, request_id: str
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        if not values:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Dữ liệu bản ghi trống.", 400)
        cols = [_validate_ident(k, "Tên cột") for k in values.keys()]
        placeholders = ", ".join("?" for _ in cols)
        col_list = ", ".join(f'"{c}"' for c in cols)
        sql = f'INSERT INTO "{tname}" ({col_list}) VALUES ({placeholders})'
        return await self.gateway.execute_for_dashboard_user(
            db_id=db_id,
            user_id=user_id,
            statements=[(sql, list(values.values()))],
            transactional=False,
            client_ip=client_ip,
            request_id=request_id,
        )

    async def update_row(
        self,
        *,
        user_id: str,
        db_id: str,
        table_name: str,
        rowid: int,
        values: Dict[str, Any],
        client_ip: str,
        request_id: str,
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        if not values:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Không có trường cần cập nhật.", 400)
        cols = [_validate_ident(k, "Tên cột") for k in values.keys()]
        set_sql = ", ".join(f'"{c}" = ?' for c in cols)
        sql = f'UPDATE "{tname}" SET {set_sql} WHERE rowid = ?'
        return await self.gateway.execute_for_dashboard_user(
            db_id=db_id,
            user_id=user_id,
            statements=[(sql, [*values.values(), int(rowid)])],
            transactional=False,
            client_ip=client_ip,
            request_id=request_id,
        )

    async def delete_row(
        self, *, user_id: str, db_id: str, table_name: str, rowid: int, client_ip: str, request_id: str
    ) -> Dict[str, Any]:
        tname = _validate_ident(table_name, "Tên bảng")
        sql = f'DELETE FROM "{tname}" WHERE rowid = ?'
        return await self.gateway.execute_for_dashboard_user(
            db_id=db_id,
            user_id=user_id,
            statements=[(sql, [int(rowid)])],
            transactional=False,
            client_ip=client_ip,
            request_id=request_id,
        )

    # ---- Export: SQLite, SQL, JSON, CSV (Allowed even at STORAGE_FULL!) ----
    async def export_as_sql_text(self, user_id: str, db_id: str) -> str:
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)
        schema_res = await client.execute(
            """
            SELECT type, name, sql FROM sqlite_master
            WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
            ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, name
            """,
            read_only=True,
        )
        lines: List[str] = ["-- DATARIN SQL Export", "BEGIN TRANSACTION;"]
        tables: List[str] = []
        for item in schema_res.to_dicts():
            lines.append(item["sql"].rstrip(";") + ";")
            if item["type"] == "table":
                tables.append(item["name"])

        for tname in tables:
            offset = 0
            page = 500
            while True:
                data_res = await client.execute(
                    f'SELECT * FROM "{tname}" LIMIT ? OFFSET ?', [page, offset], read_only=True
                )
                if not data_res.rows:
                    break
                col_list = ", ".join(f'"{c}"' for c in data_res.columns)
                for r in data_res.rows:
                    vals = ", ".join(_sql_literal(v) for v in r)
                    lines.append(f'INSERT INTO "{tname}" ({col_list}) VALUES ({vals});')
                if len(data_res.rows) < page:
                    break
                offset += page
        lines.append("COMMIT;")
        return "\n".join(lines) + "\n"

    async def export_to_sqlite_tempfile(self, user_id: str, db_id: str) -> Path:
        """Produce a consistent, integrity-checked SQLite file on temporary scratch storage.

        Caller is responsible for removing the returned temp file after streaming/uploading.
        """
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)
        fd, tmp_path_str = tempfile.mkstemp(prefix=f"datarin_{db_id}_", suffix=".sqlite")
        os.close(fd)
        tmp_path = Path(tmp_path_str)

        try:
            if isinstance(client, LocalSQLiteClient) and client.db_path.exists():
                # Consistent online SQLite backup API streaming 512 pages at a time (handles WAL & 2 GB cleanly!)
                src_conn = sqlite3.connect(str(client.db_path))
                dst_conn = sqlite3.connect(str(tmp_path))
                try:
                    src_conn.backup(dst_conn, pages=512)
                    chk = dst_conn.execute("PRAGMA integrity_check;").fetchone()
                    if not chk or chk[0] != "ok":
                        raise DatarinError(ErrorCode.BACKUP_FAILED, "Kiểm tra toàn vẹn SQLite thất bại.", 500)
                finally:
                    dst_conn.close()
                    src_conn.close()
                return tmp_path

            # Remote Turso DB: stream schema & paginated rows directly into temp SQLite (never builds huge SQL string in RAM)
            schema_res = await client.execute(
                """
                SELECT type, name, sql FROM sqlite_master
                WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
                ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, name
                """,
                read_only=True,
            )
            dst_conn = sqlite3.connect(str(tmp_path))
            try:
                tables: List[str] = []
                for item in schema_res.to_dicts():
                    dst_conn.execute(item["sql"])
                    if item["type"] == "table":
                        tables.append(item["name"])
                dst_conn.commit()

                for tname in tables:
                    offset = 0
                    page = 500
                    while True:
                        data_res = await client.execute(
                            f'SELECT * FROM "{tname}" LIMIT ? OFFSET ?', [page, offset], read_only=True
                        )
                        if not data_res.rows:
                            break
                        col_list = ", ".join(f'"{c}"' for c in data_res.columns)
                        ph = ", ".join("?" for _ in data_res.columns)
                        dst_conn.executemany(f'INSERT INTO "{tname}" ({col_list}) VALUES ({ph})', data_res.rows)
                        dst_conn.commit()
                        if len(data_res.rows) < page:
                            break
                        offset += page

                chk = dst_conn.execute("PRAGMA integrity_check;").fetchone()
                if not chk or chk[0] != "ok":
                    raise DatarinError(ErrorCode.BACKUP_FAILED, "Kiểm tra toàn vẹn SQLite thất bại.", 500)
            finally:
                dst_conn.close()
            return tmp_path
        except Exception:
            for suf in ("", "-wal", "-shm", "-journal"):
                Path(f"{tmp_path}{suf}").unlink(missing_ok=True)
            raise

    async def export_as_json(self, user_id: str, db_id: str, table_name: Optional[str] = None) -> Dict[str, Any]:
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)
        if table_name:
            tname = _validate_ident(table_name, "Tên bảng")
            res = await client.execute(f'SELECT * FROM "{tname}" LIMIT 5000', read_only=True)
            return {"database_id": db_id, "table": tname, "rows": res.to_dicts()}

        t_res = await client.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            read_only=True,
        )
        out: Dict[str, List[Dict[str, Any]]] = {}
        for (tname,) in t_res.rows:
            r = await client.execute(f'SELECT * FROM "{tname}" LIMIT 5000', read_only=True)
            out[tname] = r.to_dicts()
        return {"database_id": db_id, "tables": out}

    async def export_as_csv(self, user_id: str, db_id: str, table_name: str) -> str:
        tname = _validate_ident(table_name, "Tên bảng")
        row = await self._get_owned_db(user_id, db_id)
        client = self._client_for(row)
        res = await client.execute(f'SELECT * FROM "{tname}" LIMIT 5000', read_only=True)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(res.columns)
        for r in res.rows:
            writer.writerow(["" if v is None else v for v in r])
        return buf.getvalue()

    # ---- Import: SQLite, SQL, JSON, CSV ----
    async def import_data(
        self,
        *,
        user_id: str,
        db_id: str,
        fmt: str,
        raw_bytes: bytes,
        table_name: Optional[str],
        client_ip: str,
        request_id: str,
    ) -> Dict[str, Any]:
        row = await self._get_owned_db(user_id, db_id)
        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(ErrorCode.PLAN_REQUIRED, "Gói dịch vụ chưa hoạt động.", 403)
        if row["status"] in ("READ_ONLY_QUOTA", "STORAGE_FULL", "EXPIRED_LOCKED"):
            raise DatarinError(ErrorCode.DATABASE_READ_ONLY, "Database hiện không cho phép import ghi thêm.", 403)

        usage = await self.quota.get_usage_snapshot(user_id)
        if int(usage["metrics"]["storage"]["used_bytes"]) + len(raw_bytes) > ent.storage_limit_bytes:
            raise DatarinError(
                ErrorCode.STORAGE_QUOTA_EXCEEDED,
                "Dữ liệu import vượt quá dung lượng gói còn lại.",
                status_code=429,
            )

        fmt_clean = (fmt or "").strip().lower()
        client = self._client_for(row)
        imported_rows = 0
        executed_stmts = 0

        if fmt_clean == "sql":
            text = raw_bytes.decode("utf-8", errors="strict")
            stmts = _split_sql_script_safe(text)
            for s in stmts:
                up = s.strip().upper()
                if up in ("BEGIN", "BEGIN TRANSACTION", "COMMIT", "END"):
                    continue
                analyze_single_statement(s, max_sql_bytes=self.settings.max_gateway_sql_bytes)
                res = await client.execute(s, read_only=False)
                executed_stmts += 1
                imported_rows += res.rows_written

        elif fmt_clean == "sqlite":
            if len(raw_bytes) < 100 or raw_bytes[:16] != SQLITE_MAGIC:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Tệp không đúng định dạng SQLite 3 hợp lệ.", 400)
            fd, tmp_s = tempfile.mkstemp(prefix="datarin_imp_", suffix=".sqlite")
            os.close(fd)
            tmp_p = Path(tmp_s)
            try:
                tmp_p.write_bytes(raw_bytes)
                src = sqlite3.connect(f"file:{tmp_p.as_posix()}?mode=ro", uri=True)
                try:
                    chk = src.execute("PRAGMA integrity_check;").fetchone()
                    if not chk or chk[0] != "ok":
                        raise DatarinError(ErrorCode.INVALID_REQUEST, "Tệp SQLite bị hỏng hoặc không hợp lệ.", 400)
                    schema_rows = src.execute(
                        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                    tables = []
                    for stype, sname, ssql in schema_rows:
                        analyze_single_statement(ssql, max_sql_bytes=self.settings.max_gateway_sql_bytes)
                        await client.execute(ssql, read_only=False)
                        executed_stmts += 1
                        if stype == "table":
                            tables.append(sname)
                    for tname in tables:
                        safe_t = _validate_ident(tname)
                        cur = src.execute(f'SELECT * FROM "{safe_t}"')
                        cols = [d[0] for d in cur.description]
                        col_sql = ", ".join(f'"{_validate_ident(c)}"' for c in cols)
                        ph = ", ".join("?" for _ in cols)
                        insert_sql = f'INSERT INTO "{safe_t}" ({col_sql}) VALUES ({ph})'
                        while True:
                            chunk = cur.fetchmany(200)
                            if not chunk:
                                break
                            batch = [(insert_sql, list(r)) for r in chunk]
                            await client.execute_batch(batch, transactional=True, read_only=False)
                            imported_rows += len(chunk)
                            executed_stmts += len(chunk)
                finally:
                    src.close()
            finally:
                tmp_p.unlink(missing_ok=True)

        elif fmt_clean == "json":
            tname = _validate_ident(table_name or "", "Tên bảng đích")
            data = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(data, dict) and "rows" in data:
                data = data["rows"]
            if not isinstance(data, list) or not data or not isinstance(data[0], dict):
                raise DatarinError(ErrorCode.INVALID_REQUEST, "JSON import phải là mảng các đối tượng bản ghi.", 400)
            cols = [_validate_ident(k, "Tên cột") for k in data[0].keys()]
            col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
            await client.execute(f'CREATE TABLE IF NOT EXISTS "{tname}" ({col_defs})', read_only=False)
            col_sql = ", ".join(f'"{c}"' for c in cols)
            ph = ", ".join("?" for _ in cols)
            insert_sql = f'INSERT INTO "{tname}" ({col_sql}) VALUES ({ph})'
            batch = [(insert_sql, [item.get(c) for c in cols]) for item in data[:5000]]
            await client.execute_batch(batch, transactional=True, read_only=False)
            imported_rows = len(batch)
            executed_stmts = len(batch) + 1

        elif fmt_clean == "csv":
            tname = _validate_ident(table_name or "", "Tên bảng đích")
            text = raw_bytes.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Tệp CSV không có dòng tiêu đề cột.", 400)
            cols = [_validate_ident(c, "Tên cột CSV") for c in reader.fieldnames]
            col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
            await client.execute(f'CREATE TABLE IF NOT EXISTS "{tname}" ({col_defs})', read_only=False)
            col_sql = ", ".join(f'"{c}"' for c in cols)
            ph = ", ".join("?" for _ in cols)
            insert_sql = f'INSERT INTO "{tname}" ({col_sql}) VALUES ({ph})'
            batch = []
            for rec in reader:
                batch.append((insert_sql, [rec.get(c) for c in reader.fieldnames]))
                if len(batch) >= 5000:
                    break
            if batch:
                await client.execute_batch(batch, transactional=True, read_only=False)
            imported_rows = len(batch)
            executed_stmts = len(batch) + 1
        else:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Định dạng import không hỗ trợ (sqlite, sql, json, csv).", 400)

        new_size = await client.get_storage_bytes()
        await self.quota.record_usage(
            user_id=user_id,
            db_id=db_id,
            ent=ent,
            rows_read=0,
            rows_written=imported_rows,
            rows_returned=0,
            api_requests=1,
            bytes_transferred=len(raw_bytes),
            measured_db_storage_bytes=new_size,
        )
        return {
            "ok": True,
            "format": fmt_clean,
            "executed_statements": executed_stmts,
            "imported_rows": imported_rows,
            "storage_bytes_used": new_size,
        }
