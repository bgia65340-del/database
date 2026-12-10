"""Branded Database Gateway Service (Section VI).

Strictly executes the 11-step security, quota, and routing pipeline for every
external API call and SQL Editor query, while hiding all upstream Turso URLs,
tokens, org slugs, and infrastructure topology.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Tuple

from app.config import Settings
from app.core.crypto import generate_short_id
from app.core.rate_limit import ConcurrencyGuard, SlidingWindowRateLimiter
from app.core.timezone import utc_now_iso
from app.db.client import QueryResult
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.quota_engine import EffectiveEntitlements, QuotaEngine
from app.services.security_audit import SecurityAuditService
from app.services.sql_guard import StatementKind, analyze_single_statement
from app.services.token_service import TokenService


class GatewayService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        tokens: TokenService,
        quota: QuotaEngine,
        rate_limiter: SlidingWindowRateLimiter,
        concurrency: ConcurrencyGuard,
        audit: SecurityAuditService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.tokens = tokens
        self.quota = quota
        self.rate_limiter = rate_limiter
        self.concurrency = concurrency
        self.audit = audit
        # Track active write queries per db_id so expiry backup can cleanly wait for in-flight writes
        self._inflight_writes: Dict[str, int] = {}
        self._inflight_lock = asyncio.Lock()

    @asynccontextmanager
    async def track_write(self, db_id: str) -> AsyncIterator[None]:
        async with self._inflight_lock:
            self._inflight_writes[db_id] = self._inflight_writes.get(db_id, 0) + 1
        try:
            yield
        finally:
            async with self._inflight_lock:
                cur = self._inflight_writes.get(db_id, 1) - 1
                if cur <= 0:
                    self._inflight_writes.pop(db_id, None)
                else:
                    self._inflight_writes[db_id] = cur

    async def wait_inflight_writes(self, db_id: str, timeout_s: float = 10.0) -> None:
        """Wait until all active write queries on a database have finished (Section XI step 2)."""
        deadline = asyncio.get_event_loop().time() + timeout_s
        while asyncio.get_event_loop().time() < deadline:
            async with self._inflight_lock:
                if self._inflight_writes.get(db_id, 0) == 0:
                    return
            await asyncio.sleep(0.05)

    def branded_database_url(self, db_id: str) -> str:
        return f"{self.settings.database_api_base_url}/v1/database/{db_id}"

    async def execute_with_api_token(
        self,
        *,
        db_id: str,
        raw_token: str,
        statements: List[Tuple[str, Optional[Sequence[Any]]]],
        transactional: bool,
        client_ip: str,
        request_id: str,
    ) -> Dict[str, Any]:
        # STEP 1: Authenticate API Token (hash lookup, expiry, revocation, IP allowlist)
        token_info = await self.tokens.verify_token(raw_token, client_ip)
        user_id = token_info["user_id"]

        # STEP 2: Verify token database scope & database ownership
        allowed_dbs = token_info.get("allowed_db_ids")
        if allowed_dbs is not None and db_id not in allowed_dbs:
            await self.audit.log_security(
                event_type="GATEWAY_TOKEN_DB_SCOPE_DENIED",
                severity="WARN",
                user_id=user_id,
                ip_address=client_ip,
                request_id=request_id,
                details={"db_id": db_id},
            )
            raise DatarinError(
                ErrorCode.TOKEN_SCOPE_DENIED,
                "API Token không có quyền truy cập database này.",
                status_code=403,
            )

        # Update token last_used_at asynchronously (best-effort)
        await self.db.system_db.execute(
            "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
            [utc_now_iso(), token_info["id"]],
        )

        return await self._execute_pipeline(
            db_id=db_id,
            user_id=user_id,
            permission=token_info["permission"],
            statements=statements,
            transactional=transactional,
            client_ip=client_ip,
            request_id=request_id,
            record_history=True,
        )

    async def execute_for_dashboard_user(
        self,
        *,
        db_id: str,
        user_id: str,
        statements: List[Tuple[str, Optional[Sequence[Any]]]],
        transactional: bool,
        client_ip: str,
        request_id: str,
        record_history: bool = True,
    ) -> Dict[str, Any]:
        """Same strict ownership/quota/SQL-guard pipeline for authenticated Dashboard SQL Editor."""
        return await self._execute_pipeline(
            db_id=db_id,
            user_id=user_id,
            permission="READ_WRITE",
            statements=statements,
            transactional=transactional,
            client_ip=client_ip,
            request_id=request_id,
            record_history=record_history,
        )

    async def _execute_pipeline(
        self,
        *,
        db_id: str,
        user_id: str,
        permission: str,
        statements: List[Tuple[str, Optional[Sequence[Any]]]],
        transactional: bool,
        client_ip: str,
        request_id: str,
        record_history: bool,
    ) -> Dict[str, Any]:
        # STEP 2 (cont.): Verify DB exists and belongs strictly to user_id (anti-IDOR / anti-cross-tenant)
        db_res = await self.db.system_db.execute(
            """
            SELECT d.*, s.provider_mode, s.status AS source_status
            FROM customer_databases d
            JOIN turso_sources s ON s.id = d.source_id
            WHERE d.id = ? AND d.status != 'DELETED'
            LIMIT 1
            """,
            [db_id],
        )
        db_row = db_res.first_dict()
        if not db_row or db_row["user_id"] != user_id:
            await self.audit.log_security(
                event_type="GATEWAY_CROSS_TENANT_OR_MISSING_DB",
                severity="HIGH" if db_row else "INFO",
                user_id=user_id,
                ip_address=client_ip,
                request_id=request_id,
                details={"db_id": db_id},
            )
            raise DatarinError(
                ErrorCode.DATABASE_NOT_FOUND,
                "Không tìm thấy database hoặc bạn không có quyền truy cập.",
                status_code=404,
            )

        # STEP 3: Check account status
        u_res = await self.db.auth_db.execute(
            "SELECT id, status FROM users WHERE id = ? LIMIT 1", [user_id]
        )
        user_row = u_res.first_dict()
        if not user_row or user_row["status"] != "ACTIVE":
            raise DatarinError(
                ErrorCode.ACCOUNT_SUSPENDED,
                "Tài khoản không ở trạng thái hoạt động.",
                status_code=403,
            )

        # STEP 4: Check subscription validity & expiry
        ent: Optional[EffectiveEntitlements] = await self.quota.get_active_entitlements(user_id)
        if not ent:
            raise DatarinError(ErrorCode.PLAN_REQUIRED, "Tài khoản chưa kích hoạt gói dịch vụ.", 403)
        if ent.status != "ACTIVE":
            raise DatarinError(
                ErrorCode.PLAN_EXPIRED,
                "Gói dịch vụ đã hết hạn. Vui lòng gia hạn hoặc khôi phục từ bản sao lưu Telegram.",
                status_code=403,
            )

        # Check database lock states (expiry / backup / restore)
        if db_row["status"] in ("EXPIRED_LOCKED", "BACKING_UP", "GRACE_RETENTION", "RESTORING"):
            raise DatarinError(
                ErrorCode.DATABASE_LOCKED,
                f"Database hiện đang bị khóa tạm thời (trạng thái: {db_row['status']}).",
                status_code=423,
            )
        if db_row["source_status"] in ("OFFLINE", "MAINTENANCE"):
            raise DatarinError(
                ErrorCode.DATABASE_UNAVAILABLE,
                "Cụm lưu trữ database đang bảo trì hoặc tạm gián đoạn.",
                status_code=503,
            )

        # STEP 6a: Rate Limit (plan RPS)
        allowed_rps, remaining_rps, retry_after = await self.rate_limiter.allow(
            f"gw:user:{user_id}", ent.rate_limit_rps, 1.0
        )
        if not allowed_rps:
            raise DatarinError(
                ErrorCode.RATE_LIMITED,
                f"Vượt quá giới hạn {ent.rate_limit_rps} request/giây của gói {ent.plan_code}.",
                status_code=429,
                details={"retry_after_seconds": round(retry_after, 2)},
            )

        # Validate batch limits
        if not statements or len(statements) > self.settings.max_gateway_batch_size:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                f"Số câu lệnh trong một batch phải từ 1 đến {self.settings.max_gateway_batch_size}.",
                status_code=400,
            )

        # STEP 8 (before dispatch) & STEP 5: Analyze SQL security + check read/write permission
        analyzed = []
        has_read = False
        has_write = False
        has_cleanup = False
        for sql_text, params in statements:
            info = analyze_single_statement(
                sql_text,
                max_sql_bytes=self.settings.max_gateway_sql_bytes,
                max_recursive_limit=self.settings.max_gateway_result_rows,
                allow_tx_control=False,
            )
            analyzed.append((info, params))
            if info.kind == StatementKind.READ:
                has_read = True
            elif info.kind == StatementKind.WRITE:
                has_write = True
            elif info.kind == StatementKind.CLEANUP:
                has_cleanup = True

        mutates = has_write or has_cleanup

        # STEP 5: Permission & DB mode check
        if mutates and permission == "READ_ONLY":
            raise DatarinError(
                ErrorCode.ACCESS_DENIED,
                "API Token chỉ có quyền đọc (READ_ONLY), không thể thực hiện thao tác ghi.",
                status_code=403,
            )
        if mutates and db_row["status"] == "READ_ONLY_QUOTA":
            raise DatarinError(
                ErrorCode.DATABASE_READ_ONLY,
                "Database đang ở chế độ chỉ đọc do hết hạn mức dòng ghi.",
                status_code=403,
            )
        if has_write and db_row["status"] == "STORAGE_FULL":
            raise DatarinError(
                ErrorCode.STORAGE_QUOTA_EXCEEDED,
                "Database đã đầy dung lượng. Chỉ cho phép đọc, xuất dữ liệu hoặc xóa/VACUUM để giải phóng dung lượng.",
                status_code=429,
            )

        # STEP 7: Atomic pre-flight quota check & reservation (anti-race-condition)
        res_r, res_w = await self.quota.preflight_reserve(
            user_id=user_id,
            ent=ent,
            needs_read=has_read or (not mutates),
            needs_write=mutates,
            is_cleanup=(has_cleanup and not has_write),
            est_reads=sum(1 for info, _ in analyzed if info.kind == StatementKind.READ) or (1 if not mutates else 0),
            est_writes=sum(1 for info, _ in analyzed if info.kind in (StatementKind.WRITE, StatementKind.CLEANUP)),
        )

        # STEP 6b & STEP 9: Concurrency guard & dispatch to isolated customer DB
        reconciled = False
        try:
            async with self.concurrency.acquire(user_id, timeout=2.0) as ok_conc:
                if not ok_conc:
                    raise DatarinError(
                        ErrorCode.CONCURRENCY_LIMITED,
                        "Quá nhiều truy vấn đồng thời đang chạy. Vui lòng thử lại sau giây lát.",
                        status_code=429,
                    )

                cust_client = self.db.get_customer_client(
                    db_id=db_id,
                    remote_hostname_enc=db_row["remote_hostname_enc"],
                    remote_rw_token_enc=db_row["remote_rw_token_enc"],
                    remote_ro_token_enc=db_row["remote_ro_token_enc"],
                    provider_mode=db_row["provider_mode"],
                )

                # Use engine-level read-only token whenever the operation does not mutate
                use_engine_ro = (permission == "READ_ONLY") or (not mutates)
                clean_stmts = [(info.sql, params) for info, params in analyzed]

                if mutates:
                    async with self.track_write(db_id):
                        raw_results = await cust_client.execute_batch(
                            clean_stmts,
                            transactional=transactional and len(clean_stmts) > 1,
                            read_only=False,
                            timeout_s=self.settings.max_gateway_query_timeout_s,
                            max_rows=self.settings.max_gateway_result_rows,
                        )
                        measured_storage = await cust_client.get_storage_bytes()
                else:
                    raw_results = await cust_client.execute_batch(
                        clean_stmts,
                        transactional=False,
                        read_only=use_engine_ro,
                        timeout_s=self.settings.max_gateway_query_timeout_s,
                        max_rows=self.settings.max_gateway_result_rows,
                    )
                    measured_storage = None

            # STEP 10: Collect & normalize engine metrics + check result payload size
            serialized_results: List[Dict[str, Any]] = []
            total_rows_read = 0
            total_rows_written = 0
            total_rows_returned = 0
            total_duration_ms = 0.0
            metrics_source = "turso_hrana_v2"
            engine_exact = True

            for (info, _), qr in zip(analyzed, raw_results):
                total_rows_read += qr.rows_read
                total_rows_written += qr.rows_written
                total_rows_returned += qr.rows_returned
                total_duration_ms += qr.duration_ms
                metrics_source = qr.metrics_source
                engine_exact = engine_exact and qr.engine_metrics_exact
                serialized_results.append(
                    {
                        "columns": qr.columns,
                        "rows": qr.rows,
                        "rows_returned": qr.rows_returned,
                        "rows_read": qr.rows_read,
                        "rows_written": qr.rows_written,
                        "affected_row_count": qr.affected_row_count,
                        "last_insert_rowid": qr.last_insert_rowid,
                        "duration_ms": qr.duration_ms,
                        "statement_kind": info.kind.value,
                    }
                )

            payload_bytes = len(json.dumps(serialized_results, default=str).encode("utf-8"))
            if payload_bytes > self.settings.max_gateway_result_bytes:
                raise DatarinError(
                    ErrorCode.RESULT_TOO_LARGE,
                    "Kích thước dữ liệu trả về vượt quá giới hạn cho phép (5 MB). Vui lòng phân trang bằng LIMIT/OFFSET.",
                    status_code=413,
                )

            await self.quota.record_usage(
                user_id=user_id,
                db_id=db_id,
                ent=ent,
                rows_read=total_rows_read,
                rows_written=total_rows_written,
                rows_returned=total_rows_returned,
                api_requests=1,
                bytes_transferred=payload_bytes,
                latency_ms=total_duration_ms,
                measured_db_storage_bytes=measured_storage,
                release_reserved_reads=res_r,
                release_reserved_writes=res_w,
            )
            reconciled = True
        finally:
            if not reconciled:
                await self.quota.release_reservation(user_id, res_r, res_w)

        # Optional query history (respects per-DB toggle; truncates & avoids storing bind params/secrets)
        if record_history and db_row.get("query_history_enabled"):
            first_info = analyzed[0][0]
            preview = first_info.sql.replace("\n", " ")[:180]
            await self.db.system_db.execute(
                """
                INSERT INTO query_history (
                    id, user_id, db_id, sql_preview, statement_kind, status,
                    duration_ms, rows_read, rows_written, rows_returned, created_at
                ) VALUES (?, ?, ?, ?, ?, 'OK', ?, ?, ?, ?, ?)
                """,
                [
                    generate_short_id("qh"),
                    user_id,
                    db_id,
                    preview,
                    first_info.kind.value,
                    round(total_duration_ms, 3),
                    total_rows_read,
                    total_rows_written,
                    total_rows_returned,
                    utc_now_iso(),
                ],
            )

        # STEP 11: Return strictly normalized branded response (zero upstream leakage)
        return {
            "ok": True,
            "database_id": db_id,
            "request_id": request_id,
            "results": serialized_results,
            "metrics": {
                "rows_read": total_rows_read,
                "rows_written": total_rows_written,
                "rows_returned": total_rows_returned,
                "api_requests": 1,
                "duration_ms": round(total_duration_ms, 3),
                "bytes_transferred": payload_bytes,
                "metrics_source": metrics_source,
                "engine_metrics_exact": engine_exact,
                "rate_limit_remaining": remaining_rps,
            },
        }
