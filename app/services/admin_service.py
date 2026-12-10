"""Admin Panel Service (Section XVII).

Provides complete administrative visibility and controls with strict RBAC
(OWNER > ADMIN > SUPPORT), audit logging, zero plaintext secret exposure,
and real-time SQL-aggregated metrics (zero fabricated revenue or stats).
"""

from __future__ import annotations

import os
from datetime import timedelta
from typing import Any, Dict, List, Optional

from app.core.crypto import generate_short_id
from app.core.timezone import VN_TZ, utc_now, utc_now_iso, vn_date_bounds_utc
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.billing_service import BillingService
from app.services.security_audit import SecurityAuditService
from app.services.task_queue import TaskQueueService
from app.services.token_service import TokenService
from app.services.turso_platform import TursoPlatformService


class AdminService:
    def __init__(
        self,
        db: DatabaseManager,
        billing: BillingService,
        turso_pool: TursoPlatformService,
        tokens: TokenService,
        tasks: TaskQueueService,
        audit: SecurityAuditService,
    ) -> None:
        self.db = db
        self.billing = billing
        self.turso_pool = turso_pool
        self.tokens = tokens
        self.tasks = tasks
        self.audit = audit

    async def get_overview_kpis(self) -> Dict[str, Any]:
        """Compute genuine platform KPIs across Turso 01, 02, and 03 (no fake numbers)."""
        now_iso = utc_now_iso()
        # Users metrics (Turso 01)
        u_total = int((await self.db.auth_db.execute("SELECT COUNT(*) FROM users WHERE status != 'DELETED'")).rows[0][0])
        u_active = int((await self.db.auth_db.execute("SELECT COUNT(*) FROM users WHERE status = 'ACTIVE'")).rows[0][0])

        # Subscription metrics (Turso 02)
        free_users = int(
            (
                await self.db.billing_db.execute(
                    "SELECT COUNT(DISTINCT user_id) FROM subscriptions WHERE plan_code = 'FREE' AND status = 'ACTIVE' AND expires_at > ?",
                    [now_iso],
                )
            ).rows[0][0]
        )
        paid_users = int(
            (
                await self.db.billing_db.execute(
                    "SELECT COUNT(DISTINCT user_id) FROM subscriptions WHERE plan_code != 'FREE' AND status = 'ACTIVE' AND expires_at > ?",
                    [now_iso],
                )
            ).rows[0][0]
        )

        # Real revenue (VN calendar day, month, year) from paid DEPOSIT + plan/addon spend
        day_start, day_end = vn_date_bounds_utc(0)
        now_vn = utc_now().astimezone(VN_TZ)
        month_start_utc = now_vn.replace(day=1, hour=0, minute=0, second=0, microsecond=0).astimezone(
            utc_now().tzinfo
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        year_start_utc = now_vn.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0).astimezone(
            utc_now().tzinfo
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        async def _rev_since(start_iso: str, end_iso: Optional[str] = None) -> int:
            if end_iso:
                r = await self.db.billing_db.execute(
                    "SELECT COALESCE(SUM(amount_vnd), 0) FROM orders WHERE status = 'PAID' AND order_type != 'TOPUP' AND paid_at >= ? AND paid_at < ?",
                    [start_iso, end_iso],
                )
            else:
                r = await self.db.billing_db.execute(
                    "SELECT COALESCE(SUM(amount_vnd), 0) FROM orders WHERE status = 'PAID' AND order_type != 'TOPUP' AND paid_at >= ?",
                    [start_iso],
                )
            return int(r.rows[0][0] or 0)

        async def _dep_since(start_iso: str) -> int:
            r = await self.db.billing_db.execute(
                "SELECT COALESCE(SUM(amount_vnd), 0) FROM transactions WHERE tx_type = 'DEPOSIT' AND created_at >= ?",
                [start_iso],
            )
            return int(r.rows[0][0] or 0)

        rev_day = await _rev_since(day_start, day_end)
        rev_month = await _rev_since(month_start_utc)
        rev_year = await _rev_since(year_start_utc)
        deposits_month = await _dep_since(month_start_utc)

        # Database & Quota metrics (Turso 03)
        db_agg = (
            await self.db.system_db.execute(
                """
                SELECT COUNT(*),
                       COALESCE(SUM(storage_bytes_used), 0),
                       COALESCE(SUM(rows_read_total), 0),
                       COALESCE(SUM(rows_written_total), 0),
                       COALESCE(SUM(requests_total), 0)
                FROM customer_databases WHERE status != 'DELETED'
                """
            )
        ).rows[0]

        pending_tasks = int(
            (await self.db.system_db.execute("SELECT COUNT(*) FROM task_queue WHERE status IN ('PENDING', 'FAILED')")).rows[0][0]
        )
        cfg_rows = (await self.db.system_db.execute("SELECT key, value FROM system_config WHERE is_secret = 0")).rows
        cfg = {r[0]: r[1] for r in cfg_rows}

        return {
            "users": {
                "total": u_total,
                "active": u_active,
                "free_active": free_users,
                "paid_active": paid_users,
            },
            "databases": {
                "total": int(db_agg[0] or 0),
                "total_storage_bytes": int(db_agg[1] or 0),
                "total_storage_mb": round(int(db_agg[1] or 0) / (1024 * 1024), 3),
                "total_rows_read": int(db_agg[2] or 0),
                "total_rows_written": int(db_agg[3] or 0),
                "total_requests": int(db_agg[4] or 0),
            },
            "revenue_vnd": {
                "today": rev_day,
                "month": rev_month,
                "year": rev_year,
                "deposits_month": deposits_month,
            },
            "operations": {
                "pending_tasks": pending_tasks,
                "free_plan_enabled": cfg.get("free_plan_enabled", "true") == "true",
                "maintenance_mode": cfg.get("maintenance_mode", "false") == "true",
                "maintenance_message": cfg.get("maintenance_message", ""),
            },
        }

    async def get_system_health(self) -> Dict[str, Any]:
        auth_ok, auth_ms, auth_err = await self.db.auth_db.health_check()
        bill_ok, bill_ms, bill_err = await self.db.billing_db.health_check()
        sys_ok, sys_ms, sys_err = await self.db.system_db.health_check()
        sources = await self.turso_pool.list_sources_public()

        ram_mb = None
        try:
            import psutil

            ram_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
        except Exception:
            pass

        overall = "HEALTHY" if (auth_ok and bill_ok and sys_ok) else "DEGRADED"
        return {
            "status": overall,
            "timestamp_utc": utc_now_iso(),
            "process_rss_mb": ram_mb,
            "management_databases": {
                "turso_01_auth": {"ok": auth_ok, "latency_ms": auth_ms, "error": auth_err},
                "turso_02_billing": {"ok": bill_ok, "latency_ms": bill_ms, "error": bill_err},
                "turso_03_system": {"ok": sys_ok, "latency_ms": sys_ms, "error": sys_err},
            },
            "customer_sources": {
                "total": len(sources),
                "active": sum(1 for s in sources if s["status"] == "ACTIVE"),
                "full": sum(1 for s in sources if s["status"] == "FULL"),
                "maintenance": sum(1 for s in sources if s["status"] == "MAINTENANCE"),
                "offline": sum(1 for s in sources if s["status"] == "OFFLINE"),
                "draining": sum(1 for s in sources if s["status"] == "DRAINING"),
            },
        }

    async def list_users(self, search: str = "", limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        safe_lim = min(100, max(1, limit))
        safe_off = max(0, offset)
        if search and search.strip():
            like = f"%{search.strip()}%"
            res = await self.db.auth_db.execute(
                """
                SELECT id, email, username, role, status, totp_enabled,
                       telegram_id, telegram_username, free_plan_claimed,
                       free_override_approved_by, last_login_ip, last_login_at, created_at
                FROM users
                WHERE email LIKE ? OR username LIKE ? OR id LIKE ?
                ORDER BY created_at DESC LIMIT ? OFFSET ?
                """,
                [like, like, like, safe_lim, safe_off],
            )
        else:
            res = await self.db.auth_db.execute(
                """
                SELECT id, email, username, role, status, totp_enabled,
                       telegram_id, telegram_username, free_plan_claimed,
                       free_override_approved_by, last_login_ip, last_login_at, created_at
                FROM users
                ORDER BY created_at DESC LIMIT ? OFFSET ?
                """,
                [safe_lim, safe_off],
            )
        users = res.to_dicts()
        # Hydrate wallets cleanly
        for u in users:
            w = await self.billing.get_wallet(u["id"])
            u["balance_vnd"] = int(w["balance_vnd"])
        return users

    async def update_user_role_or_status(
        self,
        *,
        target_user_id: str,
        role: Optional[str],
        status: Optional[str],
        approve_free_override: Optional[bool],
        actor_id: str,
        actor_role: str,
        ip_address: str,
        request_id: str,
    ) -> Dict[str, Any]:
        u_res = await self.db.auth_db.execute("SELECT * FROM users WHERE id = ?", [target_user_id])
        target = u_res.first_dict()
        if not target:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy người dùng.", 404)

        updates: List[str] = []
        params: List[Any] = []
        before = {"role": target["role"], "status": target["status"]}

        if role is not None:
            r_up = role.upper()
            if r_up not in {"OWNER", "ADMIN", "SUPPORT", "USER"}:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Role không hợp lệ.", 400)
            if actor_role != "OWNER":
                raise DatarinError(ErrorCode.ACCESS_DENIED, "Chỉ OWNER mới được phép thay đổi phân quyền.", 403)
            updates.append("role = ?")
            params.append(r_up)

        if status is not None:
            s_up = status.upper()
            if s_up not in {"ACTIVE", "SUSPENDED", "LOCKED"}:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Trạng thái tài khoản không hợp lệ.", 400)
            if target["role"] == "OWNER" and actor_role != "OWNER":
                raise DatarinError(ErrorCode.ACCESS_DENIED, "Không thể thay đổi trạng thái của OWNER.", 403)
            updates.append("status = ?")
            params.append(s_up)

        if approve_free_override is not None:
            updates.append("free_override_approved_by = ?")
            params.append(actor_id if approve_free_override else None)

        if updates:
            updates.append("updated_at = ?")
            params.append(utc_now_iso())
            params.append(target_user_id)
            await self.db.auth_db.execute(
                f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params
            )
            await self.audit.log_audit(
                actor_id=actor_id,
                actor_role=actor_role,
                action="UPDATE_USER_ACCESS",
                target_type="user",
                target_id=target_user_id,
                before=before,
                after={"role": role or target["role"], "status": status or target["status"], "free_override": approve_free_override},
                ip_address=ip_address,
                request_id=request_id,
            )

        updated = (await self.db.auth_db.execute(
            "SELECT id, email, username, role, status, free_override_approved_by FROM users WHERE id = ?",
            [target_user_id],
        )).first_dict()
        return updated or {}

    async def update_plan(
        self,
        *,
        plan_code: str,
        fields: Dict[str, Any],
        actor_id: str,
        actor_role: str,
        ip_address: str,
        request_id: str,
    ) -> Dict[str, Any]:
        """Edit plan pricing/resources. Existing paid subscriptions retain their snapshotted entitlements!"""
        code = plan_code.upper()
        p_res = await self.db.billing_db.execute("SELECT * FROM plans WHERE code = ?", [code])
        before = p_res.first_dict()
        if not before:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy gói dịch vụ.", 404)

        allowed = {
            "name", "price_vnd", "storage_mb", "rows_read_limit", "rows_written_limit",
            "max_databases", "max_tokens", "rate_limit_rps", "duration_days", "is_active", "is_public",
        }
        updates, params = [], []
        for k, v in fields.items():
            if k in allowed and v is not None:
                updates.append(f"{k} = ?")
                params.append(int(v) if k != "name" else str(v).strip())
        if updates:
            updates.append("updated_at = ?")
            params.append(utc_now_iso())
            params.append(code)
            await self.db.billing_db.execute(f"UPDATE plans SET {', '.join(updates)} WHERE code = ?", params)

        after = (await self.db.billing_db.execute("SELECT * FROM plans WHERE code = ?", [code])).first_dict()
        await self.audit.log_audit(
            actor_id=actor_id,
            actor_role=actor_role,
            action="UPDATE_PLAN",
            target_type="plan",
            target_id=code,
            before=before,
            after=after,
            ip_address=ip_address,
            request_id=request_id,
        )
        return after or {}

    async def update_addon(
        self, *, addon_code: str, price_vnd: Optional[int], quantity: Optional[int], is_active: Optional[bool],
        actor_id: str, actor_role: str, ip_address: str, request_id: str
    ) -> Dict[str, Any]:
        code = addon_code.upper()
        before = (await self.db.billing_db.execute("SELECT * FROM addon_catalog WHERE code = ?", [code])).first_dict()
        if not before:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy add-on.", 404)
        updates, params = [], []
        if price_vnd is not None:
            updates.append("price_vnd = ?")
            params.append(max(0, int(price_vnd)))
        if quantity is not None:
            updates.append("quantity = ?")
            params.append(max(1, int(quantity)))
        if is_active is not None:
            updates.append("is_active = ?")
            params.append(1 if is_active else 0)
        if updates:
            updates.append("updated_at = ?")
            params.append(utc_now_iso())
            params.append(code)
            await self.db.billing_db.execute(f"UPDATE addon_catalog SET {', '.join(updates)} WHERE code = ?", params)
        after = (await self.db.billing_db.execute("SELECT * FROM addon_catalog WHERE code = ?", [code])).first_dict()
        await self.audit.log_audit(
            actor_id=actor_id, actor_role=actor_role, action="UPDATE_ADDON",
            target_type="addon", target_id=code, before=before, after=after,
            ip_address=ip_address, request_id=request_id,
        )
        return after or {}

    async def create_coupon(
        self,
        *,
        code: str,
        discount_type: str,
        discount_value: int,
        min_order_vnd: int,
        max_discount_vnd: int,
        max_uses: int,
        valid_days: int,
        actor_id: str,
        actor_role: str,
        ip_address: str,
        request_id: str,
    ) -> Dict[str, Any]:
        clean = (code or "").strip().upper()
        if len(clean) < 3 or len(clean) > 32:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Mã giảm giá phải từ 3–32 ký tự.", 400)
        dtype = discount_type.upper()
        if dtype not in {"PERCENT", "FIXED_VND"}:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Loại giảm giá phải là PERCENT hoặc FIXED_VND.", 400)
        now = utc_now_iso()
        until = (utc_now() + timedelta(days=max(1, int(valid_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        await self.db.billing_db.execute(
            """
            INSERT INTO coupons (
                code, discount_type, discount_value, min_order_vnd, max_discount_vnd,
                max_uses, used_count, valid_from, valid_until, is_active, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, 1, ?, ?)
            """,
            [clean, dtype, int(discount_value), int(min_order_vnd), int(max_discount_vnd), int(max_uses), now, until, actor_id, now],
        )
        await self.audit.log_audit(
            actor_id=actor_id, actor_role=actor_role, action="CREATE_COUPON",
            target_type="coupon", target_id=clean, after={"type": dtype, "value": discount_value},
            ip_address=ip_address, request_id=request_id,
        )
        return (await self.db.billing_db.execute("SELECT * FROM coupons WHERE code = ?", [clean])).first_dict() or {}

    async def set_system_config(
        self, *, key: str, value: str, actor_id: str, actor_role: str, ip_address: str, request_id: str
    ) -> Dict[str, Any]:
        allowed_keys = {
            "free_plan_enabled",
            "free_min_system_storage_mb",
            "maintenance_mode",
            "maintenance_message",
            "backup_retention_hours",
        }
        if key not in allowed_keys:
            raise DatarinError(ErrorCode.INVALID_REQUEST, f"Khóa cấu hình '{key}' không được phép thay đổi.", 400)
        if key == "backup_retention_hours" and int(value) < 72:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Thời gian lưu giữ database gốc tối thiểu là 72 giờ.", 400)
        now = utc_now_iso()
        await self.db.system_db.execute(
            """
            INSERT INTO system_config (key, value, is_secret, updated_by, updated_at)
            VALUES (?, ?, 0, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at
            """,
            [key, str(value), actor_id, now],
        )
        await self.audit.log_audit(
            actor_id=actor_id, actor_role=actor_role, action="UPDATE_SYSTEM_CONFIG",
            target_type="system_config", target_id=key, after={"value": value},
            ip_address=ip_address, request_id=request_id,
        )
        return {"key": key, "value": value, "updated_at": now}

    async def create_announcement(
        self, *, title: str, body: str, level: str, actor_id: str
    ) -> Dict[str, Any]:
        aid = generate_short_id("ann")
        now = utc_now_iso()
        lvl = level.upper() if level.upper() in {"INFO", "WARN", "CRITICAL", "MAINTENANCE"} else "INFO"
        await self.db.system_db.execute(
            """
            INSERT INTO announcements (id, title, body, level, is_active, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, ?)
            """,
            [aid, title.strip()[:120], body.strip()[:1000], lvl, actor_id, now, now],
        )
        return {"id": aid, "title": title, "body": body, "level": lvl, "created_at": now}

    async def list_admin_collections(self) -> Dict[str, Any]:
        orders = (await self.db.billing_db.execute("SELECT * FROM orders ORDER BY created_at DESC LIMIT 50")).to_dicts()
        txs = (await self.db.billing_db.execute("SELECT * FROM transactions ORDER BY created_at DESC LIMIT 50")).to_dicts()
        coupons = (await self.db.billing_db.execute("SELECT * FROM coupons ORDER BY created_at DESC LIMIT 50")).to_dicts()
        ips = (await self.db.auth_db.execute("SELECT * FROM ip_registry ORDER BY updated_at DESC LIMIT 50")).to_dicts()
        free_reviews = (await self.db.auth_db.execute("SELECT * FROM free_claim_history ORDER BY created_at DESC LIMIT 50")).to_dicts()
        sessions = (
            await self.db.auth_db.execute(
                "SELECT id, user_id, ip_address, device_label, is_revoked, created_at, last_seen_at, expires_at FROM sessions ORDER BY last_seen_at DESC LIMIT 50"
            )
        ).to_dicts()
        tokens = (
            await self.db.system_db.execute(
                "SELECT id, user_id, name, prefix, permission, expires_at, revoked_at, last_used_at, created_at FROM api_tokens ORDER BY created_at DESC LIMIT 50"
            )
        ).to_dicts()
        backups = (
            await self.db.system_db.execute(
                "SELECT id, user_id, db_id, db_name, trigger_type, status, storage_backend, total_parts, plain_size_bytes, encrypted_size_bytes, download_verified, restore_verified, retention_until, retry_count, last_error, created_at FROM backups ORDER BY created_at DESC LIMIT 50"
            )
        ).to_dicts()
        tasks = (await self.db.system_db.execute("SELECT * FROM task_queue ORDER BY created_at DESC LIMIT 50")).to_dicts()
        sec_logs = (await self.db.system_db.execute("SELECT * FROM security_logs ORDER BY created_at DESC LIMIT 80")).to_dicts()
        aud_logs = (await self.db.system_db.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 80")).to_dicts()
        announcements = (await self.db.system_db.execute("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 20")).to_dicts()

        return {
            "orders": orders,
            "transactions": txs,
            "coupons": coupons,
            "ip_registry": ips,
            "free_claim_history": free_reviews,
            "sessions": sessions,
            "api_tokens": tokens,
            "backups": backups,
            "task_queue": tasks,
            "security_logs": sec_logs,
            "audit_logs": aud_logs,
            "announcements": announcements,
        }
