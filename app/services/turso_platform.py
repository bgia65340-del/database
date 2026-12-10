"""Turso Customer Source Pool Manager (7 initial sources + runtime Admin onboarding).

Manages per-source capacity, commercial verification flags, health status,
and isolated customer database provisioning via Turso Platform API v1
(or isolated per-DB SQLite files in local dev/test mode).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import aiosqlite
import httpx

from app.config import Settings
from app.core.crypto import KeyRingCipher, generate_short_id
from app.core.http_client import SharedHTTPClient
from app.core.timezone import utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode

logger = logging.getLogger("datarin.turso_pool")

VALID_SOURCE_STATUSES = {"ACTIVE", "FULL", "MAINTENANCE", "OFFLINE", "DRAINING"}
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,48}$")


class TursoPlatformService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        http_pool: SharedHTTPClient,
        cipher: KeyRingCipher,
    ) -> None:
        self.settings = settings
        self.db = db
        self.http_pool = http_pool
        self.cipher = cipher

    @staticmethod
    def _validate_api_base_url(url: str) -> str:
        """SSRF guard: only permit official HTTPS Turso Platform API endpoints."""
        cleaned = (url or "https://api.turso.tech").strip().rstrip("/")
        if not cleaned.startswith("https://"):
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Turso API URL phải sử dụng giao thức HTTPS.",
                status_code=400,
            )
        from urllib.parse import urlparse

        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not (host == "api.turso.tech" or host.endswith(".turso.io")):
            raise DatarinError(
                ErrorCode.ACCESS_DENIED,
                "Chỉ cho phép kết nối tới endpoint chính thức của Turso (api.turso.tech / *.turso.io).",
                status_code=400,
            )
        return cleaned

    async def test_turso_credentials(
        self,
        *,
        org_slug: str,
        api_base_url: str,
        platform_token: str,
        provider_mode: str = "TURSO_CLOUD",
    ) -> Tuple[bool, str, Optional[int]]:
        """Verify live connectivity & permission to list/create databases on a Turso source."""
        if provider_mode == "LOCAL_SQLITE":
            if self.settings.is_production:
                return False, "LOCAL_SQLITE mode is disabled in production.", None
            return True, "Local isolated SQLite source ready.", 0

        safe_base = self._validate_api_base_url(api_base_url)
        url = f"{safe_base}/v1/organizations/{org_slug}/databases"
        try:
            resp = await self.http_pool.client.get(
                url,
                headers={"Authorization": f"Bearer {platform_token}"},
                timeout=8.0,
            )
        except httpx.HTTPError as exc:
            return False, f"Network error contacting Turso API ({type(exc).__name__})", None

        if resp.status_code == 200:
            data = resp.json()
            dbs = data.get("databases", [])
            return True, "Connected successfully.", len(dbs)
        if resp.status_code in (401, 403):
            return False, "Turso API token rejected (401/403). Verify organization permissions.", None
        return False, f"Turso API returned HTTP {resp.status_code}.", None

    async def add_source(
        self,
        *,
        code: str,
        name: str,
        org_slug: str,
        group_name: str,
        api_base_url: str,
        platform_token: Optional[str],
        group_token: Optional[str],
        provider_mode: str,
        commercial_verified: bool,
        can_create_databases: bool,
        total_storage_mb: int,
        max_databases: int,
        rows_read_capacity: int,
        rows_written_capacity: int,
        actor_id: str,
    ) -> Dict[str, Any]:
        clean_code = (code or "").strip().lower()
        clean_org = (org_slug or "").strip().lower()
        if not SLUG_RE.match(clean_code) or not SLUG_RE.match(clean_org):
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Mã nguồn và org_slug chỉ được gồm chữ thường, số và dấu gạch ngang (2–49 ký tự).",
                status_code=400,
            )
        if provider_mode not in {"TURSO_CLOUD", "LOCAL_SQLITE"}:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "provider_mode không hợp lệ.", 400)
        if provider_mode == "LOCAL_SQLITE" and self.settings.is_production:
            raise DatarinError(
                ErrorCode.ACCESS_DENIED,
                "Không cho phép thêm nguồn LOCAL_SQLITE trong môi trường production.",
                status_code=403,
            )
        if provider_mode == "TURSO_CLOUD" and not platform_token:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Bắt buộc cung cấp Turso Platform API Token cho nguồn TURSO_CLOUD.",
                status_code=400,
            )

        safe_url = (
            self._validate_api_base_url(api_base_url)
            if provider_mode == "TURSO_CLOUD"
            else "https://api.turso.tech"
        )

        # Verify connection before saving
        ok, msg, existing_db_count = await self.test_turso_credentials(
            org_slug=clean_org,
            api_base_url=safe_url,
            platform_token=platform_token or "",
            provider_mode=provider_mode,
        )

        sid = generate_short_id("src")
        aad = f"turso_source:{sid}"
        plat_enc = self.cipher.encrypt_str(platform_token, aad=aad) if platform_token else None
        grp_enc = self.cipher.encrypt_str(group_token, aad=aad) if group_token else None

        now = utc_now_iso()
        conn_status = "HEALTHY" if ok else "UNREACHABLE"
        status = "ACTIVE" if (ok and commercial_verified and can_create_databases) else "OFFLINE"

        existing = await self.db.system_db.execute(
            "SELECT id FROM turso_sources WHERE code = ? LIMIT 1", [clean_code]
        )
        if existing.rows:
            raise DatarinError(ErrorCode.CONFLICT, "Mã nguồn Turso đã tồn tại.", 409)

        await self.db.system_db.execute(
            """
            INSERT INTO turso_sources (
                id, code, name, org_slug, group_name, api_base_url,
                platform_token_enc, group_token_enc, provider_mode,
                commercial_verified, can_create_databases,
                total_storage_mb, used_storage_mb, committed_storage_mb,
                max_databases, database_count,
                rows_read_capacity, rows_read_used,
                rows_written_capacity, rows_written_used,
                connection_status, status, provisioning_enabled,
                last_health_check_at, last_error, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, 0, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                sid,
                clean_code,
                name.strip()[:80],
                clean_org,
                (group_name or "default").strip()[:40],
                safe_url,
                plat_enc,
                grp_enc,
                provider_mode,
                1 if commercial_verified else 0,
                1 if can_create_databases else 0,
                max(64, int(total_storage_mb)),
                max(1, int(max_databases)),
                existing_db_count or 0,
                max(100_000, int(rows_read_capacity)),
                max(10_000, int(rows_written_capacity)),
                conn_status,
                status,
                1 if (ok and can_create_databases) else 0,
                now,
                None if ok else msg,
                actor_id,
                now,
                now,
            ],
        )
        return await self.get_source_public(sid)

    async def update_source(
        self,
        source_id: str,
        *,
        status: Optional[str] = None,
        provisioning_enabled: Optional[bool] = None,
        commercial_verified: Optional[bool] = None,
        can_create_databases: Optional[bool] = None,
        total_storage_mb: Optional[int] = None,
        max_databases: Optional[int] = None,
        rows_read_capacity: Optional[int] = None,
        rows_written_capacity: Optional[int] = None,
        platform_token: Optional[str] = None,
        group_token: Optional[str] = None,
        org_slug: Optional[str] = None,
        group_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        res = await self.db.system_db.execute("SELECT * FROM turso_sources WHERE id = ?", [source_id])
        src = res.first_dict()
        if not src:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy nguồn Turso.", 404)

        updates: List[str] = []
        params: List[Any] = []
        aad = f"turso_source:{source_id}"

        if status is not None:
            st = status.upper()
            if st not in VALID_SOURCE_STATUSES:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Trạng thái nguồn không hợp lệ.", 400)
            updates.append("status = ?")
            params.append(st)
        if provisioning_enabled is not None:
            updates.append("provisioning_enabled = ?")
            params.append(1 if provisioning_enabled else 0)
        if commercial_verified is not None:
            updates.append("commercial_verified = ?")
            params.append(1 if commercial_verified else 0)
        if can_create_databases is not None:
            updates.append("can_create_databases = ?")
            params.append(1 if can_create_databases else 0)
        if total_storage_mb is not None:
            updates.append("total_storage_mb = ?")
            params.append(max(64, int(total_storage_mb)))
        if max_databases is not None:
            updates.append("max_databases = ?")
            params.append(max(1, int(max_databases)))
        if rows_read_capacity is not None:
            updates.append("rows_read_capacity = ?")
            params.append(max(100_000, int(rows_read_capacity)))
        if rows_written_capacity is not None:
            updates.append("rows_written_capacity = ?")
            params.append(max(10_000, int(rows_written_capacity)))
        if org_slug is not None:
            updates.append("org_slug = ?")
            params.append(org_slug.strip().lower())
        if group_name is not None:
            updates.append("group_name = ?")
            params.append(group_name.strip())
        if platform_token:
            updates.append("platform_token_enc = ?")
            params.append(self.cipher.encrypt_str(platform_token, aad=aad))
        if group_token:
            updates.append("group_token_enc = ?")
            params.append(self.cipher.encrypt_str(group_token, aad=aad))

        if updates:
            updates.append("updated_at = ?")
            params.append(utc_now_iso())
            params.append(source_id)
            await self.db.system_db.execute(
                f"UPDATE turso_sources SET {', '.join(updates)} WHERE id = ?", params
            )
        return await self.get_source_public(source_id)

    async def list_sources_public(self) -> List[Dict[str, Any]]:
        """List sources for Admin Panel — strictly excludes encrypted/plaintext tokens."""
        res = await self.db.system_db.execute(
            """
            SELECT id, code, name, org_slug, group_name, api_base_url, provider_mode,
                   commercial_verified, can_create_databases,
                   total_storage_mb, used_storage_mb, committed_storage_mb,
                   max_databases, database_count,
                   rows_read_capacity, rows_read_used,
                   rows_written_capacity, rows_written_used,
                   connection_status, status, provisioning_enabled,
                   CASE WHEN platform_token_enc IS NOT NULL AND platform_token_enc != '' THEN 1 ELSE 0 END AS has_platform_token,
                   CASE WHEN group_token_enc IS NOT NULL AND group_token_enc != '' THEN 1 ELSE 0 END AS has_group_token,
                   last_health_check_at, last_error, created_at, updated_at
            FROM turso_sources
            ORDER BY code ASC
            """
        )
        return res.to_dicts()

    async def get_source_public(self, source_id: str) -> Dict[str, Any]:
        sources = await self.list_sources_public()
        for s in sources:
            if s["id"] == source_id:
                return s
        raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy nguồn Turso.", 404)

    async def health_check_source(self, source_id: str) -> Dict[str, Any]:
        res = await self.db.system_db.execute("SELECT * FROM turso_sources WHERE id = ?", [source_id])
        src = res.first_dict()
        if not src:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy nguồn Turso.", 404)

        token = ""
        if src.get("platform_token_enc"):
            token = self.cipher.decrypt_str(src["platform_token_enc"], aad=f"turso_source:{source_id}")

        ok, msg, _ = await self.test_turso_credentials(
            org_slug=src["org_slug"],
            api_base_url=src["api_base_url"],
            platform_token=token,
            provider_mode=src["provider_mode"],
        )
        now = utc_now_iso()
        conn_status = "HEALTHY" if ok else "UNREACHABLE"
        # NOTE: Never auto-delete or auto-migrate databases when a source becomes unhealthy!
        await self.db.system_db.execute(
            """
            UPDATE turso_sources
            SET connection_status = ?, last_health_check_at = ?, last_error = ?, updated_at = ?
            WHERE id = ?
            """,
            [conn_status, now, None if ok else msg, now, source_id],
        )
        return await self.get_source_public(source_id)

    async def check_cluster_capacity(self, required_storage_mb: int = 36, required_dbs: int = 1) -> bool:
        """Check whether at least one active, verified source can fulfill allocation."""
        res = await self.db.system_db.execute(
            """
            SELECT id, total_storage_mb, committed_storage_mb, max_databases, database_count,
                   rows_read_capacity, rows_read_used, rows_written_capacity, rows_written_used
            FROM turso_sources
            WHERE status = 'ACTIVE'
              AND provisioning_enabled = 1
              AND can_create_databases = 1
              AND commercial_verified = 1
              AND connection_status IN ('HEALTHY', 'UNKNOWN')
            ORDER BY (total_storage_mb - committed_storage_mb) DESC
            """
        )
        for src in res.to_dicts():
            avail_mb = src["total_storage_mb"] - src["committed_storage_mb"]
            avail_db = src["max_databases"] - src["database_count"]
            if avail_mb >= required_storage_mb and avail_db >= required_dbs:
                return True
        return False

    async def select_source_for_provisioning(self, required_storage_mb: int) -> Dict[str, Any]:
        """Select the healthiest customer source with sufficient headroom; auto-mark FULL if saturated."""
        res = await self.db.system_db.execute(
            """
            SELECT * FROM turso_sources
            WHERE status = 'ACTIVE'
              AND provisioning_enabled = 1
              AND can_create_databases = 1
              AND commercial_verified = 1
              AND connection_status IN ('HEALTHY', 'UNKNOWN')
            ORDER BY (CAST(database_count AS REAL) / NULLIF(max_databases, 0)) ASC,
                     (total_storage_mb - committed_storage_mb) DESC
            """
        )
        now = utc_now_iso()
        for src in res.to_dicts():
            avail_mb = src["total_storage_mb"] - src["committed_storage_mb"]
            avail_db = src["max_databases"] - src["database_count"]
            if avail_db <= 0 or avail_mb < 36:
                await self.db.system_db.execute(
                    "UPDATE turso_sources SET status = 'FULL', updated_at = ? WHERE id = ?",
                    [now, src["id"]],
                )
                continue
            if avail_mb >= required_storage_mb and avail_db >= 1:
                return src

        raise DatarinError(
            ErrorCode.CAPACITY_EXHAUSTED,
            "Hiện không còn cụm lưu trữ khả dụng để cấp phát database mới. Quản trị viên đã được thông báo.",
            status_code=503,
        )

    async def provision_isolated_database(
        self,
        *,
        db_id: str,
        remote_db_name: str,
        committed_storage_mb: int,
    ) -> Tuple[str, str, str, str]:
        """Provision a physically isolated database on a selected customer source.

        Returns (source_id, remote_hostname_enc, remote_rw_token_enc, remote_ro_token_enc).
        """
        src = await self.select_source_for_provisioning(committed_storage_mb)
        aad = f"customer_db:{db_id}"

        if src["provider_mode"] == "LOCAL_SQLITE":
            source_dir = self.db.customer_local_dir(src["code"])
            db_file = (source_dir / f"{remote_db_name}.sqlite").resolve()
            async with aiosqlite.connect(str(db_file)) as conn:
                await conn.execute("PRAGMA journal_mode = WAL;")
                await conn.execute("PRAGMA foreign_keys = ON;")
                await conn.commit()
            hostname_enc = self.cipher.encrypt_str(f"local://{db_file}", aad=aad)
            rw_enc = self.cipher.encrypt_str("local-rw", aad=aad)
            ro_enc = self.cipher.encrypt_str("local-ro", aad=aad)
        else:
            if not src.get("platform_token_enc"):
                raise DatarinError(
                    ErrorCode.DATABASE_UNAVAILABLE,
                    "Nguồn lưu trữ chưa có token quản trị hợp lệ.",
                    status_code=503,
                )
            plat_token = self.cipher.decrypt_str(
                src["platform_token_enc"], aad=f"turso_source:{src['id']}"
            )
            safe_base = self._validate_api_base_url(src["api_base_url"])
            org = src["org_slug"]
            headers = {"Authorization": f"Bearer {plat_token}", "Content-Type": "application/json"}

            # 1. Create isolated database on Turso Platform API
            create_url = f"{safe_base}/v1/organizations/{org}/databases"
            payload: Dict[str, Any] = {
                "name": remote_db_name,
                "group": src["group_name"] or "default",
                "size_limit": f"{committed_storage_mb}mb",
            }
            try:
                c_resp = await self.http_pool.client.post(
                    create_url, headers=headers, json=payload, timeout=15.0
                )
            except httpx.HTTPError as exc:
                logger.error("Turso provision network error on %s: %s", src["code"], type(exc).__name__)
                raise DatarinError(
                    ErrorCode.DATABASE_UNAVAILABLE,
                    "Không thể khởi tạo database mới trên cụm lưu trữ.",
                    status_code=503,
                ) from exc

            if c_resp.status_code not in (200, 201):
                logger.error("Turso create DB failed status=%s on %s", c_resp.status_code, src["code"])
                raise DatarinError(
                    ErrorCode.DATABASE_UNAVAILABLE,
                    "Cụm lưu trữ từ chối cấp phát database mới.",
                    status_code=503,
                )

            db_info = c_resp.json().get("database", {})
            hostname = db_info.get("Hostname") or f"{remote_db_name}-{org}.turso.io"

            # 2. Mint dedicated per-database RW and RO tokens (least privilege)
            tok_base = f"{safe_base}/v1/organizations/{org}/databases/{remote_db_name}/auth/tokens"
            rw_resp = await self.http_pool.client.post(
                f"{tok_base}?authorization=full-access", headers=headers, timeout=10.0
            )
            ro_resp = await self.http_pool.client.post(
                f"{tok_base}?authorization=read-only", headers=headers, timeout=10.0
            )
            if rw_resp.status_code != 200 or ro_resp.status_code != 200:
                raise DatarinError(
                    ErrorCode.DATABASE_UNAVAILABLE,
                    "Không thể tạo khóa truy cập riêng cho database.",
                    status_code=503,
                )
            rw_jwt = rw_resp.json()["jwt"]
            ro_jwt = ro_resp.json()["jwt"]

            hostname_enc = self.cipher.encrypt_str(f"https://{hostname}", aad=aad)
            rw_enc = self.cipher.encrypt_str(rw_jwt, aad=aad)
            ro_enc = self.cipher.encrypt_str(ro_jwt, aad=aad)

        # Increment source accounting atomically
        now = utc_now_iso()
        await self.db.system_db.execute(
            """
            UPDATE turso_sources
            SET database_count = database_count + 1,
                committed_storage_mb = committed_storage_mb + ?,
                updated_at = ?
            WHERE id = ?
            """,
            [committed_storage_mb, now, src["id"]],
        )
        return src["id"], hostname_enc, rw_enc, ro_enc

    async def destroy_isolated_database(
        self,
        *,
        db_row: Dict[str, Any],
        released_storage_mb: int = 0,
    ) -> None:
        """Delete the remote/local isolated database and decrement source accounting."""
        res = await self.db.system_db.execute(
            "SELECT * FROM turso_sources WHERE id = ?", [db_row["source_id"]]
        )
        src = res.first_dict()
        if not src:
            return

        aad = f"customer_db:{db_row['id']}"
        try:
            hostname = self.cipher.decrypt_str(db_row["remote_hostname_enc"], aad=aad)
        except Exception:
            hostname = ""

        if src["provider_mode"] == "LOCAL_SQLITE" or hostname.startswith("local://"):
            raw_path = hostname[len("local://") :] if hostname.startswith("local://") else hostname
            if raw_path:
                p = Path(raw_path)
                for suffix in ("", "-wal", "-shm"):
                    target = Path(str(p) + suffix)
                    if target.exists():
                        try:
                            target.unlink()
                        except OSError:
                            pass
        elif src.get("platform_token_enc"):
            plat_token = self.cipher.decrypt_str(
                src["platform_token_enc"], aad=f"turso_source:{src['id']}"
            )
            safe_base = self._validate_api_base_url(src["api_base_url"])
            del_url = f"{safe_base}/v1/organizations/{src['org_slug']}/databases/{db_row['remote_db_name']}"
            try:
                await self.http_pool.client.delete(
                    del_url, headers={"Authorization": f"Bearer {plat_token}"}, timeout=10.0
                )
            except httpx.HTTPError as exc:
                logger.warning("Remote Turso delete failed for %s: %s", db_row["id"], type(exc).__name__)

        now = utc_now_iso()
        await self.db.system_db.execute(
            """
            UPDATE turso_sources
            SET database_count = MAX(0, database_count - 1),
                committed_storage_mb = MAX(0, committed_storage_mb - ?),
                status = CASE WHEN status = 'FULL' THEN 'ACTIVE' ELSE status END,
                updated_at = ?
            WHERE id = ?
            """,
            [max(0, int(released_storage_mb)), now, src["id"]],
        )
