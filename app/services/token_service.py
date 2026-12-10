"""API Token Management (Section X).

- 256-bit CSPRNG entropy (`db_live_<32 bytes urlsafe>`)
- Stored ONLY as HMAC-SHA256 hash; plaintext revealed once upon creation
- Supports READ_ONLY / READ_WRITE, database allowlist, IP/CIDR allowlist, expiry
- Immediate cache invalidation on revocation
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, List, Optional

from app.config import Settings
from app.core.cache import TTLCache
from app.core.crypto import generate_api_token, generate_short_id, hmac_sha256_hex
from app.core.timezone import parse_utc, utc_after_iso, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.quota_engine import QuotaEngine


class TokenService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        quota: QuotaEngine,
        cache: TTLCache,
    ) -> None:
        self.settings = settings
        self.db = db
        self.quota = quota
        self.cache = cache

    def hash_token(self, raw_token: str) -> str:
        return hmac_sha256_hex(self.settings.token_hash_secret, raw_token.strip())

    @staticmethod
    def _validate_ip_allowlist(allowed_ips: Optional[List[str]]) -> Optional[List[str]]:
        if not allowed_ips:
            return None
        cleaned: List[str] = []
        for entry in allowed_ips:
            s = entry.strip()
            if not s:
                continue
            try:
                # Accept single IP or CIDR network
                ipaddress.ip_network(s, strict=False)
                cleaned.append(s)
            except ValueError as exc:
                raise DatarinError(
                    ErrorCode.INVALID_REQUEST,
                    f"Địa chỉ IP/CIDR không hợp lệ: {s}",
                    status_code=400,
                ) from exc
        return cleaned or None

    @staticmethod
    def ip_matches_allowlist(client_ip: str, allowed_ips: Optional[List[str]]) -> bool:
        if not allowed_ips:
            return True
        try:
            addr = ipaddress.ip_address(client_ip)
        except ValueError:
            return False
        for entry in allowed_ips:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        return False

    async def create_token(
        self,
        *,
        user_id: str,
        name: str,
        permission: str,
        allowed_db_ids: Optional[List[str]] = None,
        allowed_ips: Optional[List[str]] = None,
        expires_in_days: Optional[int] = None,
    ) -> Dict[str, Any]:
        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(
                ErrorCode.PLAN_REQUIRED,
                "Bạn cần có gói dịch vụ đang hoạt động để tạo API Token.",
                status_code=403,
            )

        # Count non-revoked tokens against plan limit
        cnt_res = await self.db.system_db.execute(
            "SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL",
            [user_id],
        )
        cur_count = int(cnt_res.rows[0][0]) if cnt_res.rows else 0
        if cur_count >= ent.max_tokens:
            raise DatarinError(
                ErrorCode.QUOTA_EXCEEDED,
                f"Đã đạt giới hạn tối đa {ent.max_tokens} API Token của gói {ent.plan_code}.",
                status_code=403,
            )

        perm = (permission or "READ_ONLY").upper()
        if perm not in {"READ_ONLY", "READ_WRITE"}:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Quyền token phải là READ_ONLY hoặc READ_WRITE.", 400)

        # Verify ownership of any scoped database IDs
        scoped_dbs: Optional[List[str]] = None
        if allowed_db_ids:
            scoped_dbs = list(dict.fromkeys(d.strip() for d in allowed_db_ids if d.strip()))
            if scoped_dbs:
                placeholders = ",".join("?" for _ in scoped_dbs)
                own_res = await self.db.system_db.execute(
                    f"SELECT id FROM customer_databases WHERE user_id = ? AND status != 'DELETED' AND id IN ({placeholders})",
                    [user_id, *scoped_dbs],
                )
                owned = {r[0] for r in own_res.rows}
                if len(owned) != len(scoped_dbs):
                    raise DatarinError(
                        ErrorCode.ACCESS_DENIED,
                        "Một hoặc nhiều database được chọn không thuộc quyền sở hữu của bạn.",
                        status_code=403,
                    )

        clean_ips = self._validate_ip_allowlist(allowed_ips)
        expires_at = None
        if expires_in_days is not None and expires_in_days > 0:
            if expires_in_days > 365:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Thời hạn token tối đa 365 ngày.", 400)
            expires_at = utc_after_iso(days=int(expires_in_days))

        full_token, prefix = generate_api_token("db_live_")
        token_hash = self.hash_token(full_token)
        tid = generate_short_id("tok")
        now = utc_now_iso()

        await self.db.system_db.execute(
            """
            INSERT INTO api_tokens (
                id, user_id, name, prefix, token_hash, permission,
                allowed_db_ids_json, allowed_ips_json, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                tid,
                user_id,
                (name or "API Token").strip()[:60],
                prefix,
                token_hash,
                perm,
                json.dumps(scoped_dbs) if scoped_dbs else None,
                json.dumps(clean_ips) if clean_ips else None,
                expires_at,
                now,
            ],
        )

        return {
            "id": tid,
            "name": (name or "API Token").strip()[:60],
            "prefix": prefix,
            "token": full_token,  # Shown ONCE ONLY! Never persisted or returned again.
            "permission": perm,
            "allowed_db_ids": scoped_dbs,
            "allowed_ips": clean_ips,
            "expires_at": expires_at,
            "created_at": now,
            "warning": "Lưu token ngay bây giờ. Vì lý do bảo mật, token sẽ không bao giờ hiển thị đầy đủ lần thứ hai.",
        }

    async def list_tokens(self, user_id: str) -> List[Dict[str, Any]]:
        res = await self.db.system_db.execute(
            """
            SELECT id, name, prefix, permission, allowed_db_ids_json, allowed_ips_json,
                   expires_at, revoked_at, last_used_at, created_at
            FROM api_tokens
            WHERE user_id = ?
            ORDER BY created_at DESC
            """,
            [user_id],
        )
        items = []
        for row in res.to_dicts():
            items.append(
                {
                    "id": row["id"],
                    "name": row["name"],
                    "prefix": row["prefix"] + "••••••••",
                    "permission": row["permission"],
                    "allowed_db_ids": json.loads(row["allowed_db_ids_json"]) if row["allowed_db_ids_json"] else None,
                    "allowed_ips": json.loads(row["allowed_ips_json"]) if row["allowed_ips_json"] else None,
                    "expires_at": row["expires_at"],
                    "revoked_at": row["revoked_at"],
                    "is_active": row["revoked_at"] is None
                    and (row["expires_at"] is None or (parse_utc(row["expires_at"]) or utc_now()) > utc_now()),
                    "last_used_at": row["last_used_at"],
                    "created_at": row["created_at"],
                }
            )
        return items

    async def revoke_token(self, user_id: str, token_id: str, *, is_admin: bool = False) -> None:
        if is_admin:
            res = await self.db.system_db.execute(
                "SELECT id, token_hash FROM api_tokens WHERE id = ?", [token_id]
            )
        else:
            res = await self.db.system_db.execute(
                "SELECT id, token_hash FROM api_tokens WHERE id = ? AND user_id = ?",
                [token_id, user_id],
            )
        row = res.first_dict()
        if not row:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy API Token.", 404)

        await self.db.system_db.execute(
            "UPDATE api_tokens SET revoked_at = ? WHERE id = ?",
            [utc_now_iso(), token_id],
        )
        # Immediate cache invalidation so revoked token stops working right away
        self.cache.delete(f"tok:{row['token_hash']}")

    async def verify_token(self, raw_token: str, client_ip: str) -> Dict[str, Any]:
        if not raw_token or not raw_token.startswith("db_live_"):
            raise DatarinError(ErrorCode.INVALID_TOKEN, "API Token không hợp lệ.", 401)
        token_hash = self.hash_token(raw_token)
        cache_key = f"tok:{token_hash}"

        row = self.cache.get(cache_key)
        if row is None:
            res = await self.db.system_db.execute(
                "SELECT * FROM api_tokens WHERE token_hash = ? LIMIT 1",
                [token_hash],
            )
            row = res.first_dict()
            if not row:
                raise DatarinError(ErrorCode.INVALID_TOKEN, "API Token không hợp lệ.", 401)
            # Short 10s TTL (also evicted immediately on revoke_token)
            self.cache.set(cache_key, row, ttl=10.0)

        if row.get("revoked_at"):
            raise DatarinError(ErrorCode.TOKEN_REVOKED, "API Token đã bị thu hồi.", 401)

        if row.get("expires_at"):
            exp = parse_utc(row["expires_at"])
            if exp is not None and exp <= utc_now():
                raise DatarinError(ErrorCode.TOKEN_EXPIRED, "API Token đã hết hạn.", 401)

        allowed_ips = json.loads(row["allowed_ips_json"]) if row.get("allowed_ips_json") else None
        if not self.ip_matches_allowlist(client_ip, allowed_ips):
            raise DatarinError(
                ErrorCode.TOKEN_SCOPE_DENIED,
                "IP hiện tại không nằm trong danh sách IP được phép của token này.",
                status_code=403,
            )

        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "permission": row["permission"],
            "allowed_db_ids": json.loads(row["allowed_db_ids_json"]) if row.get("allowed_db_ids_json") else None,
        }
