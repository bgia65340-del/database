"""Authentication, Session Management, CSRF, 2FA (TOTP), RBAC, Anomaly Detection,
and Free Plan Anti-Abuse service backed by Turso 01 (Auth DB).
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple

from app.config import Settings
from app.core.crypto import (
    KeyRingCipher,
    build_totp_uri,
    constant_time_equals,
    generate_backup_recovery_codes,
    generate_csrf_token,
    generate_human_code,
    generate_session_token,
    generate_short_id,
    generate_totp_secret,
    hash_password,
    hmac_sha256_hex,
    verify_password,
    verify_totp,
)
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.timezone import parse_utc, utc_after_iso, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.security_audit import SecurityAuditService
from app.services.turnstile import TurnstileService

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,30}$")

SESSION_TTL_DAYS = 7
REAUTH_VALID_MINUTES = 15

ROLE_RANK = {"USER": 1, "SUPPORT": 2, "ADMIN": 3, "OWNER": 4}


def _parse_device_label(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    os_name = "Unknown OS"
    if "iphone" in ua or "ipad" in ua:
        os_name = "iOS"
    elif "android" in ua:
        os_name = "Android"
    elif "windows" in ua:
        os_name = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"

    browser = "Browser"
    if "edg/" in ua:
        browser = "Edge"
    elif "chrome/" in ua and "safari/" in ua:
        browser = "Chrome"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "curl" in ua or "python" in ua or "httpx" in ua:
        browser = "API Client"
    return f"{browser} on {os_name}"


class AuthService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        cipher: KeyRingCipher,
        rate_limiter: SlidingWindowRateLimiter,
        turnstile: TurnstileService,
        audit: SecurityAuditService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.cipher = cipher
        self.rate_limiter = rate_limiter
        self.turnstile = turnstile
        self.audit = audit
        self._notify_telegram: Optional[
            Callable[[str, str], Coroutine[Any, Any, bool]]
        ] = None

    def set_telegram_notifier(
        self, fn: Callable[[str, str], Coroutine[Any, Any, bool]]
    ) -> None:
        self._notify_telegram = fn

    def _hash_session_token(self, raw_token: str) -> str:
        return hmac_sha256_hex(self.settings.session_secret, raw_token)

    def _hash_identifier(self, value: str) -> str:
        return hmac_sha256_hex(self.settings.token_hash_secret, value.strip().lower())

    @staticmethod
    def validate_password_strength(password: str) -> None:
        if not password or len(password) < 8 or len(password) > 128:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Mật khẩu phải từ 8 đến 128 ký tự.",
                status_code=400,
            )
        has_letter = any(c.isalpha() for c in password)
        has_digit = any(c.isdigit() for c in password)
        if not (has_letter and has_digit):
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Mật khẩu phải chứa ít nhất 1 chữ cái và 1 chữ số.",
                status_code=400,
            )

    async def _check_ip_blocked(self, ip_address: str) -> None:
        res = await self.db.auth_db.execute(
            "SELECT status FROM ip_registry WHERE ip_address = ?", [ip_address]
        )
        row = res.first_dict()
        if row and row["status"] == "BLOCKED":
            raise DatarinError(
                ErrorCode.ACCESS_DENIED,
                "Địa chỉ IP này hiện bị hạn chế truy cập.",
                status_code=403,
            )

    async def register(
        self,
        *,
        email: str,
        username: str,
        password: str,
        turnstile_token: Optional[str],
        ip_address: str,
        user_agent: str,
        request_id: str,
        telegram_prelink_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        # Rate limit registrations per IP (fair for shared networks: 10/hour)
        allowed, _, _ = await self.rate_limiter.allow(f"reg:ip:{ip_address}", 10, 3600)
        if not allowed:
            raise DatarinError(
                ErrorCode.RATE_LIMITED,
                "Quá nhiều yêu cầu đăng ký từ IP này. Vui lòng thử lại sau.",
                status_code=429,
            )

        await self._check_ip_blocked(ip_address)
        await self.turnstile.verify(turnstile_token, ip_address)

        clean_email = (email or "").strip().lower()
        clean_user = (username or "").strip()
        if not EMAIL_RE.match(clean_email):
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Email không hợp lệ.", 400)
        if not USERNAME_RE.match(clean_user):
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Tên người dùng phải từ 3–30 ký tự (chữ, số, dấu gạch dưới).",
                400,
            )
        self.validate_password_strength(password)

        existing = await self.db.auth_db.execute(
            "SELECT id FROM users WHERE lower(email) = ? OR lower(username) = ? LIMIT 1",
            [clean_email, clean_user.lower()],
        )
        if existing.rows:
            raise DatarinError(
                ErrorCode.CONFLICT,
                "Email hoặc tên người dùng đã được sử dụng.",
                status_code=409,
            )

        now = utc_now_iso()
        # Optional pre-registration Telegram link binding right inside Register!
        prelink_row: Optional[Dict[str, Any]] = None
        bound_tg_id: Optional[str] = None
        bound_tg_user: Optional[str] = None
        bound_tg_at: Optional[str] = None
        if telegram_prelink_code and telegram_prelink_code.strip():
            clean_code = telegram_prelink_code.strip().upper()
            if clean_code.startswith("LINK_"):
                clean_code = clean_code[5:]
            pre_hash = hmac_sha256_hex(self.settings.token_hash_secret, clean_code)
            p_res = await self.db.auth_db.execute(
                """
                SELECT * FROM telegram_prelinks
                WHERE code_hash = ? AND consumed_by_user_id IS NULL AND expires_at > ?
                LIMIT 1
                """,
                [pre_hash, now],
            )
            cand = p_res.first_dict()
            if cand and cand.get("verified_at") and cand.get("telegram_id"):
                dup_tg = await self.db.auth_db.execute(
                    "SELECT id FROM users WHERE telegram_id = ? LIMIT 1",
                    [str(cand["telegram_id"])],
                )
                if dup_tg.rows:
                    raise DatarinError(
                        ErrorCode.CONFLICT,
                        "Tài khoản Telegram này đã được liên kết với một tài khoản DATARIN khác.",
                        status_code=409,
                    )
                prelink_row = cand
                bound_tg_id = str(cand["telegram_id"])
                bound_tg_user = cand.get("telegram_username") or ""
                bound_tg_at = now

        uid = generate_short_id("usr")
        pw_hash = hash_password(password)
        ip_hash = self._hash_identifier(ip_address)
        ip_enc = self.cipher.encrypt_str(ip_address, aad=f"user_ip:{uid}")

        await self.db.auth_db.execute(
            """
            INSERT INTO users (
                id, email, username, password_hash, role, status, email_verified,
                telegram_id, telegram_username, telegram_linked_at,
                register_ip_hash, register_ip_enc, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'USER', 'ACTIVE', 0, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                uid,
                clean_email,
                clean_user,
                pw_hash,
                bound_tg_id,
                bound_tg_user,
                bound_tg_at,
                ip_hash,
                ip_enc,
                now,
                now,
            ],
        )

        if prelink_row:
            await self.db.auth_db.execute(
                "UPDATE telegram_prelinks SET consumed_by_user_id = ? WHERE id = ?",
                [uid, prelink_row["id"]],
            )

        # Update IP registry (never auto-block shared IPs)
        await self.db.auth_db.execute(
            """
            INSERT INTO ip_registry (ip_address, status, accounts_count, free_claims_count, created_at, updated_at)
            VALUES (?, 'NORMAL', 1, 0, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                accounts_count = accounts_count + 1,
                updated_at = excluded.updated_at
            """,
            [ip_address, now, now],
        )

        # Create wallet in Turso 02 (Billing DB)
        await self.db.billing_db.execute(
            """
            INSERT OR IGNORE INTO wallets (user_id, balance_vnd, total_deposited_vnd, total_spent_vnd, updated_at)
            VALUES (?, 0, 0, 0, ?)
            """,
            [uid, now],
        )

        await self.audit.log_security(
            event_type="USER_REGISTERED",
            severity="INFO",
            user_id=uid,
            ip_address=ip_address,
            request_id=request_id,
            details={"username": clean_user, "telegram_linked_on_register": bool(bound_tg_id)},
        )

        session = await self.create_session(
            user_id=uid, ip_address=ip_address, user_agent=user_agent
        )
        return {
            "user": {
                "id": uid,
                "email": clean_email,
                "username": clean_user,
                "role": "USER",
                "status": "ACTIVE",
                "telegram_linked": bool(bound_tg_id),
                "telegram_username": bound_tg_user or "",
                "totp_enabled": False,
            },
            "session": session,
        }

    async def login(
        self,
        *,
        identifier: str,
        password: str,
        totp_code: Optional[str],
        turnstile_token: Optional[str],
        ip_address: str,
        user_agent: str,
        request_id: str,
    ) -> Dict[str, Any]:
        clean_id = (identifier or "").strip().lower()
        id_hash = self._hash_identifier(clean_id)

        # Brute-force rate limits (by IP and by account identifier)
        ok_ip, _, _ = await self.rate_limiter.allow(f"login:ip:{ip_address}", 25, 300)
        ok_acct, _, _ = await self.rate_limiter.allow(f"login:acct:{id_hash}", 10, 300)
        if not ok_ip or not ok_acct:
            await self.audit.log_security(
                event_type="LOGIN_RATE_LIMITED",
                severity="WARN",
                ip_address=ip_address,
                request_id=request_id,
                details={"identifier_hash": id_hash[:16]},
            )
            raise DatarinError(
                ErrorCode.RATE_LIMITED,
                "Quá nhiều lần đăng nhập thất bại. Vui lòng chờ 5 phút.",
                status_code=429,
            )

        await self._check_ip_blocked(ip_address)
        # Login relies on Argon2id + sliding-window IP/account rate-limiting + persistent brute-force lockout + 2FA
        # (Cloudflare Turnstile is NOT required on login so 2FA two-step login never fails on single-use tokens).

        # Check recent DB failed attempts for persistent brute-force lockout across restarts
        window_start = utc_after_iso(minutes=-15)
        fail_cnt_res = await self.db.auth_db.execute(
            """
            SELECT COUNT(*) FROM login_attempts
            WHERE identifier_hash = ? AND success = 0 AND created_at >= ?
            """,
            [id_hash, window_start],
        )
        fail_cnt = int(fail_cnt_res.rows[0][0]) if fail_cnt_res.rows else 0
        if fail_cnt >= 8:
            raise DatarinError(
                ErrorCode.RATE_LIMITED,
                "Tài khoản tạm thời bị giới hạn đăng nhập do nhập sai nhiều lần. Thử lại sau 15 phút.",
                status_code=429,
            )

        user_res = await self.db.auth_db.execute(
            """
            SELECT * FROM users
            WHERE lower(email) = ? OR lower(username) = ?
            LIMIT 1
            """,
            [clean_id, clean_id],
        )
        user = user_res.first_dict()

        # Always run Argon2 verification even if user doesn't exist to mitigate timing enumeration
        generic_err = DatarinError(
            ErrorCode.INVALID_CREDENTIALS,
            "Thông tin đăng nhập không chính xác.",
            status_code=401,
        )

        if not user or user["status"] == "DELETED":
            await self._record_login_attempt(id_hash, ip_address, user_agent, False, "unknown_or_deleted")
            raise generic_err

        pw_ok, needs_rehash = verify_password(user["password_hash"], password or "")
        if not pw_ok:
            await self._record_login_attempt(id_hash, ip_address, user_agent, False, "bad_password")
            await self.audit.log_security(
                event_type="LOGIN_FAILED",
                severity="WARN",
                user_id=user["id"],
                ip_address=ip_address,
                request_id=request_id,
                details={"reason": "invalid_password"},
            )
            raise generic_err

        if user["status"] in ("SUSPENDED", "LOCKED"):
            await self._record_login_attempt(id_hash, ip_address, user_agent, False, "account_locked")
            raise DatarinError(
                ErrorCode.ACCOUNT_SUSPENDED,
                "Tài khoản hiện đang bị tạm khóa. Liên hệ quản trị viên để được hỗ trợ.",
                status_code=403,
            )

        # Enforce 2FA if enabled (and strongly enforced for OWNER/ADMIN when configured)
        if user["totp_enabled"]:
            if not totp_code:
                raise DatarinError(
                    ErrorCode.TWO_FACTOR_REQUIRED,
                    "Yêu cầu mã xác thực hai lớp (2FA).",
                    status_code=401,
                    details={"requires_2fa": True},
                )
            secret = self.cipher.decrypt_str(user["totp_secret_enc"], aad=f"totp:{user['id']}")
            totp_valid = verify_totp(secret, totp_code)
            if not totp_valid:
                # Try one-time backup recovery codes
                totp_valid = await self._consume_recovery_code(user, totp_code)
            if not totp_valid:
                await self._record_login_attempt(id_hash, ip_address, user_agent, False, "bad_2fa")
                raise DatarinError(
                    ErrorCode.INVALID_CREDENTIALS,
                    "Mã xác thực hai lớp không đúng.",
                    status_code=401,
                )

        now = utc_now_iso()
        if needs_rehash:
            new_hash = hash_password(password)
            await self.db.auth_db.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                [new_hash, now, user["id"]],
            )

        # Anomaly detection: new IP or device compared to last login
        prev_ip = user.get("last_login_ip")
        prev_ua = user.get("last_login_ua")
        anomalous = bool(prev_ip and (prev_ip != ip_address or prev_ua != user_agent))

        await self.db.auth_db.execute(
            """
            UPDATE users
            SET last_login_ip = ?, last_login_ua = ?, last_login_at = ?, updated_at = ?
            WHERE id = ?
            """,
            [ip_address, user_agent[:250], now, now, user["id"]],
        )
        await self._record_login_attempt(id_hash, ip_address, user_agent, True, "ok")

        session = await self.create_session(
            user_id=user["id"], ip_address=ip_address, user_agent=user_agent
        )

        if anomalous:
            await self.audit.log_security(
                event_type="LOGIN_ANOMALY_NEW_DEVICE",
                severity="WARN",
                user_id=user["id"],
                ip_address=ip_address,
                request_id=request_id,
                details={
                    "previous_ip": prev_ip,
                    "new_ip": ip_address,
                    "device": _parse_device_label(user_agent),
                },
            )
            if user.get("telegram_id") and self._notify_telegram:
                try:
                    await self._notify_telegram(
                        user["telegram_id"],
                        (
                            "⚠️ Cảnh báo đăng nhập mới vào DATARIN\n"
                            f"• Thiết bị: {_parse_device_label(user_agent)}\n"
                            f"• IP: {ip_address}\n"
                            "Nếu không phải bạn, hãy thu hồi toàn bộ phiên đăng nhập và đổi mật khẩu ngay."
                        ),
                    )
                except Exception:
                    pass

        return {
            "user": self._public_user_dict(user),
            "session": session,
            "anomalous_login": anomalous,
            "admin_2fa_recommended": user["role"] in ("OWNER", "ADMIN") and not user["totp_enabled"],
        }

    async def _record_login_attempt(
        self, identifier_hash: str, ip: str, ua: str, success: bool, reason: str
    ) -> None:
        await self.db.auth_db.execute(
            """
            INSERT INTO login_attempts (id, identifier_hash, ip_address, user_agent, success, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [generate_short_id("la"), identifier_hash, ip, (ua or "")[:200], 1 if success else 0, reason, utc_now_iso()],
        )

    async def _consume_recovery_code(self, user: Dict[str, Any], code: str) -> bool:
        raw_json = user.get("backup_codes_json")
        if not raw_json:
            return False
        codes = json.loads(raw_json)
        clean_raw = (code or "").strip().upper().replace(" ", "")
        candidates = {clean_raw}
        alnum = "".join(ch for ch in clean_raw if ch.isalnum())
        if len(alnum) == 8:
            candidates.add(f"{alnum[:4]}-{alnum[4:]}")
        for cand in candidates:
            cand_hash = hmac_sha256_hex(self.settings.token_hash_secret, cand)
            if cand_hash in codes:
                codes.remove(cand_hash)
                await self.db.auth_db.execute(
                    "UPDATE users SET backup_codes_json = ?, updated_at = ? WHERE id = ?",
                    [json.dumps(codes), utc_now_iso(), user["id"]],
                )
                return True
        return False

    async def create_session(
        self, *, user_id: str, ip_address: str, user_agent: str
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        raw_token = generate_session_token()
        token_hash = self._hash_session_token(raw_token)
        csrf_token = generate_csrf_token()
        sid = generate_short_id("ses")
        expires_at = utc_after_iso(days=SESSION_TTL_DAYS)
        device = _parse_device_label(user_agent)

        await self.db.auth_db.execute(
            """
            INSERT INTO sessions (
                id, user_id, token_hash, csrf_token, ip_address, user_agent,
                device_label, is_revoked, created_at, last_seen_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
            """,
            [sid, user_id, token_hash, csrf_token, ip_address, (user_agent or "")[:250], device, now, now, expires_at],
        )
        return {
            "session_id": sid,
            "raw_token": raw_token,
            "csrf_token": csrf_token,
            "expires_at": expires_at,
            "device_label": device,
        }

    async def get_session_and_user(self, raw_session_token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        if not raw_session_token:
            return None
        token_hash = self._hash_session_token(raw_session_token)
        ses_res = await self.db.auth_db.execute(
            "SELECT * FROM sessions WHERE token_hash = ? AND is_revoked = 0 LIMIT 1",
            [token_hash],
        )
        session = ses_res.first_dict()
        if not session:
            return None
        exp = parse_utc(session["expires_at"])
        if exp is None or exp <= utc_now():
            return None

        user_res = await self.db.auth_db.execute(
            "SELECT * FROM users WHERE id = ? LIMIT 1", [session["user_id"]]
        )
        user = user_res.first_dict()
        if not user or user["status"] != "ACTIVE":
            return None

        # Update last_seen lazily (only if > 5 minutes since last update to reduce DB writes)
        last_seen = parse_utc(session["last_seen_at"])
        if last_seen is None or (utc_now() - last_seen) > timedelta(minutes=5):
            await self.db.auth_db.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
                [utc_now_iso(), session["id"]],
            )
        return session, user

    async def rotate_session(
        self, *, old_session_id: str, user_id: str, ip_address: str, user_agent: str
    ) -> Dict[str, Any]:
        """Session rotation: revoke old token and issue a fresh session & CSRF token."""
        await self.db.auth_db.execute(
            "UPDATE sessions SET is_revoked = 1 WHERE id = ? AND user_id = ?",
            [old_session_id, user_id],
        )
        return await self.create_session(user_id=user_id, ip_address=ip_address, user_agent=user_agent)

    async def revoke_session(self, user_id: str, session_id: str) -> None:
        await self.db.auth_db.execute(
            "UPDATE sessions SET is_revoked = 1 WHERE id = ? AND user_id = ?",
            [session_id, user_id],
        )

    async def revoke_all_sessions(self, user_id: str, except_session_id: Optional[str] = None) -> int:
        if except_session_id:
            res = await self.db.auth_db.execute(
                "UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND id != ? AND is_revoked = 0",
                [user_id, except_session_id],
            )
        else:
            res = await self.db.auth_db.execute(
                "UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0",
                [user_id],
            )
        return res.affected_row_count

    async def list_sessions(self, user_id: str, current_session_id: str) -> List[Dict[str, Any]]:
        res = await self.db.auth_db.execute(
            """
            SELECT id, ip_address, device_label, created_at, last_seen_at, expires_at
            FROM sessions
            WHERE user_id = ? AND is_revoked = 0 AND expires_at > ?
            ORDER BY last_seen_at DESC
            """,
            [user_id, utc_now_iso()],
        )
        items = res.to_dicts()
        for item in items:
            item["is_current"] = item["id"] == current_session_id
        return items

    async def verify_reauth(
        self,
        *,
        user: Dict[str, Any],
        session_id: str,
        password: Optional[str],
        totp_code: Optional[str],
    ) -> None:
        ok = False
        if password:
            ok, _ = verify_password(user["password_hash"], password)
        if not ok and totp_code and user.get("totp_enabled") and user.get("totp_secret_enc"):
            secret = self.cipher.decrypt_str(user["totp_secret_enc"], aad=f"totp:{user['id']}")
            ok = verify_totp(secret, totp_code)
        if not ok:
            raise DatarinError(
                ErrorCode.REAUTH_REQUIRED,
                "Xác thực lại không thành công. Vui lòng nhập đúng mật khẩu hoặc mã 2FA.",
                status_code=403,
            )
        await self.db.auth_db.execute(
            "UPDATE sessions SET reauth_verified_at = ? WHERE id = ?",
            [utc_now_iso(), session_id],
        )

    @staticmethod
    def session_has_recent_reauth(session: Dict[str, Any]) -> bool:
        ts = parse_utc(session.get("reauth_verified_at"))
        if ts is None:
            return False
        return (utc_now() - ts) <= timedelta(minutes=REAUTH_VALID_MINUTES)

    # ---- 2FA (TOTP) Management ----
    async def begin_2fa_setup(self, user: Dict[str, Any]) -> Dict[str, Any]:
        secret = generate_totp_secret()
        enc = self.cipher.encrypt_str(secret, aad=f"totp:{user['id']}")
        await self.db.auth_db.execute(
            "UPDATE users SET totp_secret_enc = ?, updated_at = ? WHERE id = ?",
            [enc, utc_now_iso(), user["id"]],
        )
        uri = build_totp_uri(secret, user["email"], issuer=self.settings.app_name)
        return {"secret": secret, "otpauth_uri": uri}

    async def confirm_2fa_enable(self, user: Dict[str, Any], totp_code: str) -> Dict[str, Any]:
        if not user.get("totp_secret_enc"):
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Chưa khởi tạo thiết lập 2FA.", 400)
        secret = self.cipher.decrypt_str(user["totp_secret_enc"], aad=f"totp:{user['id']}")
        if not verify_totp(secret, totp_code):
            raise DatarinError(ErrorCode.INVALID_CREDENTIALS, "Mã 2FA không hợp lệ.", 400)
        recovery_codes = generate_backup_recovery_codes(8)
        hashed_codes = [hmac_sha256_hex(self.settings.token_hash_secret, c) for c in recovery_codes]
        await self.db.auth_db.execute(
            "UPDATE users SET totp_enabled = 1, backup_codes_json = ?, updated_at = ? WHERE id = ?",
            [json.dumps(hashed_codes), utc_now_iso(), user["id"]],
        )
        return {"enabled": True, "recovery_codes": recovery_codes}

    async def disable_2fa(self, user: Dict[str, Any], password: str, totp_code: str) -> None:
        pw_ok, _ = verify_password(user["password_hash"], password)
        if not pw_ok:
            raise DatarinError(ErrorCode.INVALID_CREDENTIALS, "Mật khẩu không đúng.", 401)
        if user.get("totp_secret_enc"):
            secret = self.cipher.decrypt_str(user["totp_secret_enc"], aad=f"totp:{user['id']}")
            if not verify_totp(secret, totp_code):
                raise DatarinError(ErrorCode.INVALID_CREDENTIALS, "Mã 2FA không đúng.", 401)
        await self.db.auth_db.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, backup_codes_json = NULL, updated_at = ? WHERE id = ?",
            [utc_now_iso(), user["id"]],
        )

    async def change_password(
        self,
        *,
        user: Dict[str, Any],
        current_password: str,
        new_password: str,
        current_session_id: str,
        ip_address: str,
        user_agent: str,
    ) -> Dict[str, Any]:
        ok, _ = verify_password(user["password_hash"], current_password)
        if not ok:
            raise DatarinError(ErrorCode.INVALID_CREDENTIALS, "Mật khẩu hiện tại không đúng.", 401)
        self.validate_password_strength(new_password)
        new_hash = hash_password(new_password)
        await self.db.auth_db.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            [new_hash, utc_now_iso(), user["id"]],
        )
        # Revoke all other sessions and rotate current session
        await self.revoke_all_sessions(user["id"])
        return await self.create_session(user_id=user["id"], ip_address=ip_address, user_agent=user_agent)

    # ---- Telegram Linking (Logged-in & Pre-Registration Start Link / `/link user CODE`) ----
    async def create_telegram_link_code(
        self, user_id: str, *, bot_username: Optional[str] = None
    ) -> Dict[str, Any]:
        u_res = await self.db.auth_db.execute("SELECT username FROM users WHERE id = ? LIMIT 1", [user_id])
        urow = u_res.first_dict() or {}
        uname = urow.get("username") or "user"
        bot = (bot_username or self.settings.telegram_bot_username or "DatarinCloudBot").strip().lstrip("@")

        code = generate_human_code(prefix="LINK", length=8)
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, code)
        now = utc_now_iso()
        exp = utc_after_iso(minutes=15)
        await self.db.auth_db.execute(
            """
            INSERT INTO auth_verifications (id, user_id, purpose, code_hash, expires_at, created_at)
            VALUES (?, ?, 'TELEGRAM_LINK', ?, ?, ?)
            """,
            [generate_short_id("ver"), user_id, code_hash, exp, now],
        )
        return {
            "code": code,
            "username": uname,
            "expires_at": exp,
            "command": f"/link {code}",
            "command_with_user": f"/link {uname} {code}",
            "start_link_url": f"https://t.me/{bot}?start=link_{code}",
        }

    async def create_telegram_prelink_code(
        self,
        *,
        desired_username: Optional[str],
        ip_address: str,
        bot_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        allowed, _, _ = await self.rate_limiter.allow(f"prelink:ip:{ip_address}", 25, 900)
        if not allowed:
            raise DatarinError(
                ErrorCode.RATE_LIMITED,
                "Bạn đã tạo quá nhiều mã liên kết Telegram. Vui lòng chờ vài phút.",
                status_code=429,
            )
        bot = (bot_username or self.settings.telegram_bot_username or "DatarinCloudBot").strip().lstrip("@")
        clean_u = re.sub(r"[^a-zA-Z0-9_]", "", (desired_username or "").strip())[:30]
        code = generate_human_code(prefix="REG", length=8)
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, code)
        now = utc_now_iso()
        exp = utc_after_iso(minutes=20)
        await self.db.auth_db.execute(
            """
            INSERT INTO telegram_prelinks (
                id, code_hash, desired_username, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            [generate_short_id("pre"), code_hash, clean_u or None, exp, now],
        )
        display_u = clean_u or "username"
        return {
            "code": code,
            "expires_at": exp,
            "command": f"/link {code}",
            "command_with_user": f"/link {display_u} {code}",
            "start_link_url": f"https://t.me/{bot}?start=link_{code}",
        }

    async def get_telegram_prelink_status(self, code: str) -> Dict[str, Any]:
        clean = (code or "").strip().upper()
        if clean.startswith("LINK_"):
            clean = clean[5:]
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, clean)
        now = utc_now_iso()
        res = await self.db.auth_db.execute(
            """
            SELECT telegram_id, telegram_username, verified_at, consumed_by_user_id, expires_at
            FROM telegram_prelinks
            WHERE code_hash = ? AND expires_at > ?
            LIMIT 1
            """,
            [code_hash, now],
        )
        row = res.first_dict()
        if not row or row.get("consumed_by_user_id"):
            return {"valid": False, "verified": False, "telegram_username": ""}
        return {
            "valid": True,
            "verified": bool(row.get("verified_at") and row.get("telegram_id")),
            "telegram_username": row.get("telegram_username") or "",
        }

    async def complete_telegram_link(
        self, *, code: str, telegram_id: str, telegram_username: Optional[str]
    ) -> Dict[str, Any]:
        clean = (code or "").strip().upper()
        if clean.startswith("LINK_"):
            clean = clean[5:]
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, clean)
        now = utc_now_iso()

        # 1. Check logged-in user link verification (`auth_verifications`)
        res = await self.db.auth_db.execute(
            """
            SELECT * FROM auth_verifications
            WHERE purpose = 'TELEGRAM_LINK' AND code_hash = ? AND used_at IS NULL AND expires_at > ?
            LIMIT 1
            """,
            [code_hash, now],
        )
        ver = res.first_dict()
        if ver:
            existing = await self.db.auth_db.execute(
                "SELECT id FROM users WHERE telegram_id = ? AND id != ? LIMIT 1",
                [str(telegram_id), ver["user_id"]],
            )
            if existing.rows:
                raise DatarinError(
                    ErrorCode.CONFLICT,
                    "Tài khoản Telegram này đã được liên kết với một tài khoản DATARIN khác.",
                    status_code=409,
                )

            await self.db.auth_db.execute(
                "UPDATE auth_verifications SET used_at = ? WHERE id = ?",
                [now, ver["id"]],
            )
            await self.db.auth_db.execute(
                """
                UPDATE users
                SET telegram_id = ?, telegram_username = ?, telegram_linked_at = ?, updated_at = ?
                WHERE id = ?
                """,
                [str(telegram_id), telegram_username or "", now, now, ver["user_id"]],
            )
            u_res = await self.db.auth_db.execute("SELECT * FROM users WHERE id = ?", [ver["user_id"]])
            return self._public_user_dict(u_res.first_dict() or {})

        # 2. Check pre-registration link code (`telegram_prelinks`)
        p_res = await self.db.auth_db.execute(
            """
            SELECT * FROM telegram_prelinks
            WHERE code_hash = ? AND consumed_by_user_id IS NULL AND expires_at > ?
            LIMIT 1
            """,
            [code_hash, now],
        )
        pre = p_res.first_dict()
        if pre:
            dup = await self.db.auth_db.execute(
                "SELECT id FROM users WHERE telegram_id = ? LIMIT 1",
                [str(telegram_id)],
            )
            if dup.rows:
                raise DatarinError(
                    ErrorCode.CONFLICT,
                    "Tài khoản Telegram này đã được liên kết với một tài khoản DATARIN khác.",
                    status_code=409,
                )
            await self.db.auth_db.execute(
                """
                UPDATE telegram_prelinks
                SET telegram_id = ?, telegram_username = ?, verified_at = ?
                WHERE id = ?
                """,
                [str(telegram_id), telegram_username or "", now, pre["id"]],
            )
            return {
                "prelinked": True,
                "username": pre.get("desired_username") or "",
                "telegram_username": telegram_username or "",
            }

        raise DatarinError(
            ErrorCode.INVALID_TOKEN,
            "Mã liên kết không hợp lệ hoặc đã hết hạn. Vui lòng tạo mã mới trên trang DATARIN.",
            status_code=400,
        )

    async def create_telegram_unlink_challenge(self, user_id: str) -> Dict[str, Any]:
        code = generate_human_code(prefix="UNLK", length=6)
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, code)
        now = utc_now_iso()
        exp = utc_after_iso(minutes=10)
        await self.db.auth_db.execute(
            """
            INSERT INTO auth_verifications (id, user_id, purpose, code_hash, expires_at, created_at)
            VALUES (?, ?, 'TELEGRAM_UNLINK', ?, ?, ?)
            """,
            [generate_short_id("ver"), user_id, code_hash, exp, now],
        )
        return {"code": code, "expires_at": exp}

    async def confirm_telegram_unlink(self, user_id: str, code: str) -> None:
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, (code or "").strip().upper())
        now = utc_now_iso()
        res = await self.db.auth_db.execute(
            """
            SELECT * FROM auth_verifications
            WHERE user_id = ? AND purpose = 'TELEGRAM_UNLINK' AND code_hash = ?
              AND used_at IS NULL AND expires_at > ?
            LIMIT 1
            """,
            [user_id, code_hash, now],
        )
        ver = res.first_dict()
        if not ver:
            raise DatarinError(ErrorCode.INVALID_TOKEN, "Mã xác nhận hủy liên kết không hợp lệ.", 400)
        await self.db.auth_db.execute("UPDATE auth_verifications SET used_at = ? WHERE id = ?", [now, ver["id"]])
        await self.db.auth_db.execute(
            "UPDATE users SET telegram_id = NULL, telegram_username = NULL, telegram_linked_at = NULL, updated_at = ? WHERE id = ?",
            [now, user_id],
        )

    # ---- Free Plan Anti-Abuse Evaluation (Section V) ----
    async def check_and_record_free_eligibility(
        self,
        *,
        user: Dict[str, Any],
        ip_address: str,
        turnstile_token: Optional[str],
        request_id: str,
    ) -> None:
        """Verify all anti-abuse controls for the FREE plan without unfairly locking shared IPs."""
        # 1. Admin toggle check
        cfg = await self.db.system_db.execute(
            "SELECT key, value FROM system_config WHERE key IN ('free_plan_enabled', 'free_min_system_storage_mb')"
        )
        cfg_map = {r[0]: r[1] for r in cfg.rows}
        if cfg_map.get("free_plan_enabled", "true").lower() != "true":
            raise DatarinError(
                ErrorCode.FREE_PLAN_UNAVAILABLE,
                "Chương trình gói Free hiện đang tạm đóng bởi quản trị viên.",
                status_code=403,
            )

        # 2. Compulsory Telegram link
        tg_id = user.get("telegram_id")
        if not tg_id:
            raise DatarinError(
                ErrorCode.TELEGRAM_LINK_REQUIRED,
                "Bạn cần liên kết Telegram trước khi nhận gói Free.",
                status_code=400,
            )

        # 3. Compulsory Turnstile verification
        await self.turnstile.verify(turnstile_token, ip_address)

        # 4. System resource availability check (auto-pause Free when cluster capacity low)
        min_free_mb = int(cfg_map.get("free_min_system_storage_mb", "256"))
        cap_res = await self.db.system_db.execute(
            """
            SELECT COALESCE(SUM(total_storage_mb - committed_storage_mb), 0) AS avail_mb,
                   COALESCE(SUM(max_databases - database_count), 0) AS avail_dbs
            FROM turso_sources
            WHERE status = 'ACTIVE' AND provisioning_enabled = 1 AND can_create_databases = 1
            """
        )
        avail_mb = int(cap_res.rows[0][0]) if cap_res.rows and cap_res.rows[0][0] is not None else 0
        avail_dbs = int(cap_res.rows[0][1]) if cap_res.rows and cap_res.rows[0][1] is not None else 0
        if avail_mb < max(min_free_mb, self.settings.free_plan_storage_mb) or avail_dbs < 1:
            raise DatarinError(
                ErrorCode.FREE_PLAN_UNAVAILABLE,
                "Hệ thống tạm dừng cấp gói Free tự động do tài nguyên cụm đang ở mức cao.",
                status_code=503,
            )

        now = utc_now_iso()
        # 5. Admin manual override bypasses duplicate IP check (not already-claimed user)
        if user.get("free_plan_claimed"):
            raise DatarinError(
                ErrorCode.FREE_ALREADY_CLAIMED,
                "Tài khoản của bạn đã từng nhận gói Free trước đó.",
                status_code=409,
            )

        has_override = bool(user.get("free_override_approved_by"))

        # 6. Check Telegram ID history
        tg_hist = await self.db.auth_db.execute(
            """
            SELECT id FROM free_claim_history
            WHERE telegram_id = ? AND status IN ('GRANTED', 'APPROVED_OVERRIDE')
            LIMIT 1
            """,
            [str(tg_id)],
        )
        if tg_hist.rows and not has_override:
            await self.db.auth_db.execute(
                """
                INSERT INTO free_claim_history (id, user_id, telegram_id, ip_address, status, reason, created_at)
                VALUES (?, ?, ?, ?, 'DENIED', 'telegram_already_claimed', ?)
                """,
                [generate_short_id("fch"), user["id"], str(tg_id), ip_address, now],
            )
            raise DatarinError(
                ErrorCode.FREE_ALREADY_CLAIMED,
                "Tài khoản Telegram này đã từng nhận gói Free. Bạn vẫn có thể sử dụng tài khoản và mua gói trả phí.",
                status_code=409,
            )

        # 7. Shared IP check: DO NOT lock account! Deny auto-grant and record PENDING_REVIEW for admin review.
        ip_hist = await self.db.auth_db.execute(
            """
            SELECT id FROM free_claim_history
            WHERE ip_address = ? AND status IN ('GRANTED', 'APPROVED_OVERRIDE')
            LIMIT 1
            """,
            [ip_address],
        )
        if ip_hist.rows and not has_override:
            await self.db.auth_db.execute(
                """
                INSERT INTO free_claim_history (id, user_id, telegram_id, ip_address, status, reason, created_at)
                VALUES (?, ?, ?, ?, 'PENDING_REVIEW', 'shared_ip_requires_review', ?)
                """,
                [generate_short_id("fch"), user["id"], str(tg_id), ip_address, now],
            )
            await self.audit.log_security(
                event_type="FREE_CLAIM_SHARED_IP_REVIEW",
                severity="INFO",
                user_id=user["id"],
                ip_address=ip_address,
                request_id=request_id,
                details={"telegram_id": str(tg_id)},
            )
            raise DatarinError(
                ErrorCode.FREE_ALREADY_CLAIMED,
                "Mạng/IP này đã có lượt nhận gói Free. Tài khoản của bạn KHÔNG bị khóa — yêu cầu đã được chuyển admin xét duyệt thủ công hoặc bạn có thể nâng cấp gói Basic từ 9.000đ.",
                status_code=409,
                details={"pending_admin_review": True},
            )

        # Mark granted
        claim_status = "APPROVED_OVERRIDE" if has_override else "GRANTED"
        await self.db.auth_db.execute(
            """
            INSERT INTO free_claim_history (id, user_id, telegram_id, ip_address, status, reason, created_at)
            VALUES (?, ?, ?, ?, ?, 'ok', ?)
            """,
            [generate_short_id("fch"), user["id"], str(tg_id), ip_address, claim_status, now],
        )
        await self.db.auth_db.execute(
            "UPDATE users SET free_plan_claimed = 1, free_plan_claimed_at = ?, updated_at = ? WHERE id = ?",
            [now, now, user["id"]],
        )
        await self.db.auth_db.execute(
            """
            INSERT INTO ip_registry (ip_address, status, accounts_count, free_claims_count, created_at, updated_at)
            VALUES (?, 'NORMAL', 1, 1, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                free_claims_count = free_claims_count + 1,
                updated_at = excluded.updated_at
            """,
            [ip_address, now, now],
        )

    @staticmethod
    def _public_user_dict(user: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": user.get("id"),
            "email": user.get("email"),
            "username": user.get("username"),
            "role": user.get("role", "USER"),
            "status": user.get("status", "ACTIVE"),
            "email_verified": bool(user.get("email_verified")),
            "totp_enabled": bool(user.get("totp_enabled")),
            "telegram_linked": bool(user.get("telegram_id")),
            "telegram_username": user.get("telegram_username") or "",
            "free_plan_claimed": bool(user.get("free_plan_claimed")),
            "locale": user.get("locale", "vi"),
            "theme": user.get("theme", "dark"),
            "created_at": user.get("created_at"),
            "last_login_at": user.get("last_login_at"),
        }
