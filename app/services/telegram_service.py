"""Telegram Bot Service via Webhook (Section XI, XII, XIII).

Supports all 12 required commands:
/start, /link CODE, /status, /usage, /db, /backup, /up CODE, /renew, /plans, /balance, /help, /unlink

Security guarantees:
- Validates X-Telegram-Bot-Api-Secret-Token via constant-time comparison.
- Uses Webhook (no continuous polling loop wasting Render Free resources).
- NEVER transmits passwords, Turso tokens, encryption keys, or full API tokens.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional

import httpx

from app.config import Settings
from app.core.crypto import constant_time_equals
from app.core.http_client import SharedHTTPClient
from app.core.timezone import format_vn
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.auth_service import AuthService
from app.services.billing_service import BillingService
from app.services.database_service import DatabaseService
from app.services.quota_engine import QuotaEngine

logger = logging.getLogger("datarin.telegram")


class TelegramService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        http_pool: SharedHTTPClient,
        auth: AuthService,
        billing: BillingService,
        quota: QuotaEngine,
        databases: DatabaseService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.http_pool = http_pool
        self.auth = auth
        self.billing = billing
        self.quota = quota
        self.databases = databases

        # Set later to avoid circular dependency with Backup/Restore engines
        self._trigger_backup_fn: Optional[Callable[[str, str], Coroutine[Any, Any, Dict[str, Any]]]] = None
        self._trigger_restore_fn: Optional[
            Callable[[str, str, Optional[str], Optional[str], Optional[str]], Coroutine[Any, Any, Dict[str, Any]]]
        ] = None

        # Captured messages & uploads during test mode (never used in production)
        self.test_outbox: List[Dict[str, Any]] = []

    def bind_backup_restore_handlers(
        self,
        backup_fn: Callable[[str, str], Coroutine[Any, Any, Dict[str, Any]]],
        restore_fn: Callable[[str, str, Optional[str], Optional[str], Optional[str]], Coroutine[Any, Any, Dict[str, Any]]],
    ) -> None:
        self._trigger_backup_fn = backup_fn
        self._trigger_restore_fn = restore_fn

    def verify_webhook_secret(self, header_secret: Optional[str]) -> None:
        expected = self.settings.telegram_webhook_secret
        if not expected:
            if self.settings.is_production:
                raise DatarinError(ErrorCode.ACCESS_DENIED, "Telegram webhook secret is not configured.", 403)
            return
        if not header_secret or not constant_time_equals(header_secret, expected):
            raise DatarinError(ErrorCode.ACCESS_DENIED, "Invalid Telegram webhook secret token.", 403)

    def _bot_api_url(self, method: str) -> str:
        return f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/{method}"

    async def send_message(self, chat_id: str, text: str) -> bool:
        if not self.settings.telegram_bot_token or self.settings.telegram_bot_token.startswith("CHANGE_ME"):
            if not self.settings.is_production:
                self.test_outbox.append({"type": "message", "chat_id": str(chat_id), "text": text})
                return True
            logger.warning("Telegram bot token missing; skipping send_message.")
            return False

        try:
            resp = await self.http_pool.client.post(
                self._bot_api_url("sendMessage"),
                json={"chat_id": str(chat_id), "text": text[:4000], "disable_web_page_preview": True},
                timeout=10.0,
            )
            return resp.status_code == 200
        except httpx.HTTPError as exc:
            logger.warning("Telegram sendMessage failed: %s", type(exc).__name__)
            return False

    async def send_document(self, chat_id: str, file_path: Path, filename: str, caption: str) -> Dict[str, Optional[str]]:
        """Upload an encrypted backup file (<42 MB) to Telegram; returns message_id & file_id."""
        if not self.settings.telegram_bot_token or self.settings.telegram_bot_token.startswith("CHANGE_ME"):
            if not self.settings.is_production:
                msg_id = f"tgmsg_{len(self.test_outbox) + 1}"
                file_id = f"tgfile_{filename}"
                self.test_outbox.append(
                    {
                        "type": "document",
                        "chat_id": str(chat_id),
                        "filename": filename,
                        "size": file_path.stat().st_size if file_path.exists() else 0,
                        "caption": caption,
                        "message_id": msg_id,
                        "file_id": file_id,
                    }
                )
                return {"message_id": msg_id, "file_id": file_id}
            return {"message_id": None, "file_id": None}

        try:
            with file_path.open("rb") as fh:
                resp = await self.http_pool.client.post(
                    self._bot_api_url("sendDocument"),
                    data={"chat_id": str(chat_id), "caption": caption[:1000]},
                    files={"document": (filename, fh, "application/octet-stream")},
                    timeout=60.0,
                )
            if resp.status_code != 200:
                logger.warning("Telegram sendDocument failed status=%s", resp.status_code)
                return {"message_id": None, "file_id": None}
            res = resp.json().get("result", {})
            doc = res.get("document", {})
            return {
                "message_id": str(res.get("message_id")) if res.get("message_id") else None,
                "file_id": doc.get("file_id"),
            }
        except httpx.HTTPError as exc:
            logger.warning("Telegram sendDocument network error: %s", type(exc).__name__)
            return {"message_id": None, "file_id": None}

    async def download_file_bytes(self, file_id: str, max_bytes: int) -> bytes:
        """Download a Telegram document safely with size ceiling (Telegram Bot API cap is 20MB)."""
        if not self.settings.telegram_bot_token or self.settings.telegram_bot_token.startswith("CHANGE_ME"):
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Telegram Bot Token chưa cấu hình để tải file.", 503)

        info_resp = await self.http_pool.client.get(
            self._bot_api_url("getFile"), params={"file_id": file_id}, timeout=10.0
        )
        if info_resp.status_code != 200:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Không thể lấy thông tin tệp backup từ Telegram.", 502)
        finfo = info_resp.json().get("result", {})
        fsize = int(finfo.get("file_size") or 0)
        if fsize > max_bytes:
            raise DatarinError(
                ErrorCode.FILE_TOO_LARGE,
                "Tệp vượt giới hạn tải xuống qua Telegram Bot API. Hãy khôi phục từ kho lưu trữ mã hóa trên Dashboard.",
                status_code=413,
            )
        fpath = finfo.get("file_path")
        if not fpath or ".." in fpath:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Đường dẫn tệp Telegram không hợp lệ.", 400)

        dl_url = f"https://api.telegram.org/file/bot{self.settings.telegram_bot_token}/{fpath}"
        dl_resp = await self.http_pool.client.get(dl_url, timeout=60.0)
        if dl_resp.status_code != 200:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Tải tệp từ Telegram thất bại.", 502)
        if len(dl_resp.content) > max_bytes:
            raise DatarinError(ErrorCode.FILE_TOO_LARGE, "Kích thước tệp vượt giới hạn cho phép.", 413)
        return dl_resp.content

    async def _find_user_by_tg(self, telegram_id: str) -> Optional[Dict[str, Any]]:
        res = await self.db.auth_db.execute(
            "SELECT * FROM users WHERE telegram_id = ? AND status != 'DELETED' LIMIT 1",
            [str(telegram_id)],
        )
        return res.first_dict()

    async def handle_webhook_update(self, update: Dict[str, Any]) -> Dict[str, Any]:
        msg = update.get("message") or update.get("edited_message")
        if not msg:
            return {"ok": True, "handled": False}

        chat = msg.get("chat", {})
        sender = msg.get("from", {})
        chat_id = str(chat.get("id", ""))
        tg_id = str(sender.get("id", chat_id))
        tg_username = sender.get("username", "")
        text = (msg.get("text") or msg.get("caption") or "").strip()
        if not chat_id or not text:
            return {"ok": True, "handled": False}

        parts = text.split()
        cmd = parts[0].split("@")[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        reply_text = await self._dispatch_command(
            cmd=cmd,
            arg=arg,
            tg_id=tg_id,
            tg_username=tg_username,
            chat_id=chat_id,
            raw_message=msg,
        )
        await self.send_message(chat_id, reply_text)
        return {"ok": True, "handled": True, "command": cmd, "reply": reply_text}

    async def _dispatch_command(
        self,
        *,
        cmd: str,
        arg: str,
        tg_id: str,
        tg_username: str,
        chat_id: str,
        raw_message: Dict[str, Any],
    ) -> str:
        if cmd == "/start":
            return (
                "🚀 Chào mừng đến với DATARIN — Database Cloud Platform!\n"
                "Liên kết tài khoản để kích hoạt gói, nhận cảnh báo tài nguyên và tự động sao lưu mã hóa.\n\n"
                "• Lấy mã liên kết tại Dashboard -> Bảo mật & Telegram, sau đó gửi:\n"
                "  /link MA_LIEN_KET\n"
                "• Gõ /help để xem toàn bộ danh sách lệnh."
            )

        if cmd == "/help":
            return (
                "📘 Danh sách lệnh DATARIN Bot:\n"
                "/start — Khởi động\n"
                "/link CODE — Liên kết tài khoản DATARIN\n"
                "/status — Kiểm tra gói dịch vụ & thời hạn\n"
                "/usage — Xem hạn mức dòng đọc, dòng ghi, dung lượng\n"
                "/db — Danh sách database của bạn\n"
                "/backup [DB_ID] — Yêu cầu tạo bản backup mã hóa\n"
                "/up CODE — Reply vào file backup cũ để khôi phục dữ liệu\n"
                "/renew — Hướng dẫn gia hạn gói\n"
                "/plans — Xem bảng giá dịch vụ\n"
                "/balance — Xem số dư ví VNĐ\n"
                "/unlink [CODE] — Hủy liên kết Telegram có xác thực\n"
                "/help — Trợ giúp"
            )

        if cmd == "/plans":
            plans = await self.billing.list_plans()
            lines = ["💎 Bảng giá DATARIN Database Cloud:"]
            for p in plans:
                lines.append(
                    f"• {p['name']}: {int(p['price_vnd']):,}đ / {p['duration_days']} ngày | "
                    f"{p['storage_mb']} MB | {int(p['rows_read_limit']):,} đọc | "
                    f"{int(p['rows_written_limit']):,} ghi | {p['max_databases']} DB"
                )
            lines.append(f"\nĐăng ký & thanh toán VietQR tại: {self.settings.public_base_url}/dashboard")
            return "\n".join(lines)

        if cmd == "/link":
            if not arg:
                return "⚠️ Cú pháp đúng: /link MA_LIEN_KET (lấy mã tại Dashboard DATARIN)."
            try:
                user = await self.auth.complete_telegram_link(
                    code=arg, telegram_id=tg_id, telegram_username=tg_username
                )
                return (
                    f"✅ Liên kết thành công tài khoản DATARIN: {user['username']} ({user['email']}).\n"
                    "Bạn đã có thể nhận gói Free hoặc kích hoạt gói trả phí ngay trên Dashboard!"
                )
            except DatarinError as exc:
                return f"❌ {exc.message}"

        # All remaining commands require a linked account
        user = await self._find_user_by_tg(tg_id)
        if not user:
            return "🔒 Tài khoản Telegram này chưa liên kết với DATARIN. Hãy lấy mã trên Dashboard và gửi /link CODE."

        if cmd == "/status":
            ent = await self.quota.get_active_entitlements(user["id"])
            if not ent:
                return "📦 Bạn chưa kích hoạt gói dịch vụ nào. Gõ /plans để xem bảng giá."
            return (
                f"📊 Trạng thái gói DATARIN ({user['username']})\n"
                f"• Gói: {ent.plan_code} ({ent.status})\n"
                f"• Hết hạn: {format_vn(ent.expires_at)}\n"
                f"• Giới hạn: {ent.storage_limit_mb} MB | {ent.max_databases} DB | {ent.rate_limit_rps} req/s"
            )

        if cmd == "/usage":
            snap = await self.quota.get_usage_snapshot(user["id"])
            if not snap.get("has_plan"):
                return "📦 Chưa có gói dịch vụ hoạt động."
            m = snap["metrics"]
            return (
                f"📈 Tài nguyên gói {snap['plan_code']}:\n"
                f"• Dung lượng: {m['storage']['used_mb']} / {m['storage']['limit_mb']} MB ({m['storage']['percent']}%)\n"
                f"• Dòng đọc (Engine): {m['rows_read']['used']:,} / {m['rows_read']['limit']:,} ({m['rows_read']['percent']}%)\n"
                f"• Dòng ghi (Engine): {m['rows_written']['used']:,} / {m['rows_written']['limit']:,} ({m['rows_written']['percent']}%)\n"
                f"• Dòng trả về: {m['rows_returned']:,} | API Requests: {m['api_requests']:,}"
            )

        if cmd == "/balance":
            w = await self.billing.get_wallet(user["id"])
            return (
                f"💰 Số dư tài khoản {user['username']}:\n"
                f"• Số dư khả dụng: {int(w['balance_vnd']):,}đ\n"
                f"• Tổng đã nạp: {int(w['total_deposited_vnd']):,}đ\n"
                f"• Nạp tiền tự động VietQR tại: {self.settings.public_base_url}/dashboard"
            )

        if cmd == "/db":
            dbs = await self.databases.list_databases(user["id"])
            if not dbs:
                return "🗄️ Bạn chưa tạo database nào. Tạo ngay trên Dashboard DATARIN."
            lines = [f"🗄️ Danh sách Database ({len(dbs)}):"]
            for d in dbs:
                lines.append(
                    f"• {d['name']} (ID: {d['id']}) — {d['status']} — {d['storage_mb_used']} MB"
                )
            return "\n".join(lines)

        if cmd == "/renew":
            ent = await self.quota.get_active_entitlements(user["id"])
            plan_txt = f"{ent.plan_code} (hết hạn {format_vn(ent.expires_at)})" if ent else "chưa có gói"
            return (
                f"🔄 Gia hạn gói DATARIN\n"
                f"• Hiện tại: {plan_txt}\n"
                f"• Vui lòng truy cập Dashboard -> Thanh toán để gia hạn bằng số dư hoặc VietQR:\n"
                f"{self.settings.public_base_url}/dashboard"
            )

        if cmd == "/backup":
            dbs = await self.databases.list_databases(user["id"])
            if not dbs:
                return "⚠️ Không có database nào để sao lưu."
            target = next((d for d in dbs if d["id"] == arg), dbs[0]) if arg else dbs[0]
            if not self._trigger_backup_fn:
                return "⚠️ Hệ thống backup đang khởi tạo, vui lòng thử lại sau."
            try:
                res = await self._trigger_backup_fn(user["id"], target["id"])
                return (
                    f"🛡️ Backup thành công cho '{target['name']}'!\n"
                    f"• Backup ID: {res['backup_id']}\n"
                    f"• SHA-256: {res['sha256_checksum'][:16]}...\n"
                    f"• Đã kiểm chứng có thể khôi phục: {'Có' if res.get('restore_verified') else 'Đang kiểm tra'}"
                )
            except DatarinError as exc:
                return f"❌ Backup thất bại: {exc.message}"

        if cmd == "/up":
            if not arg:
                return "⚠️ Hãy reply trực tiếp vào tin nhắn chứa file backup cũ và gửi: /up MA_GOI_KHOI_PHUC"
            reply_msg = raw_message.get("reply_to_message") or {}
            replied_msg_id = str(reply_msg.get("message_id")) if reply_msg.get("message_id") else None
            replied_doc = reply_msg.get("document") or {}
            replied_file_id = replied_doc.get("file_id")
            if not replied_msg_id and not replied_file_id:
                return "⚠️ Bạn cần reply trực tiếp vào tin nhắn chứa bản backup cũ kèm lệnh /up CODE_GOI."
            if not self._trigger_restore_fn:
                return "⚠️ Hệ thống khôi phục đang khởi tạo."
            try:
                res = await self._trigger_restore_fn(
                    tg_id, arg, chat_id, replied_msg_id, replied_file_id
                )
                return (
                    f"✅ Khôi phục dữ liệu thành công!\n"
                    f"• Database mới: {res['database']['name']} (ID: {res['database']['id']})\n"
                    f"• Trạng thái: {res['database']['status']}\n"
                    f"• Kiểm tra toàn vẹn SQLite: OK"
                )
            except DatarinError as exc:
                return f"❌ Khôi phục thất bại: {exc.message}"

        if cmd == "/unlink":
            if not arg:
                ch = await self.auth.create_telegram_unlink_challenge(user["id"])
                return (
                    "⚠️ Yêu cầu hủy liên kết Telegram\n"
                    "Lưu ý: Tài khoản cần liên kết Telegram để nhận backup tự động khi gói hết hạn.\n"
                    f"Để xác nhận hủy liên kết, gửi lại lệnh sau trong vòng 10 phút:\n/unlink {ch['code']}"
                )
            try:
                await self.auth.confirm_telegram_unlink(user["id"], arg)
                return "✅ Đã hủy liên kết Telegram khỏi tài khoản DATARIN."
            except DatarinError as exc:
                return f"❌ {exc.message}"

        return "❓ Lệnh không hợp lệ. Gõ /help để xem hướng dẫn."
