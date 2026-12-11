"""Telegram Bot Service via Webhook + Streaming <= 15 MB Encrypted Backup Transport (DATARIN V1.1 NO-R2).

Supports all 12 required commands:
/start, /link CODE, /status, /usage, /db, /backup, /up CODE, /renew, /plans, /balance, /help, /unlink

Real Telegram Bot API limits strictly enforced:
- sendDocument upload limit: 50 MB (chunks are strictly <= 15 MB)
- getFile download limit: 20 MB (chunks <= 15 MB ensure every part is automatically re-downloadable!)
- Retry with exponential backoff & honoring Telegram HTTP 429 `retry_after`
- Streaming chunk I/O (never loads full large backups into RAM)
- Zero permanent disk storage on Render!
"""

from __future__ import annotations

import asyncio
from collections import deque
import logging
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Coroutine, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.core.crypto import constant_time_equals, generate_short_id, hmac_sha256_hex
from app.core.http_client import SharedHTTPClient
from app.core.timezone import format_vn
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.auth_service import AuthService
from app.services.billing_service import BillingService
from app.services.database_service import DatabaseService
from app.services.quota_engine import QuotaEngine

logger = logging.getLogger("datarin.telegram")

STREAM_BLOCK_BYTES = 256 * 1024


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

        # Bound later by AppContainer to avoid circular dependency
        self._trigger_backup_fn: Optional[Callable[[str, str], Coroutine[Any, Any, Dict[str, Any]]]] = None
        self._trigger_restore_fn: Optional[
            Callable[[str, str, Optional[str], Optional[str], Optional[str]], Coroutine[Any, Any, Dict[str, Any]]]
        ] = None

        # Ephemeral mock Telegram Bot API transport ONLY in non-production when TELEGRAM_BOT_TOKEN is unset.
        # Enforces exact Telegram 50MB upload / 20MB getFile download limits and auto-cleans on shutdown.
        self.test_outbox: List[Dict[str, Any]] = []
        self._mock_storage_dir: Optional[Path] = None
        self._mock_files: Dict[str, Path] = {}
        self.mock_fail_next_uploads: int = 0
        self.mock_fail_next_downloads: int = 0
        self._resolved_bot_username: str = (settings.telegram_bot_username or "DatarinCloudBot").strip().lstrip("@")
        self._dev_poll_task: Optional[asyncio.Task] = None
        self.transport_mode: str = "MOCK_LOCAL" if not settings.has_real_telegram_bot else "INIT"

        # 1-second global & per-user anti-spam state + duplicate update_id guard
        self._seen_update_ids: deque[int] = deque(maxlen=512)
        self._last_global_chat_mono: float = -9999.0
        self._last_user_chat_mono: Dict[str, float] = {}

    @property
    def bot_username(self) -> str:
        return (self._resolved_bot_username or self.settings.telegram_bot_username or "DatarinCloudBot").strip().lstrip("@")

    @property
    def effective_webhook_secret(self) -> str:
        """Return a Telegram-compliant [A-Za-z0-9_-]{1,256} webhook secret_token.

        Prevents 400 Bad Request on setWebhook (when secret contains special chars like +/=!)
        and prevents 403 rejection when TELEGRAM_WEBHOOK_SECRET was left blank on Render.
        """
        raw = (self.settings.telegram_webhook_secret or "").strip()
        if raw and not raw.startswith("CHANGE_ME") and re.match(r"^[A-Za-z0-9_\-]{8,256}$", raw):
            return raw
        key_seed = self.settings.token_hash_secret or self.settings.session_secret or self.settings.telegram_bot_token or "datarin"
        return hmac_sha256_hex(key_seed, raw or "datarin-telegram-webhook-v1")[:48]

    def _has_real_public_https_url(self) -> bool:
        base = (self.settings.public_base_url or "").strip()
        if not base.lower().startswith("https://"):
            return False
        host = (urlparse(base).hostname or "").lower()
        if not host or host in {"localhost", "127.0.0.1", "0.0.0.0", "example.com", "your-domain.com"}:
            return False
        if host.endswith((".example.com", ".local", ".test", ".invalid")):
            return False
        return True

    async def startup_sync(self) -> None:
        """Auto-verify bot via getMe, auto-register HTTPS setWebhook on Render, or fall back to local getUpdates."""
        if not self.settings.has_real_telegram_bot or self.settings.is_testing:
            return
        try:
            resp = await self.http_pool.client.get(self._bot_api_url("getMe"), timeout=8.0)
            if resp.status_code == 200 and resp.json().get("ok"):
                uname = (resp.json().get("result", {}).get("username") or "").strip().lstrip("@")
                if uname:
                    self._resolved_bot_username = uname
                    logger.info("Telegram bot verified via getMe: @%s", uname)
            else:
                logger.error("Telegram getMe rejected token (HTTP %s). Verify TELEGRAM_BOT_TOKEN!", resp.status_code)
                self.transport_mode = "INVALID_TOKEN"
                return
        except Exception as exc:
            logger.warning("Telegram getMe lookup failed: %s", type(exc).__name__)

        # Auto-register HTTPS webhook on Render / public domain with matching secret_token!
        if self._has_real_public_https_url():
            wh_url = f"{self.settings.public_base_url.rstrip('/')}/api/v1/telegram/webhook"
            try:
                wh_resp = await self.http_pool.client.post(
                    self._bot_api_url("setWebhook"),
                    json={
                        "url": wh_url,
                        "secret_token": self.effective_webhook_secret,
                        "allowed_updates": ["message", "edited_message"],
                        "drop_pending_updates": False,
                    },
                    timeout=10.0,
                )
                if wh_resp.status_code == 200 and wh_resp.json().get("ok"):
                    self.transport_mode = "WEBHOOK_ACTIVE"
                    logger.info("Telegram setWebhook registered cleanly -> %s", wh_url)
                    return
                logger.warning("Telegram setWebhook returned HTTP %s; falling back to getUpdates poller.", wh_resp.status_code)
            except Exception as exc:
                logger.warning("Telegram setWebhook failed (%s); falling back to getUpdates poller.", type(exc).__name__)

        # Localhost / non-HTTPS fallback (works even if APP_ENV=production was copied from .env.example!)
        self.transport_mode = "LONG_POLLING_ACTIVE"
        self._dev_poll_task = asyncio.create_task(self._dev_poll_loop())

    async def _dev_poll_loop(self) -> None:
        offset = 0
        try:
            await self.http_pool.client.post(
                self._bot_api_url("deleteWebhook"),
                json={"drop_pending_updates": False},
                timeout=8.0,
            )
        except Exception:
            pass
        while True:
            try:
                resp = await self.http_pool.client.get(
                    self._bot_api_url("getUpdates"),
                    params={"offset": offset, "timeout": 12, "allowed_updates": '["message","edited_message"]'},
                    timeout=22.0,
                )
                if resp.status_code == 200:
                    updates = resp.json().get("result") or []
                    for upd in updates:
                        uid = int(upd.get("update_id") or 0)
                        if uid >= offset:
                            offset = uid + 1
                        await self.handle_webhook_update(upd)
                elif resp.status_code == 409:
                    # Another instance or webhook active; pause briefly
                    await asyncio.sleep(5.0)
                else:
                    await asyncio.sleep(3.0)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Telegram poller retry: %s", type(exc).__name__)
                await asyncio.sleep(3.0)

    async def shutdown_cleanup(self) -> None:
        if self._dev_poll_task and not self._dev_poll_task.done():
            self._dev_poll_task.cancel()
            try:
                await self._dev_poll_task
            except asyncio.CancelledError:
                pass
        self._dev_poll_task = None
        self.close_mock_storage()

    def bind_backup_restore_handlers(
        self,
        backup_fn: Callable[[str, str], Coroutine[Any, Any, Dict[str, Any]]],
        restore_fn: Callable[[str, str, Optional[str], Optional[str], Optional[str]], Coroutine[Any, Any, Dict[str, Any]]],
    ) -> None:
        self._trigger_backup_fn = backup_fn
        self._trigger_restore_fn = restore_fn

    def _is_mock_mode(self) -> bool:
        tok = self.settings.telegram_bot_token
        return (not self.settings.is_production) and (not tok or tok.startswith("CHANGE_ME"))

    def _ensure_mock_dir(self) -> Path:
        if self._mock_storage_dir is None or not self._mock_storage_dir.exists():
            self._mock_storage_dir = Path(tempfile.mkdtemp(prefix="datarin_tg_mock_"))
        return self._mock_storage_dir

    def close_mock_storage(self) -> None:
        """Delete ephemeral mock Telegram files on shutdown (never persisted on disk)."""
        if self._mock_storage_dir and self._mock_storage_dir.exists():
            shutil.rmtree(self._mock_storage_dir, ignore_errors=True)
        self._mock_storage_dir = None
        self._mock_files.clear()

    def verify_webhook_secret(self, header_secret: Optional[str]) -> None:
        raw_cfg = (self.settings.telegram_webhook_secret or "").strip()
        if self.settings.is_testing:
            if not raw_cfg:
                return
            if not header_secret or not constant_time_equals(header_secret, raw_cfg):
                raise DatarinError(ErrorCode.ACCESS_DENIED, "Invalid Telegram webhook secret token.", 403)
            return

        eff = self.effective_webhook_secret
        if not header_secret:
            if self.settings.is_production or (raw_cfg and not raw_cfg.startswith("CHANGE_ME")):
                raise DatarinError(ErrorCode.ACCESS_DENIED, "Missing Telegram webhook secret token.", 403)
            return
        ok_eff = constant_time_equals(header_secret, eff)
        ok_raw = bool(raw_cfg and not raw_cfg.startswith("CHANGE_ME") and constant_time_equals(header_secret, raw_cfg))
        if not (ok_eff or ok_raw):
            raise DatarinError(ErrorCode.ACCESS_DENIED, "Invalid Telegram webhook secret token.", 403)

    def _bot_api_url(self, method: str) -> str:
        return f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/{method}"

    async def send_message(self, chat_id: str, text: str) -> bool:
        if self._is_mock_mode():
            self.test_outbox.append({"type": "message", "chat_id": str(chat_id), "text": text})
            return True

        if not self.settings.has_real_telegram_bot:
            logger.warning("Telegram bot token missing; skipping send_message.")
            return False

        cid_str = str(chat_id).strip()
        cid_val: Any = int(cid_str) if cid_str.lstrip("-").isdigit() else cid_str
        for attempt in range(1, 4):
            try:
                resp = await self.http_pool.client.post(
                    self._bot_api_url("sendMessage"),
                    json={
                        "chat_id": cid_val,
                        "text": (text or "")[:4000],
                        "link_preview_options": {"is_disabled": True},
                    },
                    timeout=12.0,
                )
                if resp.status_code == 200 and resp.json().get("ok"):
                    return True
                if resp.status_code == 429:
                    retry_after = float(resp.json().get("parameters", {}).get("retry_after", 2))
                    await asyncio.sleep(min(retry_after, 10.0))
                    continue
                desc = ""
                try:
                    desc = str(resp.json().get("description") or "")[:120]
                except Exception:
                    pass
                logger.warning("Telegram sendMessage HTTP %s (%s)", resp.status_code, desc)
                return False
            except httpx.HTTPError as exc:
                logger.warning("Telegram sendMessage retry=%s error=%s", attempt, type(exc).__name__)
                await asyncio.sleep(min(1.5 * attempt, 4.0))
        return False

    async def send_document(
        self,
        chat_id: str,
        file_path: Path,
        filename: str,
        caption: str,
        *,
        max_retries: int = 4,
    ) -> Dict[str, str]:
        """Upload a <= 15 MB encrypted chunk or manifest to Telegram with strict Bot API limit check & retries.

        Raises DatarinError(BACKUP_FAILED) if upload fails after retries so backups never falsely succeed.
        """
        fsize = file_path.stat().st_size
        if fsize > self.settings.telegram_bot_api_upload_cap_bytes:
            raise DatarinError(
                ErrorCode.FILE_TOO_LARGE,
                f"Tệp vượt giới hạn tải lên của Telegram Bot API ({self.settings.telegram_bot_api_upload_cap_bytes // (1024 * 1024)} MB).",
                status_code=413,
            )

        if self._is_mock_mode():
            for attempt in range(1, max_retries + 1):
                if self.mock_fail_next_uploads > 0:
                    self.mock_fail_next_uploads -= 1
                    if attempt == max_retries:
                        raise DatarinError(ErrorCode.BACKUP_FAILED, "Mô phỏng mất kết nối Telegram khi tải phần backup.", 502)
                    await asyncio.sleep(0.02)
                    continue
                mock_dir = self._ensure_mock_dir()
                msg_id = f"tgmsg_{len(self.test_outbox) + 1}"
                file_id = generate_short_id("tgf", nbytes=10)
                stored = mock_dir / f"{file_id}.bin"
                # Stream copy so mock mode also never loads large buffers unnecessarily
                with file_path.open("rb") as fin, stored.open("wb") as fout:
                    shutil.copyfileobj(fin, fout, length=STREAM_BLOCK_BYTES)
                self._mock_files[file_id] = stored
                self.test_outbox.append(
                    {
                        "type": "document",
                        "chat_id": str(chat_id),
                        "filename": filename,
                        "size": fsize,
                        "caption": caption,
                        "message_id": msg_id,
                        "file_id": file_id,
                    }
                )
                return {"message_id": msg_id, "file_id": file_id}

        if not self.settings.telegram_bot_token or self.settings.telegram_bot_token.startswith("CHANGE_ME"):
            raise DatarinError(
                ErrorCode.BACKUP_FAILED,
                "TELEGRAM_BOT_TOKEN chưa được cấu hình để vận chuyển bản sao lưu.",
                status_code=503,
            )

        last_err = "Telegram upload failed"
        for attempt in range(1, max_retries + 1):
            try:
                if self.settings.telegram_chunk_pace_seconds > 0 and attempt == 1:
                    await asyncio.sleep(self.settings.telegram_chunk_pace_seconds)
                with file_path.open("rb") as fh:
                    resp = await self.http_pool.client.post(
                        self._bot_api_url("sendDocument"),
                        data={"chat_id": str(chat_id), "caption": caption[:1000]},
                        files={"document": (filename, fh, "application/octet-stream")},
                        timeout=90.0,
                    )
                if resp.status_code == 200:
                    payload = resp.json()
                    res = payload.get("result", {})
                    doc = res.get("document", {})
                    mid = str(res.get("message_id")) if res.get("message_id") is not None else ""
                    fid = str(doc.get("file_id") or "")
                    if mid and fid:
                        return {"message_id": mid, "file_id": fid}
                    last_err = "Telegram response missing message_id or file_id"
                elif resp.status_code == 429:
                    retry_after = float(resp.json().get("parameters", {}).get("retry_after", 3))
                    logger.warning("Telegram 429 rate-limited; sleeping %.1fs (attempt %s)", retry_after, attempt)
                    await asyncio.sleep(min(retry_after + 0.5, 30.0))
                    continue
                else:
                    last_err = f"Telegram HTTP {resp.status_code}"
                    logger.warning("Telegram sendDocument failed (%s) attempt=%s", last_err, attempt)
            except httpx.HTTPError as exc:
                last_err = f"Network error ({type(exc).__name__})"
                logger.warning("Telegram sendDocument network error attempt=%s: %s", attempt, type(exc).__name__)
            await asyncio.sleep(min(2.0 ** attempt, 15.0))

        raise DatarinError(
            ErrorCode.BACKUP_FAILED,
            f"Không thể gửi phần backup lên Telegram sau {max_retries} lần thử ({last_err}).",
            status_code=502,
        )

    async def iter_download_file(
        self,
        file_id: str,
        *,
        max_bytes: Optional[int] = None,
        max_retries: int = 4,
    ) -> AsyncIterator[bytes]:
        """Stream-download a file from Telegram Bot API (`getFile` + `/file/bot.../`) in 256 KB blocks.

        Strictly enforces Telegram Bot API's 20 MB `getFile` download ceiling and retries transient drops.
        """
        cap = min(
            max_bytes or self.settings.telegram_bot_api_download_cap_bytes,
            self.settings.telegram_bot_api_download_cap_bytes,
        )

        if self._is_mock_mode():
            for attempt in range(1, max_retries + 1):
                if self.mock_fail_next_downloads > 0:
                    self.mock_fail_next_downloads -= 1
                    if attempt == max_retries:
                        raise DatarinError(ErrorCode.RESTORE_FAILED, "Mô phỏng mất kết nối Telegram khi tải phần backup.", 502)
                    await asyncio.sleep(0.02)
                    continue
                p = self._mock_files.get(file_id)
                if not p or not p.exists():
                    raise DatarinError(ErrorCode.RESTORE_FAILED, "Không tìm thấy tệp backup trên Telegram (có thể đã bị xóa).", 404)
                sz = p.stat().st_size
                if sz > cap:
                    raise DatarinError(
                        ErrorCode.FILE_TOO_LARGE,
                        f"Phần backup ({sz} bytes) vượt giới hạn tải xuống 20 MB của Telegram Bot API.",
                        status_code=413,
                    )
                with p.open("rb") as fh:
                    while True:
                        blk = fh.read(STREAM_BLOCK_BYTES)
                        if not blk:
                            break
                        yield blk
                return

        if not self.settings.telegram_bot_token or self.settings.telegram_bot_token.startswith("CHANGE_ME"):
            raise DatarinError(ErrorCode.RESTORE_FAILED, "TELEGRAM_BOT_TOKEN chưa cấu hình để tải tệp từ Telegram.", 503)

        # Resolve file_path via getFile with retry
        fpath: Optional[str] = None
        for attempt in range(1, max_retries + 1):
            try:
                info_resp = await self.http_pool.client.get(
                    self._bot_api_url("getFile"), params={"file_id": file_id}, timeout=15.0
                )
                if info_resp.status_code == 200:
                    finfo = info_resp.json().get("result", {})
                    fsize = int(finfo.get("file_size") or 0)
                    if fsize > cap:
                        raise DatarinError(
                            ErrorCode.FILE_TOO_LARGE,
                            f"Tệp vượt giới hạn tải xuống 20 MB của Telegram Bot API ({fsize} bytes).",
                            status_code=413,
                        )
                    cand = finfo.get("file_path") or ""
                    if not cand or ".." in cand or cand.startswith("/"):
                        raise DatarinError(ErrorCode.RESTORE_FAILED, "Đường dẫn tệp Telegram không hợp lệ.", 400)
                    fpath = cand
                    break
                if info_resp.status_code == 429:
                    retry_after = float(info_resp.json().get("parameters", {}).get("retry_after", 3))
                    await asyncio.sleep(min(retry_after + 0.5, 20.0))
                    continue
                if info_resp.status_code in (400, 404):
                    raise DatarinError(
                        ErrorCode.RESTORE_FAILED,
                        "Tệp không còn tồn tại trên máy chủ Telegram hoặc file_id không hợp lệ.",
                        status_code=404,
                    )
            except DatarinError:
                raise
            except httpx.HTTPError as exc:
                logger.warning("Telegram getFile retry=%s error=%s", attempt, type(exc).__name__)
            await asyncio.sleep(min(2.0 ** attempt, 12.0))

        if not fpath:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Không thể lấy thông tin tệp từ Telegram sau nhiều lần thử.", 502)

        dl_url = f"https://api.telegram.org/file/bot{self.settings.telegram_bot_token}/{fpath}"
        total = 0
        try:
            async with self.http_pool.client.stream("GET", dl_url, timeout=90.0) as resp:
                if resp.status_code != 200:
                    raise DatarinError(ErrorCode.RESTORE_FAILED, f"Tải tệp từ Telegram thất bại (HTTP {resp.status_code}).", 502)
                async for block in resp.aiter_bytes(STREAM_BLOCK_BYTES):
                    total += len(block)
                    if total > cap:
                        raise DatarinError(ErrorCode.FILE_TOO_LARGE, "Kích thước tệp tải về vượt giới hạn 20 MB.", 413)
                    yield block
        except DatarinError:
            raise
        except httpx.HTTPError as exc:
            raise DatarinError(ErrorCode.RESTORE_FAILED, f"Đứt kết nối khi tải tệp từ Telegram ({type(exc).__name__}).", 502) from exc

    async def download_file_bytes(self, file_id: str, max_bytes: int = 2 * 1024 * 1024) -> bytes:
        """Download small files (such as JSON manifest) with strict cap."""
        chunks: List[bytes] = []
        async for blk in self.iter_download_file(file_id, max_bytes=max_bytes):
            chunks.append(blk)
        return b"".join(chunks)

    async def _find_user_by_tg(self, telegram_id: str) -> Optional[Dict[str, Any]]:
        res = await self.db.auth_db.execute(
            "SELECT * FROM users WHERE telegram_id = ? AND status != 'DELETED' LIMIT 1",
            [str(telegram_id)],
        )
        return res.first_dict()

    def _allow_chat_antispam(self, tg_id: str) -> bool:
        """Global & per-user 1.0s anti-spam gate: accepts chats spaced >= 1s apart across all users."""
        interval = float(self.settings.telegram_antispam_seconds or 0.0)
        if interval <= 0.0:
            return True
        now_mono = time.monotonic()
        if (now_mono - self._last_global_chat_mono) < interval:
            return False
        last_u = self._last_user_chat_mono.get(tg_id, -9999.0)
        if (now_mono - last_u) < interval:
            return False
        self._last_global_chat_mono = now_mono
        if len(self._last_user_chat_mono) >= 4096:
            # Drop oldest half to keep memory strictly bounded on Render Free
            keys = list(self._last_user_chat_mono.keys())[:2048]
            for k in keys:
                self._last_user_chat_mono.pop(k, None)
        self._last_user_chat_mono[tg_id] = now_mono
        return True

    async def handle_webhook_update(self, update: Dict[str, Any]) -> Dict[str, Any]:
        upd_id = update.get("update_id")
        if isinstance(upd_id, int):
            if upd_id in self._seen_update_ids:
                return {"ok": True, "handled": False, "duplicate": True}
            self._seen_update_ids.append(upd_id)

        msg = update.get("message") or update.get("edited_message")
        if not msg:
            return {"ok": True, "handled": False}

        chat = msg.get("chat") or {}
        sender = msg.get("from") or {}
        if sender.get("is_bot"):
            return {"ok": True, "handled": False}
        chat_id = str(chat.get("id", ""))
        tg_id = str(sender.get("id", chat_id))
        tg_username = sender.get("username", "") or ""
        text = (msg.get("text") or msg.get("caption") or "").strip()
        if not chat_id or not text:
            return {"ok": True, "handled": False}

        # Enforce 1-second anti-spam across all users before running DB queries or sending replies
        if not self._allow_chat_antispam(tg_id):
            return {"ok": True, "handled": False, "rate_limited": True}

        parts = text.split()
        cmd = parts[0].split("@")[0].lower()
        args = [p.strip() for p in parts[1:] if p.strip()]
        arg = args[0] if args else ""

        try:
            reply_text = await self._dispatch_command(
                cmd=cmd,
                arg=arg,
                args=args,
                tg_id=tg_id,
                tg_username=tg_username,
                chat_id=chat_id,
                raw_message=msg,
            )
        except DatarinError as exc:
            reply_text = f"Lỗi: {exc.message}"
        except Exception as exc:
            logger.error("Telegram command %s error: %s", cmd, type(exc).__name__)
            reply_text = "Đã xảy ra lỗi tạm thời khi xử lý lệnh. Vui lòng thử lại sau giây lát."

        sent = await self.send_message(chat_id, reply_text)
        return {"ok": True, "handled": True, "sent": sent, "command": cmd, "reply": reply_text}

    async def _complete_link_reply(self, *, raw_code: str, tg_id: str, tg_username: str) -> str:
        try:
            res = await self.auth.complete_telegram_link(
                code=raw_code, telegram_id=tg_id, telegram_username=tg_username
            )
            if res.get("prelinked"):
                uname_hint = f" cho tài khoản '{res['username']}'" if res.get("username") else ""
                return (
                    f"Xác minh Telegram thành công{uname_hint}!\n"
                    "Hãy quay lại trang Đăng ký DATARIN và nhấn nút Tạo tài khoản để hoàn tất."
                )
            return (
                f"Liên kết thành công tài khoản DATARIN: {res['username']} ({res['email']}).\n"
                "Bạn đã có thể nhận gói Free, kích hoạt gói trả phí và nhận sao lưu tự động trên Dashboard."
            )
        except DatarinError as exc:
            return f"Lỗi liên kết: {exc.message}"

    async def _dispatch_command(
        self,
        *,
        cmd: str,
        arg: str,
        args: List[str],
        tg_id: str,
        tg_username: str,
        chat_id: str,
        raw_message: Dict[str, Any],
    ) -> str:
        if cmd == "/start":
            # Support one-click Telegram Start Link: https://t.me/<bot>?start=link_<CODE>
            if arg:
                upper_arg = arg.strip().upper()
                if upper_arg.startswith("LINK_") or upper_arg.startswith("LINK") or upper_arg.startswith("REG"):
                    return await self._complete_link_reply(
                        raw_code=arg, tg_id=tg_id, tg_username=tg_username
                    )
            return (
                "Chào mừng đến với DATARIN — Database Cloud Platform!\n"
                "Liên kết tài khoản để kích hoạt gói, nhận cảnh báo tài nguyên và sao lưu mã hóa chia phần <=15 MB kèm tệp Manifest.\n\n"
                "• Bấm nút Start Link trên trang Đăng ký / Tài khoản, hoặc gửi:\n"
                "  /link <username> <MA_LIEN_KET>\n"
                "• Gõ /help để xem toàn bộ danh sách lệnh."
            )

        if cmd == "/help":
            return (
                "Danh sách lệnh DATARIN Bot:\n"
                "/start — Khởi động hoặc liên kết nhanh qua Start Link\n"
                "/link [user] CODE — Liên kết tài khoản DATARIN\n"
                "/status — Kiểm tra gói dịch vụ & thời hạn\n"
                "/usage — Xem hạn mức dòng đọc, dòng ghi, dung lượng\n"
                "/db — Danh sách database của bạn\n"
                "/backup [DB_ID] — Tạo bản backup mã hóa chia phần + file Manifest\n"
                "/up CODE — Reply vào file Manifest cũ để tự động tải toàn bộ phần và khôi phục\n"
                "/renew — Hướng dẫn gia hạn gói\n"
                "/plans — Xem bảng giá dịch vụ\n"
                "/balance — Xem số dư ví VNĐ\n"
                "/unlink [CODE] — Hủy liên kết Telegram có xác thực\n"
                "/help — Trợ giúp"
            )

        if cmd == "/plans":
            plans = await self.billing.list_plans()
            lines = ["Bảng giá DATARIN Database Cloud:"]
            for p in plans:
                lines.append(
                    f"• {p['name']}: {int(p['price_vnd']):,}đ / {p['duration_days']} ngày | "
                    f"{p['storage_mb']} MB | {int(p['rows_read_limit']):,} đọc | "
                    f"{int(p['rows_written_limit']):,} ghi | {p['max_databases']} DB"
                )
            lines.append(f"\nĐăng ký & thanh toán VietQR tại: {self.settings.public_base_url}/dashboard")
            return "\n".join(lines)

        if cmd == "/link":
            if not args:
                return "Cú pháp đúng: /link <username> <MA_LIEN_KET> hoặc /link <MA_LIEN_KET> (lấy mã tại trang Đăng ký hoặc Dashboard)."
            # Accept both `/link CODE` and `/link username CODE` seamlessly!
            link_code = args[-1] if len(args) >= 2 else args[0]
            return await self._complete_link_reply(
                raw_code=link_code, tg_id=tg_id, tg_username=tg_username
            )

        user = await self._find_user_by_tg(tg_id)
        if not user:
            return "Tài khoản Telegram này chưa liên kết với DATARIN. Hãy lấy mã trên Dashboard và gửi /link CODE."

        if cmd == "/status":
            ent = await self.quota.get_active_entitlements(user["id"])
            if not ent:
                return "Bạn chưa kích hoạt gói dịch vụ nào. Gõ /plans để xem bảng giá."
            return (
                f"Trạng thái gói DATARIN ({user['username']})\n"
                f"• Gói: {ent.plan_code} ({ent.status})\n"
                f"• Hết hạn: {format_vn(ent.expires_at)}\n"
                f"• Giới hạn: {ent.storage_limit_mb} MB | {ent.max_databases} DB | {ent.rate_limit_rps} req/s"
            )

        if cmd == "/usage":
            snap = await self.quota.get_usage_snapshot(user["id"])
            if not snap.get("has_plan"):
                return "Chưa có gói dịch vụ hoạt động."
            m = snap["metrics"]
            return (
                f"Tài nguyên gói {snap['plan_code']}:\n"
                f"• Dung lượng: {m['storage']['used_mb']} / {m['storage']['limit_mb']} MB ({m['storage']['percent']}%)\n"
                f"• Dòng đọc: {m['rows_read']['used']:,} / {m['rows_read']['limit']:,} ({m['rows_read']['percent']}%)\n"
                f"• Dòng ghi: {m['rows_written']['used']:,} / {m['rows_written']['limit']:,} ({m['rows_written']['percent']}%)\n"
                f"• Dòng trả về: {m['rows_returned']:,} | API Requests: {m['api_requests']:,}"
            )

        if cmd == "/balance":
            w = await self.billing.get_wallet(user["id"])
            return (
                f"Số dư tài khoản {user['username']}:\n"
                f"• Số dư khả dụng: {int(w['balance_vnd']):,}đ\n"
                f"• Tổng đã nạp: {int(w['total_deposited_vnd']):,}đ\n"
                f"• Nạp tiền tự động VietQR tại: {self.settings.public_base_url}/dashboard"
            )

        if cmd == "/db":
            dbs = await self.databases.list_databases(user["id"])
            if not dbs:
                return "Bạn chưa tạo database nào. Tạo ngay trên Dashboard DATARIN."
            lines = [f"Danh sách Database ({len(dbs)}):"]
            for d in dbs:
                lines.append(
                    f"• {d['name']} (ID: {d['id']}) — {d['status']} — {d['storage_mb_used']} MB"
                )
            return "\n".join(lines)

        if cmd == "/renew":
            ent = await self.quota.get_active_entitlements(user["id"])
            plan_txt = f"{ent.plan_code} (hết hạn {format_vn(ent.expires_at)})" if ent else "chưa có gói"
            return (
                f"Gia hạn gói DATARIN\n"
                f"• Hiện tại: {plan_txt}\n"
                f"• Truy cập Dashboard -> Gói & Ví để gia hạn bằng số dư hoặc VietQR:\n"
                f"{self.settings.public_base_url}/dashboard"
            )

        if cmd == "/backup":
            dbs = await self.databases.list_databases(user["id"])
            if not dbs:
                return "Không có database nào để sao lưu."
            target = next((d for d in dbs if d["id"] == arg), dbs[0]) if arg else dbs[0]
            if not self._trigger_backup_fn:
                return "Hệ thống backup đang khởi tạo, vui lòng thử lại sau."
            try:
                res = await self._trigger_backup_fn(user["id"], target["id"])
                return (
                    f"Backup thành công cho '{target['name']}'!\n"
                    f"• Backup ID: {res['backup_id']}\n"
                    f"• Số phần mã hóa (<=15 MB/phần): {res['total_parts']}\n"
                    f"• SHA-256: {res['sha256_checksum'][:16]}...\n"
                    f"• Xác minh tải lại & khôi phục: {'ĐẠT' if res.get('restore_verified') and res.get('download_verified') else 'Đang kiểm tra'}\n"
                    "• Để khôi phục sau này, chỉ cần reply vào tệp Manifest với lệnh: /up MA_GOI"
                )
            except DatarinError as exc:
                return f"Backup thất bại: {exc.message}"

        if cmd == "/up":
            if not arg:
                return "Hãy reply trực tiếp vào tệp Manifest backup cũ và gửi: /up MA_GOI_KHOI_PHUC"
            reply_msg = raw_message.get("reply_to_message") or {}
            replied_msg_id = str(reply_msg.get("message_id")) if reply_msg.get("message_id") else None
            replied_doc = reply_msg.get("document") or {}
            replied_file_id = replied_doc.get("file_id")
            if not replied_msg_id and not replied_file_id:
                return "Bạn cần reply trực tiếp vào tệp Manifest (hoặc bản backup cũ) kèm lệnh /up CODE_GOI."
            if not self._trigger_restore_fn:
                return "Hệ thống khôi phục đang khởi tạo."
            try:
                res = await self._trigger_restore_fn(
                    tg_id, arg, chat_id, replied_msg_id, replied_file_id
                )
                return (
                    f"Khôi phục dữ liệu thành công!\n"
                    f"• Database mới: {res['database']['name']} (ID: {res['database']['id']})\n"
                    f"• Số phần đã tự động tải & ghép: {res.get('parts_downloaded', 1)}\n"
                    f"• Trạng thái: {res['database']['status']}\n"
                    f"• Kiểm tra toàn vẹn SQLite: OK"
                )
            except DatarinError as exc:
                return f"Khôi phục thất bại: {exc.message}"

        if cmd == "/unlink":
            if not arg:
                ch = await self.auth.create_telegram_unlink_challenge(user["id"])
                return (
                    "Yêu cầu hủy liên kết Telegram\n"
                    "Lưu ý: Tài khoản cần liên kết Telegram để vận chuyển bản backup khi gói hết hạn.\n"
                    f"Để xác nhận hủy liên kết, gửi lại lệnh sau trong vòng 10 phút:\n/unlink {ch['code']}"
                )
            try:
                await self.auth.confirm_telegram_unlink(user["id"], arg)
                return "Đã hủy liên kết Telegram khỏi tài khoản DATARIN."
            except DatarinError as exc:
                return f"Lỗi: {exc.message}"

        return "Lệnh không hợp lệ. Gõ /help để xem hướng dẫn."
