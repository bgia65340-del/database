"""Backend verification for Cloudflare Turnstile anti-bot challenges."""

from __future__ import annotations

import logging
from typing import Optional

from app.config import Settings
from app.core.http_client import SharedHTTPClient
from app.errors import DatarinError, ErrorCode

logger = logging.getLogger("datarin.turnstile")
TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


class TurnstileService:
    def __init__(self, settings: Settings, http_pool: SharedHTTPClient) -> None:
        self.settings = settings
        self.http_pool = http_pool

    async def verify(self, token: Optional[str], remote_ip: Optional[str] = None) -> None:
        # In development/test without a real production secret, validate test tokens explicitly
        # so tests can verify both pass and fail flows cleanly without external network dependency.
        secret = self.settings.turnstile_secret_key
        is_dummy_or_unset = (
            not secret
            or secret.startswith("CHANGE_ME")
            or secret.startswith("1x000000")
            or secret.startswith("2x000000")
        )

        if not self.settings.is_production and is_dummy_or_unset:
            if not token or token == "INVALID_TURNSTILE":
                raise DatarinError(
                    ErrorCode.TURNSTILE_FAILED,
                    "Xác thực chống bot Turnstile không hợp lệ.",
                    status_code=400,
                )
            return

        if not secret:
            raise DatarinError(
                ErrorCode.TURNSTILE_FAILED,
                "Cloudflare Turnstile chưa được cấu hình trên máy chủ.",
                status_code=503,
            )

        if not token or len(token.strip()) < 10:
            raise DatarinError(
                ErrorCode.TURNSTILE_FAILED,
                "Vui lòng hoàn thành xác thực Cloudflare Turnstile.",
                status_code=400,
            )

        payload = {"secret": secret, "response": token.strip()}
        if remote_ip:
            payload["remoteip"] = remote_ip

        try:
            resp = await self.http_pool.client.post(
                TURNSTILE_VERIFY_URL,
                data=payload,
                timeout=8.0,
            )
            data = resp.json()
        except Exception as exc:
            logger.warning("Turnstile verification request failed: %s", type(exc).__name__)
            raise DatarinError(
                ErrorCode.TURNSTILE_FAILED,
                "Không thể kết nối máy chủ xác thực chống bot. Vui lòng thử lại.",
                status_code=503,
            ) from exc

        if not data.get("success"):
            raise DatarinError(
                ErrorCode.TURNSTILE_FAILED,
                "Xác thực Cloudflare Turnstile thất bại. Vui lòng thử lại.",
                status_code=400,
            )
