"""Telegram Webhook, Start Link, Pre-Registration Link, and Account Linking routes."""

from __future__ import annotations

import secrets
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from app.container import AppContainer
from app.errors import DatarinError, ErrorCode
from app.routers.deps import AuthContext, get_container, require_auth

router = APIRouter(prefix="/api/v1/telegram", tags=["telegram"])


class PrelinkBody(BaseModel):
    username: Optional[str] = None


class DevSimulateLinkBody(BaseModel):
    code: str
    username: Optional[str] = None
    telegram_id: Optional[str] = None
    telegram_username: Optional[str] = None


@router.post("/prelink-code")
async def generate_prelink_code(
    request: Request,
    body: Optional[PrelinkBody] = None,
    container: AppContainer = Depends(get_container),
):
    """Generate a random Telegram Start Link & `/link <user> <CODE>` token right on the registration page."""
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    desired = body.username if body else None
    data = await container.auth.create_telegram_prelink_code(
        desired_username=desired,
        ip_address=ip,
        bot_username=container.telegram.bot_username,
    )
    return {
        "ok": True,
        **data,
        "bot_username": container.telegram.bot_username,
        "bot_configured": container.settings.has_real_telegram_bot,
        "dev_mock_mode": container.telegram._is_mock_mode(),
    }


@router.get("/prelink-status")
async def check_prelink_status(
    code: str = Query(..., min_length=4, max_length=64),
    container: AppContainer = Depends(get_container),
):
    """Poll whether a pre-registration Telegram link code has been confirmed in Telegram."""
    status = await container.auth.get_telegram_prelink_status(code)
    return {"ok": True, **status}


@router.post("/link-code")
async def generate_link_code(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    data = await container.auth.create_telegram_link_code(
        ctx.user["id"],
        bot_username=container.telegram.bot_username,
    )
    return {
        "ok": True,
        **data,
        "bot_username": container.telegram.bot_username,
        "bot_configured": container.settings.has_real_telegram_bot,
        "dev_mock_mode": container.telegram._is_mock_mode(),
    }


@router.post("/dev-simulate-link")
async def dev_simulate_telegram_link(
    body: DevSimulateLinkBody,
    container: AppContainer = Depends(get_container),
):
    """Non-production local dev helper when TELEGRAM_BOT_TOKEN is not configured.

    Strictly disabled (404) in production or whenever a real Telegram bot token is configured.
    """
    if container.settings.is_production or not container.telegram._is_mock_mode():
        raise DatarinError(ErrorCode.NOT_FOUND, "Endpoint không khả dụng trong môi trường hiện tại.", 404)

    sim_tg_id = (body.telegram_id or "").strip() or str(800000000 + secrets.randbelow(99999999))
    sim_tg_user = (body.telegram_username or body.username or "local_dev_tg").strip().lstrip("@")
    cmd_text = f"/start link_{body.code.strip()}"
    result = await container.telegram.handle_webhook_update(
        {
            "message": {
                "chat": {"id": int(sim_tg_id)},
                "from": {"id": int(sim_tg_id), "username": sim_tg_user},
                "text": cmd_text,
            }
        }
    )
    return {"ok": True, "telegram_id": sim_tg_id, "telegram_username": sim_tg_user, **result}


@router.post("/webhook")
async def telegram_webhook(
    request: Request,
    container: AppContainer = Depends(get_container),
):
    header_secret = request.headers.get("x-telegram-bot-api-secret-token")
    container.telegram.verify_webhook_secret(header_secret)
    try:
        update = await request.json()
    except Exception:
        raise DatarinError(ErrorCode.INVALID_REQUEST, "Payload webhook Telegram không hợp lệ.", 400)
    if not isinstance(update, dict):
        return {"ok": True, "handled": False}
    return await container.telegram.handle_webhook_update(update)
