"""Telegram Webhook & Account Linking routes (Section XIII)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.container import AppContainer
from app.routers.deps import AuthContext, get_container, require_auth

router = APIRouter(prefix="/api/v1/telegram", tags=["telegram"])


@router.post("/link-code")
async def generate_link_code(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    data = await container.auth.create_telegram_link_code(ctx.user["id"])
    return {
        "ok": True,
        **data,
        "bot_username": container.settings.telegram_bot_username,
    }


@router.post("/webhook")
async def telegram_webhook(
    request: Request,
    container: AppContainer = Depends(get_container),
):
    header_secret = request.headers.get("x-telegram-bot-api-secret-token")
    container.telegram.verify_webhook_secret(header_secret)
    update = await request.json()
    return await container.telegram.handle_webhook_update(update)
