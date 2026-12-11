"""Authentication, Session, 2FA, and Security Settings API routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel

from app.container import AppContainer
from app.routers.deps import (
    AuthContext,
    clear_session_cookie,
    get_container,
    require_auth,
    set_session_cookie,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class RegisterBody(BaseModel):
    email: str
    username: str
    password: str
    turnstile_token: Optional[str] = None
    telegram_prelink_code: Optional[str] = None


class LoginBody(BaseModel):
    identifier: str
    password: str
    totp_code: Optional[str] = None
    turnstile_token: Optional[str] = None


class ReauthBody(BaseModel):
    password: Optional[str] = None
    totp_code: Optional[str] = None


class Enable2FABody(BaseModel):
    totp_code: str


class Disable2FABody(BaseModel):
    password: str
    totp_code: str


class ChangePasswordBody(BaseModel):
    current_password: str
    new_password: str


class UpdateProfilePrefsBody(BaseModel):
    locale: Optional[str] = None
    theme: Optional[str] = None


@router.post("/register")
async def register(
    body: RegisterBody,
    request: Request,
    response: Response,
    container: AppContainer = Depends(get_container),
):
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    ua = request.headers.get("user-agent", "")
    req_id = getattr(request.state, "request_id", "")
    result = await container.auth.register(
        email=body.email,
        username=body.username,
        password=body.password,
        turnstile_token=body.turnstile_token,
        telegram_prelink_code=body.telegram_prelink_code,
        ip_address=ip,
        user_agent=ua,
        request_id=req_id,
    )
    set_session_cookie(response, result["session"]["raw_token"], secure=container.settings.is_production)
    return {
        "ok": True,
        "user": result["user"],
        "csrf_token": result["session"]["csrf_token"],
    }


@router.post("/login")
async def login(
    body: LoginBody,
    request: Request,
    response: Response,
    container: AppContainer = Depends(get_container),
):
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    ua = request.headers.get("user-agent", "")
    req_id = getattr(request.state, "request_id", "")
    result = await container.auth.login(
        identifier=body.identifier,
        password=body.password,
        totp_code=body.totp_code,
        turnstile_token=body.turnstile_token,
        ip_address=ip,
        user_agent=ua,
        request_id=req_id,
    )
    set_session_cookie(response, result["session"]["raw_token"], secure=container.settings.is_production)
    return {
        "ok": True,
        "user": result["user"],
        "csrf_token": result["session"]["csrf_token"],
        "anomalous_login": result["anomalous_login"],
        "admin_2fa_recommended": result["admin_2fa_recommended"],
    }


@router.post("/logout")
async def logout(
    response: Response,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.auth.revoke_session(ctx.user["id"], ctx.session["id"])
    clear_session_cookie(response)
    return {"ok": True}


@router.get("/me")
async def me(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    return {
        "ok": True,
        "user": container.auth._public_user_dict(ctx.user),
        "csrf_token": ctx.session["csrf_token"],
        "reauth_active": container.auth.session_has_recent_reauth(ctx.session),
    }


@router.post("/reauth")
async def reauth(
    body: ReauthBody,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.auth.verify_reauth(
        user=ctx.user,
        session_id=ctx.session["id"],
        password=body.password,
        totp_code=body.totp_code,
    )
    return {"ok": True, "reauth_active": True}


@router.post("/rotate-session")
async def rotate_session(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    new_ses = await container.auth.rotate_session(
        old_session_id=ctx.session["id"],
        user_id=ctx.user["id"],
        ip_address=ctx.ip_address,
        user_agent=request.headers.get("user-agent", ""),
    )
    set_session_cookie(response, new_ses["raw_token"], secure=container.settings.is_production)
    return {"ok": True, "csrf_token": new_ses["csrf_token"]}


@router.get("/sessions")
async def list_sessions(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    items = await container.auth.list_sessions(ctx.user["id"], ctx.session["id"])
    return {"ok": True, "sessions": items}


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.auth.revoke_session(ctx.user["id"], session_id)
    return {"ok": True}


@router.post("/sessions/revoke-others")
async def revoke_other_sessions(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    cnt = await container.auth.revoke_all_sessions(ctx.user["id"], except_session_id=ctx.session["id"])
    return {"ok": True, "revoked_count": cnt}


@router.post("/2fa/setup")
async def setup_2fa(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    data = await container.auth.begin_2fa_setup(ctx.user)
    return {"ok": True, **data}


@router.post("/2fa/enable")
async def enable_2fa(
    body: Enable2FABody,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    # Re-fetch fresh user row containing newly written totp_secret_enc
    u = (await container.db.auth_db.execute("SELECT * FROM users WHERE id = ?", [ctx.user["id"]])).first_dict()
    data = await container.auth.confirm_2fa_enable(u or ctx.user, body.totp_code)
    return {"ok": True, **data}


@router.post("/2fa/disable")
async def disable_2fa(
    body: Disable2FABody,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.auth.disable_2fa(ctx.user, body.password, body.totp_code)
    return {"ok": True, "enabled": False}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordBody,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    new_ses = await container.auth.change_password(
        user=ctx.user,
        current_password=body.current_password,
        new_password=body.new_password,
        current_session_id=ctx.session["id"],
        ip_address=ctx.ip_address,
        user_agent=request.headers.get("user-agent", ""),
    )
    set_session_cookie(response, new_ses["raw_token"], secure=container.settings.is_production)
    return {"ok": True, "csrf_token": new_ses["csrf_token"]}


@router.patch("/preferences")
async def update_preferences(
    body: UpdateProfilePrefsBody,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    locale = body.locale if body.locale in ("vi", "en") else ctx.user.get("locale", "vi")
    theme = body.theme if body.theme in ("dark", "light") else ctx.user.get("theme", "dark")
    await container.db.auth_db.execute(
        "UPDATE users SET locale = ?, theme = ? WHERE id = ?",
        [locale, theme, ctx.user["id"]],
    )
    return {"ok": True, "locale": locale, "theme": theme}
