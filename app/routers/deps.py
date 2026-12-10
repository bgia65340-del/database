"""FastAPI dependencies: Session Auth, CSRF Enforcement, RBAC (OWNER/ADMIN/SUPPORT/USER),
Admin Re-authentication, and Maintenance Mode guard.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from fastapi import Depends, Request, Response

from app.container import AppContainer
from app.core.crypto import constant_time_equals
from app.errors import DatarinError, ErrorCode

SESSION_COOKIE_NAME = "datarin_session"


@dataclass
class AuthContext:
    user: Dict[str, Any]
    session: Dict[str, Any]
    ip_address: str
    request_id: str


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def set_session_cookie(response: Response, raw_token: str, *, secure: bool) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=7 * 24 * 3600,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


async def get_optional_auth(
    request: Request, container: AppContainer = Depends(get_container)
) -> Optional[AuthContext]:
    raw = request.cookies.get(SESSION_COOKIE_NAME, "")
    if not raw:
        return None
    pair = await container.auth.get_session_and_user(raw)
    if not pair:
        return None
    session, user = pair
    return AuthContext(
        user=user,
        session=session,
        ip_address=getattr(request.state, "client_ip", "127.0.0.1"),
        request_id=getattr(request.state, "request_id", "req_unknown"),
    )


async def require_auth(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
) -> AuthContext:
    if ctx is None:
        raise DatarinError(ErrorCode.INVALID_CREDENTIALS, "Vui lòng đăng nhập để tiếp tục.", 401)
    # Enforce CSRF on every state-changing session-authenticated call
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_header = request.headers.get("x-csrf-token", "")
        if not csrf_header or not constant_time_equals(csrf_header, ctx.session["csrf_token"]):
            raise DatarinError(
                ErrorCode.CSRF_FAILED,
                "Xác thực CSRF thất bại. Vui lòng tải lại trang và thử lại.",
                status_code=403,
            )
    return ctx


async def require_not_maintenance(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
) -> AuthContext:
    if ctx.user["role"] in ("OWNER", "ADMIN"):
        return ctx
    res = await container.db.system_db.execute(
        "SELECT value FROM system_config WHERE key = 'maintenance_mode' LIMIT 1"
    )
    if res.rows and str(res.rows[0][0]).lower() == "true":
        msg_res = await container.db.system_db.execute(
            "SELECT value FROM system_config WHERE key = 'maintenance_message' LIMIT 1"
        )
        msg = msg_res.rows[0][0] if msg_res.rows else "Hệ thống đang bảo trì."
        raise DatarinError(ErrorCode.MAINTENANCE_MODE, msg, 503)
    return ctx


async def require_support(ctx: AuthContext = Depends(require_auth)) -> AuthContext:
    if ctx.user["role"] not in ("SUPPORT", "ADMIN", "OWNER"):
        raise DatarinError(ErrorCode.ACCESS_DENIED, "Bạn không có quyền truy cập khu vực hỗ trợ/quản trị.", 403)
    return ctx


async def require_admin(ctx: AuthContext = Depends(require_auth)) -> AuthContext:
    if ctx.user["role"] not in ("ADMIN", "OWNER"):
        raise DatarinError(ErrorCode.ACCESS_DENIED, "Chỉ quản trị viên (ADMIN/OWNER) mới có quyền thực hiện.", 403)
    return ctx


async def require_admin_reauth(
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
) -> AuthContext:
    if not container.auth.session_has_recent_reauth(ctx.session):
        raise DatarinError(
            ErrorCode.REAUTH_REQUIRED,
            "Thao tác quản trị nhạy cảm yêu cầu xác thực lại mật khẩu hoặc mã 2FA (trong 15 phút gần nhất).",
            status_code=403,
        )
    return ctx


async def require_owner(ctx: AuthContext = Depends(require_admin_reauth)) -> AuthContext:
    if ctx.user["role"] != "OWNER":
        raise DatarinError(ErrorCode.ACCESS_DENIED, "Chỉ chủ sở hữu hệ thống (OWNER) mới được phép.", 403)
    return ctx
