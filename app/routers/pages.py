"""Server-rendered HTML pages with strictly public config hydration (zero secrets in HTML)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.container import AppContainer
from app.core.middleware import is_safe_redirect_url
from app.routers.deps import AuthContext, get_container, get_optional_auth

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["pages"])


def _base_ctx(request: Request, container: AppContainer, ctx: Optional[AuthContext], page: str) -> dict:
    pub = container.settings.public_config()
    pub["telegram_bot_username"] = container.telegram.bot_username
    return {
        "request": request,
        "page": page,
        "pub": pub,
        "current_user": container.auth._public_user_dict(ctx.user) if ctx else None,
        "csrf_token": ctx.session["csrf_token"] if ctx else "",
    }


@router.get("/", response_class=HTMLResponse)
async def landing_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    plans = await container.billing.list_plans(include_inactive=False)
    addons = await container.billing.list_addons(include_inactive=False)
    context = _base_ctx(request, container, ctx, "home")
    context["plans"] = plans
    context["addons"] = addons
    return templates.TemplateResponse(request, "index.html", context)


@router.get("/auth", response_class=HTMLResponse)
async def auth_page(
    request: Request,
    next: str = "/dashboard",
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    safe_next = next if is_safe_redirect_url(next) else "/dashboard"
    if ctx:
        return RedirectResponse(url=safe_next, status_code=302)
    context = _base_ctx(request, container, ctx, "auth")
    context["next_url"] = safe_next
    return templates.TemplateResponse(request, "auth.html", context)


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    if not ctx:
        return RedirectResponse(url="/auth?next=/dashboard", status_code=302)
    context = _base_ctx(request, container, ctx, "dashboard")
    return templates.TemplateResponse(request, "dashboard.html", context)


@router.get("/studio/{db_id}", response_class=HTMLResponse)
async def studio_page(
    db_id: str,
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    if not ctx:
        return RedirectResponse(url=f"/auth?next=/studio/{db_id}", status_code=302)
    context = _base_ctx(request, container, ctx, "studio")
    context["db_id"] = db_id
    return templates.TemplateResponse(request, "studio.html", context)


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    if not ctx:
        return RedirectResponse(url="/auth?next=/admin", status_code=302)
    if ctx.user["role"] not in ("OWNER", "ADMIN", "SUPPORT"):
        return RedirectResponse(url="/dashboard", status_code=302)
    context = _base_ctx(request, container, ctx, "admin")
    return templates.TemplateResponse(request, "admin.html", context)


@router.get("/docs", response_class=HTMLResponse)
async def docs_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    context = _base_ctx(request, container, ctx, "docs")
    return templates.TemplateResponse(request, "docs.html", context)


@router.get("/legal", response_class=HTMLResponse)
async def legal_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    context = _base_ctx(request, container, ctx, "legal")
    return templates.TemplateResponse(request, "legal.html", context)


@router.get("/status", response_class=HTMLResponse)
async def status_page(
    request: Request,
    ctx: Optional[AuthContext] = Depends(get_optional_auth),
    container: AppContainer = Depends(get_container),
):
    context = _base_ctx(request, container, ctx, "status")
    return templates.TemplateResponse(request, "status.html", context)
