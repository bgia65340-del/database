"""DATARIN — Database Cloud Platform V1.0 FastAPI Entrypoint.

Start command (Render):
    uvicorn app.main:app --host 0.0.0.0 --port $PORT
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.container import AppContainer
from app.core.middleware import SecurityMiddleware
from app.errors import DatarinError, ErrorCode
from app.routers import admin, auth, billing, dashboard, databases, gateway, pages, scheduler, telegram, tokens

logger = logging.getLogger("datarin.main")
STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    settings = custom_settings or get_settings()
    container = AppContainer(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await container.start()
        app.state.container = container
        logger.info("DATARIN Database Cloud Platform V1.1 (NO-R2) started (env=%s)", settings.app_env)
        try:
            yield
        finally:
            await container.shutdown()
            logger.info("DATARIN graceful shutdown completed.")

    # Disable internal OpenAPI/Swagger endpoints in production (Section XVI.7)
    app = FastAPI(
        title="DATARIN Database Cloud",
        version="1.1.0",
        docs_url=None if settings.is_production else "/api/internal-docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/api/internal-openapi.json",
        lifespan=lifespan,
    )
    app.state.container = container

    # Strict CORS whitelist (never wildcard with credentials)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
    )
    app.add_middleware(SecurityMiddleware, settings=settings)

    # Safe, zero-leak global exception handlers
    @app.exception_handler(DatarinError)
    async def handle_datarin_error(request: Request, exc: DatarinError):
        req_id = getattr(request.state, "request_id", "req_unknown")
        payload = {
            "ok": False,
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
            },
        }
        if exc.details:
            payload["error"]["details"] = exc.details
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError):
        req_id = getattr(request.state, "request_id", "req_unknown")
        return JSONResponse(
            status_code=422,
            content={
                "ok": False,
                "error": {
                    "code": ErrorCode.INVALID_REQUEST,
                    "message": "Dữ liệu đầu vào không đúng định dạng yêu cầu.",
                    "request_id": req_id,
                },
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception):
        req_id = getattr(request.state, "request_id", "req_unknown")
        logger.error("Unhandled exception [%s]: %s", req_id, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "ok": False,
                "error": {
                    "code": ErrorCode.INTERNAL_ERROR,
                    "message": "Đã xảy ra lỗi hệ thống tạm thời. Vui lòng thử lại sau.",
                    "request_id": req_id,
                },
            },
        )

    # Static assets ONLY (backend source code is completely outside static/)
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # Register modular routers
    app.include_router(pages.router)
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(databases.router)
    app.include_router(tokens.router)
    app.include_router(billing.router)
    app.include_router(gateway.router)
    app.include_router(telegram.router)
    app.include_router(scheduler.router)
    app.include_router(admin.router)

    return app


app = create_app()
