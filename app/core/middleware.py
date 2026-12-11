"""HTTP security middleware: Request ID, Origin verification, safe IP extraction,
security headers (CSP, HSTS, Frame-Ancestors, no-store), body size caps, and open-redirect guard.
"""

from __future__ import annotations

import ipaddress
import secrets
from typing import Callable, Optional
from urllib.parse import urlparse

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import Settings
from app.core.crypto import constant_time_equals
from app.errors import ErrorCode

FORBIDDEN_TOKEN_QUERY_PARAMS = {"token", "api_token", "api_key", "database_token", "access_token", "auth"}
ORIGIN_BYPASS_ALLOWED_PATHS = {
    "/api/v1/health",
    "/api/v1/telegram/webhook",
    "/api/v1/billing/bank-webhook",
}


def is_safe_redirect_url(target: str) -> bool:
    """Prevent open-redirect attacks: only allow relative internal paths."""
    if not target:
        return False
    stripped = target.strip()
    if stripped.startswith("//") or "\\" in stripped:
        return False
    parsed = urlparse(stripped)
    if parsed.scheme or parsed.netloc:
        return False
    return stripped.startswith("/")


def extract_client_ip(request: Request, settings: Settings, origin_verified: bool) -> str:
    """Extract client IP safely.

    NEVER trust CF-Connecting-IP or X-Forwarded-For unless the request has been
    verified to arrive from Cloudflare / trusted proxy (via origin secret or explicit trusted-proxy mode).
    """
    direct_ip = request.client.host if request.client else "127.0.0.1"
    trust_proxy_headers = False
    if settings.origin_auth_secret:
        trust_proxy_headers = origin_verified
    elif settings.trusted_proxy_enabled and not settings.is_production:
        trust_proxy_headers = True
    elif settings.trusted_proxy_enabled and settings.is_production:
        # In production behind Render/Cloudflare without origin secret, only accept valid IP format
        # from CF-Connecting-IP when direct peer is a private/proxy address.
        try:
            addr = ipaddress.ip_address(direct_ip)
            trust_proxy_headers = addr.is_private or addr.is_loopback
        except ValueError:
            trust_proxy_headers = False

    if trust_proxy_headers:
        for header in ("cf-connecting-ip", "x-forwarded-for"):
            raw = request.headers.get(header)
            if raw:
                candidate = raw.split(",")[0].strip()
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    continue
    return direct_ip


def build_csp_header(settings: Settings) -> str:
    """Strict Content-Security-Policy allowing only self resources & Cloudflare Turnstile."""
    turnstile = "https://challenges.cloudflare.com"
    return "; ".join(
        [
            "default-src 'self'",
            f"script-src 'self' {turnstile}",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: https://img.vietqr.io",
            "font-src 'self' data:",
            f"connect-src 'self' {turnstile}",
            f"frame-src {turnstile}",
            "frame-ancestors 'none'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
        ]
    )


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self.settings = settings
        self._csp = build_csp_header(settings)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        request_id = f"req_{secrets.token_hex(8)}"
        request.state.request_id = request_id

        # 1. Origin authentication (protects direct Render origin bypass when configured)
        origin_verified = False
        if self.settings.origin_auth_secret:
            provided_origin = request.headers.get("x-datarin-origin-secret", "")
            origin_verified = bool(
                provided_origin
                and constant_time_equals(provided_origin, self.settings.origin_auth_secret)
            )
            if (
                self.settings.is_production
                and not origin_verified
                and request.url.path not in ORIGIN_BYPASS_ALLOWED_PATHS
            ):
                return JSONResponse(
                    status_code=403,
                    content={
                        "ok": False,
                        "error": {
                            "code": ErrorCode.ACCESS_DENIED,
                            "message": "Direct origin access is forbidden. Route through the official domain.",
                            "request_id": request_id,
                        },
                    },
                    headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
                )

        request.state.origin_verified = origin_verified
        request.state.client_ip = extract_client_ip(request, self.settings, origin_verified)

        # 2. Reject tokens in query strings globally on API & Gateway routes
        path = request.url.path
        if path.startswith("/v1/") or path.startswith("/api/"):
            lower_params = {k.lower() for k in request.query_params.keys()}
            if lower_params & FORBIDDEN_TOKEN_QUERY_PARAMS:
                return JSONResponse(
                    status_code=400,
                    content={
                        "ok": False,
                        "error": {
                            "code": ErrorCode.TOKEN_IN_QUERY_FORBIDDEN,
                            "message": "Authentication tokens must never be passed in query parameters. Use the Authorization header.",
                            "request_id": request_id,
                        },
                    },
                    headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
                )

        # 3. Enforce max request body size using Content-Length guard
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                cl = int(content_length)
                if cl > self.settings.max_request_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "ok": False,
                            "error": {
                                "code": ErrorCode.FILE_TOO_LARGE,
                                "message": "Request payload exceeds the maximum allowed HTTP request size.",
                                "request_id": request_id,
                            },
                        },
                        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "ok": False,
                        "error": {
                            "code": ErrorCode.INVALID_REQUEST,
                            "message": "Malformed Content-Length header.",
                            "request_id": request_id,
                        },
                    },
                    headers={"X-Request-ID": request_id},
                )

        # 4. Prevent basic HTTP request smuggling ambiguity (reject simultaneous TE + CL)
        if request.headers.get("transfer-encoding") and content_length:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": {
                        "code": ErrorCode.INVALID_REQUEST,
                        "message": "Ambiguous framing headers are not permitted.",
                        "request_id": request_id,
                    },
                },
                headers={"X-Request-ID": request_id},
            )

        # 5. Strict Content-Type check on JSON APIs (exclude multipart upload & empty body)
        if (
            request.method in {"POST", "PUT", "PATCH"}
            and (path.startswith("/api/v1/") or path.startswith("/v1/database/"))
            and "/import" not in path
            and "/restore" not in path
        ):
            ct = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
            cl_num = int(content_length) if (content_length and content_length.isdigit()) else 0
            if cl_num > 0 and ct and ct not in {"application/json", "multipart/form-data"}:
                return JSONResponse(
                    status_code=415,
                    content={
                        "ok": False,
                        "error": {
                            "code": ErrorCode.INVALID_REQUEST,
                            "message": "Unsupported Content-Type. Expected application/json.",
                            "request_id": request_id,
                        },
                    },
                    headers={"X-Request-ID": request_id},
                )

        response = await call_next(request)

        # 6. Apply hardened security headers
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["Content-Security-Policy"] = self._csp
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

        # Remove potentially leaky Server header value if present
        if "server" in response.headers:
            del response.headers["server"]

        # HSTS on HTTPS or verified production behind TLS proxy
        is_https = (
            request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto", "").lower() == "https"
        )
        if self.settings.is_production and is_https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # Cache-Control: no-store on all sensitive/API/dashboard/admin paths
        if (
            path.startswith("/api/")
            or path.startswith("/v1/")
            or path.startswith("/dashboard")
            or path.startswith("/studio")
            or path.startswith("/admin")
            or path.startswith("/auth")
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"

        return response
