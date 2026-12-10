"""Shared bounded httpx.AsyncClient connection pool optimized for Render Free."""

from __future__ import annotations

from typing import Optional

import httpx

from app.config import Settings


class SharedHTTPClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: Optional[httpx.AsyncClient] = None

    async def start(self) -> None:
        if self._client is not None:
            return
        limits = httpx.Limits(
            max_connections=self._settings.http_pool_max_connections,
            max_keepalive_connections=self._settings.http_pool_max_keepalive,
            keepalive_expiry=20.0,
        )
        timeout = httpx.Timeout(connect=5.0, read=15.0, write=15.0, pool=5.0)
        self._client = httpx.AsyncClient(
            limits=limits,
            timeout=timeout,
            follow_redirects=False,  # Prevent open-redirect / SSRF pivot
            http2=False,
            headers={"User-Agent": "DATARIN-Cloud-Gateway/1.0"},
        )

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            raise RuntimeError("SharedHTTPClient has not been started.")
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
