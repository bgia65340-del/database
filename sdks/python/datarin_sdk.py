"""Official DATARIN Database Cloud Python SDK (Sync & Async).

Usage:
    from datarin_sdk import DatarinClient

    db = DatarinClient(
        database_url="https://db.example.com/v1/database/db_example123",
        token="db_live_YOUR_TOKEN_HERE",
    )
    res = db.execute("SELECT id, name FROM users WHERE active = ? LIMIT 10", [1])
    print(res["rows"], res["metrics"])
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx


class DatarinAPIError(Exception):
    def __init__(self, code: str, message: str, status_code: int, request_id: str = "") -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.status_code = status_code
        self.request_id = request_id


class DatarinClient:
    """Synchronous DATARIN Gateway client with connection reuse."""

    def __init__(self, database_url: str, token: str, timeout: float = 12.0) -> None:
        self.database_url = database_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {token.strip()}",
            "Content-Type": "application/json",
            "User-Agent": "datarin-python-sdk/1.0",
        }
        self._client = httpx.Client(timeout=timeout, headers=self._headers)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "DatarinClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _handle(self, resp: httpx.Response) -> Dict[str, Any]:
        data = resp.json()
        if not resp.is_success or not data.get("ok"):
            err = data.get("error", {})
            raise DatarinAPIError(
                err.get("code", "UNKNOWN_ERROR"),
                err.get("message", f"HTTP {resp.status_code}"),
                resp.status_code,
                err.get("request_id", ""),
            )
        return data

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"sql": sql}
        if params is not None:
            payload["params"] = list(params)
        data = self._handle(self._client.post(f"{self.database_url}/execute", json=payload))
        first = data["results"][0]
        return {**first, "metrics": data["metrics"], "request_id": data["request_id"]}

    def batch(
        self,
        statements: Sequence[Tuple[str, Optional[Sequence[Any]]]],
        *,
        transactional: bool = True,
    ) -> Dict[str, Any]:
        payload = {
            "transactional": transactional,
            "statements": [{"sql": s, "params": list(p) if p is not None else None} for s, p in statements],
        }
        return self._handle(self._client.post(f"{self.database_url}/batch", json=payload))

    def health(self) -> Dict[str, Any]:
        return self._handle(self._client.get(f"{self.database_url}/health"))


class AsyncDatarinClient:
    """Asynchronous DATARIN Gateway client ideal for FastAPI & aiogram Telegram Bots."""

    def __init__(self, database_url: str, token: str, timeout: float = 12.0) -> None:
        self.database_url = database_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {token.strip()}",
            "Content-Type": "application/json",
            "User-Agent": "datarin-python-sdk-async/1.0",
        }
        self._client = httpx.AsyncClient(timeout=timeout, headers=self._headers)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncDatarinClient":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    def _handle(self, resp: httpx.Response) -> Dict[str, Any]:
        data = resp.json()
        if not resp.is_success or not data.get("ok"):
            err = data.get("error", {})
            raise DatarinAPIError(
                err.get("code", "UNKNOWN_ERROR"),
                err.get("message", f"HTTP {resp.status_code}"),
                resp.status_code,
                err.get("request_id", ""),
            )
        return data

    async def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"sql": sql}
        if params is not None:
            payload["params"] = list(params)
        resp = await self._client.post(f"{self.database_url}/execute", json=payload)
        data = self._handle(resp)
        first = data["results"][0]
        return {**first, "metrics": data["metrics"], "request_id": data["request_id"]}

    async def batch(
        self,
        statements: Sequence[Tuple[str, Optional[Sequence[Any]]]],
        *,
        transactional: bool = True,
    ) -> Dict[str, Any]:
        payload = {
            "transactional": transactional,
            "statements": [{"sql": s, "params": list(p) if p is not None else None} for s, p in statements],
        }
        resp = await self._client.post(f"{self.database_url}/batch", json=payload)
        return self._handle(resp)

    async def health(self) -> Dict[str, Any]:
        resp = await self._client.get(f"{self.database_url}/health")
        return self._handle(resp)
