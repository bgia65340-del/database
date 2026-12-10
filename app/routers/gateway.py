"""Branded Customer Database Gateway API (Section VI).

Endpoint URL pattern:
    POST /v1/database/{db_id}/execute
    POST /v1/database/{db_id}/batch
    GET  /v1/database/{db_id}/health

Authentication:
    Authorization: Bearer db_live_RANDOM_TOKEN
    (Query string tokens are rejected globally by SecurityMiddleware.)
"""

from __future__ import annotations

from typing import Any, List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from app.container import AppContainer
from app.errors import DatarinError, ErrorCode
from app.routers.deps import get_container

router = APIRouter(prefix="/v1/database", tags=["gateway"])


class ExecuteBody(BaseModel):
    sql: str
    params: Optional[List[Any]] = None


class BatchStatement(BaseModel):
    sql: str
    params: Optional[List[Any]] = None


class BatchBody(BaseModel):
    statements: List[BatchStatement]
    transactional: bool = True


def _extract_bearer_token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise DatarinError(
            ErrorCode.INVALID_TOKEN,
            "Thiếu header 'Authorization: Bearer db_live_...'.",
            status_code=401,
        )
    token = auth[7:].strip()
    if not token:
        raise DatarinError(ErrorCode.INVALID_TOKEN, "API Token trống.", 401)
    return token


@router.post("/{db_id}/execute")
async def gateway_execute(
    db_id: str,
    body: ExecuteBody,
    request: Request,
    container: AppContainer = Depends(get_container),
):
    token = _extract_bearer_token(request)
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    req_id = getattr(request.state, "request_id", "")
    return await container.gateway.execute_with_api_token(
        db_id=db_id,
        raw_token=token,
        statements=[(body.sql, body.params)],
        transactional=False,
        client_ip=ip,
        request_id=req_id,
    )


@router.post("/{db_id}/batch")
async def gateway_batch(
    db_id: str,
    body: BatchBody,
    request: Request,
    container: AppContainer = Depends(get_container),
):
    token = _extract_bearer_token(request)
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    req_id = getattr(request.state, "request_id", "")
    stmts = [(s.sql, s.params) for s in body.statements]
    return await container.gateway.execute_with_api_token(
        db_id=db_id,
        raw_token=token,
        statements=stmts,
        transactional=body.transactional,
        client_ip=ip,
        request_id=req_id,
    )


@router.get("/{db_id}/health")
async def gateway_db_health(
    db_id: str,
    request: Request,
    container: AppContainer = Depends(get_container),
):
    token = _extract_bearer_token(request)
    ip = getattr(request.state, "client_ip", "127.0.0.1")
    req_id = getattr(request.state, "request_id", "")
    res = await container.gateway.execute_with_api_token(
        db_id=db_id,
        raw_token=token,
        statements=[("SELECT 1 AS alive", None)],
        transactional=False,
        client_ip=ip,
        request_id=req_id,
    )
    return {
        "ok": True,
        "database_id": db_id,
        "alive": True,
        "latency_ms": res["metrics"]["duration_ms"],
        "request_id": req_id,
    }
