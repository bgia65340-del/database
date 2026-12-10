"""API Token Management routes (Section X)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.container import AppContainer
from app.routers.deps import AuthContext, get_container, require_auth, require_not_maintenance

router = APIRouter(prefix="/api/v1/tokens", tags=["tokens"])


class CreateTokenBody(BaseModel):
    name: str
    permission: str = "READ_ONLY"
    allowed_db_ids: Optional[List[str]] = None
    allowed_ips: Optional[List[str]] = None
    expires_in_days: Optional[int] = None


@router.get("")
async def list_tokens(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    items = await container.tokens.list_tokens(ctx.user["id"])
    return {"ok": True, "tokens": items}


@router.post("")
async def create_token(
    body: CreateTokenBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    created = await container.tokens.create_token(
        user_id=ctx.user["id"],
        name=body.name,
        permission=body.permission,
        allowed_db_ids=body.allowed_db_ids,
        allowed_ips=body.allowed_ips,
        expires_in_days=body.expires_in_days,
    )
    return {"ok": True, "token": created}


@router.delete("/{token_id}")
async def revoke_token(
    token_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.tokens.revoke_token(ctx.user["id"], token_id)
    return {"ok": True, "revoked": True}
