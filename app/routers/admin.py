"""Admin Panel API routes with strict RBAC (OWNER/ADMIN/SUPPORT), re-authentication, and audit logging."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.container import AppContainer
from app.routers.deps import (
    AuthContext,
    get_container,
    require_admin,
    require_admin_reauth,
    require_owner,
    require_support,
)

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


class UpdateUserBody(BaseModel):
    role: Optional[str] = None
    status: Optional[str] = None
    approve_free_override: Optional[bool] = None


class BalanceAdjustBody(BaseModel):
    delta_vnd: int
    reason: str


class UpdatePlanBody(BaseModel):
    name: Optional[str] = None
    price_vnd: Optional[int] = None
    storage_mb: Optional[int] = None
    rows_read_limit: Optional[int] = None
    rows_written_limit: Optional[int] = None
    max_databases: Optional[int] = None
    max_tokens: Optional[int] = None
    rate_limit_rps: Optional[int] = None
    duration_days: Optional[int] = None
    is_active: Optional[int] = None
    is_public: Optional[int] = None


class UpdateAddonBody(BaseModel):
    price_vnd: Optional[int] = None
    quantity: Optional[int] = None
    is_active: Optional[bool] = None


class CreateCouponBody(BaseModel):
    code: str
    discount_type: str = "PERCENT"
    discount_value: int
    min_order_vnd: int = 0
    max_discount_vnd: int = 0
    max_uses: int = 100
    valid_days: int = 30


class AddTursoSourceBody(BaseModel):
    code: str
    name: str
    org_slug: str
    group_name: str = "default"
    api_base_url: str = "https://api.turso.tech"
    platform_token: Optional[str] = None
    group_token: Optional[str] = None
    provider_mode: str = "TURSO_CLOUD"
    commercial_verified: bool = True
    can_create_databases: bool = True
    total_storage_mb: int = 9216
    max_databases: int = 100
    rows_read_capacity: int = 1_000_000_000
    rows_written_capacity: int = 25_000_000


class UpdateTursoSourceBody(BaseModel):
    status: Optional[str] = None
    provisioning_enabled: Optional[bool] = None
    commercial_verified: Optional[bool] = None
    can_create_databases: Optional[bool] = None
    total_storage_mb: Optional[int] = None
    max_databases: Optional[int] = None
    rows_read_capacity: Optional[int] = None
    rows_written_capacity: Optional[int] = None
    platform_token: Optional[str] = None
    group_token: Optional[str] = None
    org_slug: Optional[str] = None
    group_name: Optional[str] = None


class SetConfigBody(BaseModel):
    key: str
    value: str


class IpRuleBody(BaseModel):
    ip_address: str
    status: str  # NORMAL | WATCHLIST | BLOCKED | ALLOWLISTED
    note: str = ""


class AnnouncementBody(BaseModel):
    title: str
    body: str
    level: str = "INFO"


@router.get("/overview")
async def admin_overview(
    ctx: AuthContext = Depends(require_support),
    container: AppContainer = Depends(get_container),
):
    kpis = await container.admin.get_overview_kpis()
    health = await container.admin.get_system_health()
    return {"ok": True, "kpis": kpis, "health": health, "actor_role": ctx.user["role"]}


@router.get("/collections")
async def admin_collections(
    ctx: AuthContext = Depends(require_support),
    container: AppContainer = Depends(get_container),
):
    data = await container.admin.list_admin_collections()
    plans = await container.billing.list_plans(include_inactive=True)
    addons = await container.billing.list_addons(include_inactive=True)
    sources = await container.turso_pool.list_sources_public()
    # SUPPORT cannot inspect audit logs or Turso source topology details
    if ctx.user["role"] == "SUPPORT":
        data["audit_logs"] = []
        sources = [
            {"id": s["id"], "code": s["code"], "status": s["status"], "connection_status": s["connection_status"]}
            for s in sources
        ]
    return {"ok": True, "plans": plans, "addons": addons, "turso_sources": sources, **data}


@router.get("/users")
async def admin_list_users(
    search: str = "",
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    ctx: AuthContext = Depends(require_support),
    container: AppContainer = Depends(get_container),
):
    users = await container.admin.list_users(search=search, limit=limit, offset=offset)
    return {"ok": True, "users": users}


@router.patch("/users/{target_user_id}")
async def admin_update_user(
    target_user_id: str,
    body: UpdateUserBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    updated = await container.admin.update_user_role_or_status(
        target_user_id=target_user_id,
        role=body.role,
        status=body.status,
        approve_free_override=body.approve_free_override,
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "user": updated}


@router.post("/users/{target_user_id}/adjust-balance")
async def admin_adjust_balance(
    target_user_id: str,
    body: BalanceAdjustBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    return await container.billing.admin_adjust_balance(
        target_user_id=target_user_id,
        delta_vnd=body.delta_vnd,
        reason=body.reason,
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.patch("/plans/{plan_code}")
async def admin_update_plan(
    plan_code: str,
    body: UpdatePlanBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    plan = await container.admin.update_plan(
        plan_code=plan_code,
        fields=body.model_dump(exclude_none=True),
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "plan": plan}


@router.patch("/addons/{addon_code}")
async def admin_update_addon(
    addon_code: str,
    body: UpdateAddonBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    addon = await container.admin.update_addon(
        addon_code=addon_code,
        price_vnd=body.price_vnd,
        quantity=body.quantity,
        is_active=body.is_active,
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "addon": addon}


@router.post("/coupons")
async def admin_create_coupon(
    body: CreateCouponBody,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    coupon = await container.admin.create_coupon(
        code=body.code,
        discount_type=body.discount_type,
        discount_value=body.discount_value,
        min_order_vnd=body.min_order_vnd,
        max_discount_vnd=body.max_discount_vnd,
        max_uses=body.max_uses,
        valid_days=body.valid_days,
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "coupon": coupon}


@router.get("/turso-sources")
async def admin_list_sources(
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    return {"ok": True, "sources": await container.turso_pool.list_sources_public()}


@router.post("/turso-sources")
async def admin_add_source(
    body: AddTursoSourceBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    src = await container.turso_pool.add_source(
        code=body.code,
        name=body.name,
        org_slug=body.org_slug,
        group_name=body.group_name,
        api_base_url=body.api_base_url,
        platform_token=body.platform_token,
        group_token=body.group_token,
        provider_mode=body.provider_mode,
        commercial_verified=body.commercial_verified,
        can_create_databases=body.can_create_databases,
        total_storage_mb=body.total_storage_mb,
        max_databases=body.max_databases,
        rows_read_capacity=body.rows_read_capacity,
        rows_written_capacity=body.rows_written_capacity,
        actor_id=ctx.user["id"],
    )
    await container.audit.log_audit(
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        action="ADD_TURSO_SOURCE",
        target_type="turso_source",
        target_id=src["id"],
        after={"code": src["code"], "status": src["status"], "provider_mode": src["provider_mode"]},
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "source": src}


@router.patch("/turso-sources/{source_id}")
async def admin_update_source(
    source_id: str,
    body: UpdateTursoSourceBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    src = await container.turso_pool.update_source(source_id, **body.model_dump(exclude_none=True))
    await container.audit.log_audit(
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        action="UPDATE_TURSO_SOURCE",
        target_type="turso_source",
        target_id=source_id,
        after={"status": src["status"], "provisioning_enabled": src["provisioning_enabled"]},
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "source": src}


@router.post("/turso-sources/{source_id}/health-check")
async def admin_check_source_health(
    source_id: str,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    src = await container.turso_pool.health_check_source(source_id)
    return {"ok": True, "source": src}


@router.post("/config")
async def admin_set_config(
    body: SetConfigBody,
    ctx: AuthContext = Depends(require_admin_reauth),
    container: AppContainer = Depends(get_container),
):
    res = await container.admin.set_system_config(
        key=body.key,
        value=body.value,
        actor_id=ctx.user["id"],
        actor_role=ctx.user["role"],
        ip_address=ctx.ip_address,
        request_id=ctx.request_id,
    )
    return {"ok": True, "config": res}


@router.post("/ip-rules")
async def admin_set_ip_rule(
    body: IpRuleBody,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    st = body.status.upper()
    if st not in {"NORMAL", "WATCHLIST", "BLOCKED", "ALLOWLISTED"}:
        st = "NORMAL"
    from app.core.timezone import utc_now_iso

    now = utc_now_iso()
    await container.db.auth_db.execute(
        """
        INSERT INTO ip_registry (ip_address, status, accounts_count, free_claims_count, note, updated_by, created_at, updated_at)
        VALUES (?, ?, 0, 0, ?, ?, ?, ?)
        ON CONFLICT(ip_address) DO UPDATE SET status = excluded.status, note = excluded.note, updated_by = excluded.updated_by, updated_at = excluded.updated_at
        """,
        [body.ip_address.strip(), st, body.note[:200], ctx.user["id"], now, now],
    )
    await container.audit.log_audit(
        actor_id=ctx.user["id"], actor_role=ctx.user["role"], action="SET_IP_RULE",
        target_type="ip_registry", target_id=body.ip_address.strip(), after={"status": st, "note": body.note},
        ip_address=ctx.ip_address, request_id=ctx.request_id,
    )
    return {"ok": True}


@router.delete("/sessions/{session_id}")
async def admin_revoke_session(
    session_id: str,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    await container.db.auth_db.execute("UPDATE sessions SET is_revoked = 1 WHERE id = ?", [session_id])
    await container.audit.log_audit(
        actor_id=ctx.user["id"], actor_role=ctx.user["role"], action="FORCE_REVOKE_SESSION",
        target_type="session", target_id=session_id, ip_address=ctx.ip_address, request_id=ctx.request_id,
    )
    return {"ok": True}


@router.delete("/tokens/{token_id}")
async def admin_revoke_token(
    token_id: str,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    await container.tokens.revoke_token(ctx.user["id"], token_id, is_admin=True)
    await container.audit.log_audit(
        actor_id=ctx.user["id"], actor_role=ctx.user["role"], action="FORCE_REVOKE_API_TOKEN",
        target_type="api_token", target_id=token_id, ip_address=ctx.ip_address, request_id=ctx.request_id,
    )
    return {"ok": True}


@router.post("/announcements")
async def admin_create_announcement(
    body: AnnouncementBody,
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    ann = await container.admin.create_announcement(
        title=body.title, body=body.body, level=body.level, actor_id=ctx.user["id"]
    )
    return {"ok": True, "announcement": ann}


@router.post("/scheduler/run")
async def admin_run_scheduler(
    health_checks: bool = Query(False),
    ctx: AuthContext = Depends(require_admin),
    container: AppContainer = Depends(get_container),
):
    return await container.tasks.run_scheduler_tick(include_health_checks=health_checks)


@router.post("/keys/rotate-check")
async def owner_check_key_rotation(
    ctx: AuthContext = Depends(require_owner),
    container: AppContainer = Depends(get_container),
):
    """OWNER-only routine to re-encrypt stored Turso source credentials under the latest primary key."""
    res = await container.db.system_db.execute("SELECT id, platform_token_enc, group_token_enc FROM turso_sources")
    rotated = 0
    for row in res.to_dicts():
        aad = f"turso_source:{row['id']}"
        changed = False
        p_enc = row["platform_token_enc"]
        g_enc = row["group_token_enc"]
        if p_enc:
            p_enc, c1 = container.cipher.rotate_ciphertext(p_enc, aad=aad)
            changed = changed or c1
        if g_enc:
            g_enc, c2 = container.cipher.rotate_ciphertext(g_enc, aad=aad)
            changed = changed or c2
        if changed:
            await container.db.system_db.execute(
                "UPDATE turso_sources SET platform_token_enc = ?, group_token_enc = ? WHERE id = ?",
                [p_enc, g_enc, row["id"]],
            )
            rotated += 1
    await container.audit.log_audit(
        actor_id=ctx.user["id"], actor_role=ctx.user["role"], action="ROTATE_SOURCE_KEYS",
        target_type="keyring", after={"rotated_sources": rotated}, ip_address=ctx.ip_address, request_id=ctx.request_id,
    )
    return {"ok": True, "rotated_sources": rotated, "primary_key_id": container.cipher.primary_key_id}
