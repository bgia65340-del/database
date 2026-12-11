"""Billing, Plans, Add-ons, Coupons, VietQR Top-up, and Bank Webhook routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from app.container import AppContainer
from app.core.crypto import constant_time_equals
from app.errors import DatarinError, ErrorCode
from app.routers.deps import AuthContext, get_container, require_auth, require_not_maintenance

router = APIRouter(prefix="/api/v1/billing", tags=["billing"])


class TopupOrderBody(BaseModel):
    amount_vnd: int = 0
    plan_code: Optional[str] = None


class ClaimFreeBody(BaseModel):
    turnstile_token: Optional[str] = None


class PurchasePlanBody(BaseModel):
    plan_code: str
    action: str = "PURCHASE"  # PURCHASE | RENEW | UPGRADE
    coupon_code: Optional[str] = None


class PurchaseAddonBody(BaseModel):
    addon_code: str
    quantity_multiplier: int = 1


class BankWebhookBody(BaseModel):
    reference_code: str
    external_tx_id: str
    amount_vnd: int
    description: str = ""


@router.get("/catalog")
async def public_catalog(container: AppContainer = Depends(get_container)):
    plans = await container.billing.list_plans(include_inactive=False)
    addons = await container.billing.list_addons(include_inactive=False)
    cfg_res = await container.db.system_db.execute(
        "SELECT value FROM system_config WHERE key = 'free_plan_enabled' LIMIT 1"
    )
    free_enabled = (cfg_res.rows[0][0] == "true") if cfg_res.rows else True
    return {"ok": True, "plans": plans, "addons": addons, "free_plan_enabled": free_enabled}


@router.get("/history")
async def billing_history(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    wallet = await container.billing.get_wallet(ctx.user["id"])
    hist = await container.billing.list_user_history(ctx.user["id"])
    return {"ok": True, "wallet": wallet, **hist}


@router.post("/topup")
async def create_topup(
    body: TopupOrderBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    order = await container.billing.create_topup_order(
        user_id=ctx.user["id"], amount_vnd=body.amount_vnd, plan_code=body.plan_code
    )
    return {"ok": True, "order": order}


@router.post("/topup/check")
async def trigger_bank_check(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    """Allow user to ask backend to poll the Bank API — frontend NEVER asserts payment success!"""
    allowed, _, _ = await container.rate_limiter.allow(f"bankpoll:{ctx.user['id']}", 5, 60)
    if not allowed:
        raise DatarinError(ErrorCode.RATE_LIMITED, "Vui lòng đợi vài giây trước khi kiểm tra lại giao dịch.", 429)
    res = await container.billing.poll_bank_api_for_pending_orders()
    wallet = await container.billing.get_wallet(ctx.user["id"])
    return {"ok": True, "bank_check": res, "balance_vnd": int(wallet["balance_vnd"])}


@router.post("/bank-webhook")
async def bank_webhook(
    request: Request,
    container: AppContainer = Depends(get_container),
):
    """Authenticated backend webhook accepting BOTH single-tx payloads AND standard ACB batch JSON (`{"success": true, "data": [...]}`)."""
    expected = container.settings.bank_api_token
    auth_header = request.headers.get("authorization", "")
    provided = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else request.headers.get("x-bank-token", "")
    if not expected or not provided or not constant_time_equals(provided, expected):
        raise DatarinError(ErrorCode.ACCESS_DENIED, "Invalid bank webhook authentication token.", 403)

    try:
        payload = await request.json()
    except Exception:
        raise DatarinError(ErrorCode.INVALID_REQUEST, "JSON giao dịch ngân hàng không hợp lệ.", 400)

    # 1. Standard ACB / Bank batch list payload: {"success": true, "data": [{"transaction_id": "2792", "type": "IN", ...}]}
    if isinstance(payload, list) or (isinstance(payload, dict) and ("data" in payload or "transactions" in payload)):
        rec = await container.billing.reconcile_bank_payload_for_pending_orders(payload)
        return {"ok": True, "mode": "ACB_BATCH_RECONCILE", **rec}

    # 2. Direct single verified transaction webhook payload
    if not isinstance(payload, dict):
        raise DatarinError(ErrorCode.INVALID_REQUEST, "Định dạng payload không hợp lệ.", 400)
    tx_type = str(payload.get("type") or "IN").strip().upper()
    if tx_type in {"OUT", "DEBIT", "D", "-"}:
        return {"ok": True, "ignored": True, "reason": "OUTGOING_TRANSACTION"}

    ref_code = str(payload.get("reference_code") or "").strip()
    ext_id = str(payload.get("external_tx_id") or payload.get("transaction_id") or "").strip()
    amt = int(payload.get("amount_vnd") if payload.get("amount_vnd") is not None else (payload.get("amount") or 0))
    desc = str(payload.get("description") or "")
    return await container.billing.credit_topup_from_verified_bank_tx(
        reference_code=ref_code,
        external_tx_id=ext_id,
        received_amount_vnd=amt,
        raw_description=desc,
    )


@router.post("/claim-free")
async def claim_free(
    body: ClaimFreeBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.billing.activate_free_plan(
        user_id=ctx.user["id"],
        ip_address=ctx.ip_address,
        turnstile_token=body.turnstile_token,
        request_id=ctx.request_id,
    )


@router.post("/plans/purchase")
async def purchase_plan(
    body: PurchasePlanBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.billing.purchase_plan(
        user_id=ctx.user["id"],
        plan_code=body.plan_code,
        action=body.action,
        coupon_code=body.coupon_code,
    )


@router.post("/addons/purchase")
async def purchase_addon(
    body: PurchaseAddonBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.billing.purchase_addon(
        user_id=ctx.user["id"],
        addon_code=body.addon_code,
        quantity_multiplier=body.quantity_multiplier,
    )
