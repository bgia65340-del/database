"""Public Health/Status and External Authenticated Scheduler Tick endpoints (Section XX)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from app.container import AppContainer
from app.core.crypto import constant_time_equals
from app.core.timezone import format_vn, utc_now_iso
from app.errors import DatarinError, ErrorCode
from app.routers.deps import get_container

router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/health")
async def health(container: AppContainer = Depends(get_container)):
    auth_ok, _, _ = await container.db.auth_db.health_check()
    bill_ok, _, _ = await container.db.billing_db.health_check()
    sys_ok, _, _ = await container.db.system_db.health_check()
    ok = auth_ok and bill_ok and sys_ok
    return {
        "ok": ok,
        "status": "operational" if ok else "degraded",
        "timestamp_utc": utc_now_iso(),
    }


@router.get("/status")
async def public_status(container: AppContainer = Depends(get_container)):
    """Public status page data — exposes ONLY high-level customer-facing service states (zero internal topology)."""
    auth_ok, _, _ = await container.db.auth_db.health_check()
    bill_ok, _, _ = await container.db.billing_db.health_check()
    sys_ok, _, _ = await container.db.system_db.health_check()
    sources = await container.turso_pool.list_sources_public()
    active_sources = sum(1 for s in sources if s["status"] == "ACTIVE")

    ann = (
        await container.db.system_db.execute(
            "SELECT id, title, body, level, created_at FROM announcements WHERE is_active = 1 ORDER BY created_at DESC LIMIT 5"
        )
    ).to_dicts()
    cfg = (
        await container.db.system_db.execute(
            "SELECT value FROM system_config WHERE key = 'maintenance_mode' LIMIT 1"
        )
    ).rows
    maint = bool(cfg and cfg[0][0] == "true")

    now = utc_now_iso()
    return {
        "ok": True,
        "overall": "maintenance" if maint else ("operational" if (auth_ok and bill_ok and sys_ok) else "degraded"),
        "checked_at_utc": now,
        "checked_at_vn": format_vn(now),
        "components": [
            {"name": "Web Console & Account Service", "status": "operational" if auth_ok else "degraded"},
            {"name": "Billing & VietQR Checkout", "status": "operational" if bill_ok else "degraded"},
            {"name": "Database Cloud API Gateway", "status": "operational" if sys_ok else "degraded"},
            {"name": "Managed Storage Clusters", "status": "operational" if active_sources > 0 else "degraded"},
        ],
        "announcements": ann,
    }


@router.post("/internal/scheduler/tick")
async def external_scheduler_tick(
    request: Request,
    health_checks: bool = Query(False),
    container: AppContainer = Depends(get_container),
):
    """External authenticated cron trigger for expiry scan, backup retries, retention cleanup, and bank polling."""
    expected = container.settings.scheduler_secret
    provided = request.headers.get("x-datarin-scheduler-secret", "")
    if not expected or not provided or not constant_time_equals(provided, expected):
        raise DatarinError(ErrorCode.ACCESS_DENIED, "Invalid scheduler authentication secret.", 403)
    return await container.tasks.run_scheduler_tick(include_health_checks=health_checks)
