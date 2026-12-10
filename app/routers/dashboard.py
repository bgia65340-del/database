"""Customer Dashboard overview, activity charts, alerts, and restore code routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.container import AppContainer
from app.core.timezone import format_vn, utc_after_iso
from app.errors import DatarinError, ErrorCode
from app.routers.deps import AuthContext, get_container, require_auth

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/overview")
async def overview(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    uid = ctx.user["id"]
    usage = await container.quota.get_usage_snapshot(uid)
    wallet = await container.billing.get_wallet(uid)
    dbs = await container.databases.list_databases(uid)
    tokens = await container.tokens.list_tokens(uid)
    history = await container.billing.list_user_history(uid)
    backups = await container.backup_engine.list_backups(uid)

    # Last 24h real activity buckets for SVG chart
    since_24h = utc_after_iso(hours=-24)
    ev_res = await container.db.system_db.execute(
        """
        SELECT bucket_hour,
               COALESCE(SUM(rows_read), 0) AS rows_read,
               COALESCE(SUM(rows_written), 0) AS rows_written,
               COALESCE(SUM(api_requests), 0) AS api_requests
        FROM quota_events
        WHERE user_id = ? AND bucket_hour >= ?
        GROUP BY bucket_hour
        ORDER BY bucket_hour ASC
        """,
        [uid, since_24h],
    )
    activity = ev_res.to_dicts()

    # Active announcements
    ann_res = await container.db.system_db.execute(
        "SELECT id, title, body, level, created_at FROM announcements WHERE is_active = 1 ORDER BY created_at DESC LIMIT 5"
    )

    alerts = []
    if not ctx.user.get("telegram_id"):
        alerts.append(
            {
                "level": "orange",
                "code": "LINK_TELEGRAM",
                "message": "Liên kết Telegram để kích hoạt gói dịch vụ và nhận bản sao lưu mã hóa tự động.",
            }
        )
    if usage.get("has_plan"):
        m = usage["metrics"]
        for label, key in [("Dòng đọc", "rows_read"), ("Dòng ghi", "rows_written"), ("Dung lượng", "storage")]:
            lvl = m[key]["level"]
            if lvl in ("yellow", "orange", "red", "locked"):
                alerts.append(
                    {
                        "level": lvl,
                        "code": f"QUOTA_{key.upper()}",
                        "message": f"{label} đã sử dụng {m[key]['percent']}% ({lvl.upper()}).",
                    }
                )
        usage["expires_at_vn"] = format_vn(usage.get("expires_at"))

    return {
        "ok": True,
        "user": container.auth._public_user_dict(ctx.user),
        "wallet": {
            "balance_vnd": int(wallet["balance_vnd"]),
            "total_deposited_vnd": int(wallet["total_deposited_vnd"]),
            "total_spent_vnd": int(wallet["total_spent_vnd"]),
        },
        "usage": usage,
        "databases": dbs,
        "tokens_count": sum(1 for t in tokens if t["is_active"]),
        "backups_count": len(backups),
        "recent_orders": history["orders"][:10],
        "recent_transactions": history["transactions"][:10],
        "active_addons": history["addons"][:10],
        "activity_24h": activity,
        "alerts": alerts,
        "announcements": ann_res.to_dicts(),
    }


@router.post("/restore-code")
async def generate_restore_code(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    ent = await container.quota.get_active_entitlements(ctx.user["id"])
    if not ent or ent.status != "ACTIVE":
        raise DatarinError(
            ErrorCode.PLAN_REQUIRED,
            "Bạn cần gói dịch vụ đang hoạt động để tạo mã khôi phục /up CODE_GOI.",
            status_code=403,
        )
    rc = await container.billing.create_restore_code(
        user_id=ctx.user["id"], subscription_id=ent.subscription_id
    )
    return {"ok": True, "restore_code": rc}
