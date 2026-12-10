"""Tests for Billing, VietQR Top-Up, Replay/Double-Credit Protection, Coupons,
Plan Entitlement Snapshot Preservation, Renewals, Upgrades, and Add-ons.
"""

from __future__ import annotations

import pytest

from tests.conftest import register_and_link_user


@pytest.mark.asyncio
async def test_vietqr_topup_replay_protection_and_integer_balance(app_env):
    _, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="pay@example.com", username="pay_user", tg_id="400001"
    )

    # Create top-up order (50,000 VND)
    ord_resp = await client.post(
        "/api/v1/billing/topup",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"amount_vnd": 50000},
    )
    assert ord_resp.status_code == 200
    order = ord_resp.json()["order"]
    ref = order["reference_code"]
    assert ref.startswith("DRN")
    assert "img.vietqr.io" in order["vietqr_url"]

    # Unauthenticated bank webhook claim rejected (never trust frontend!)
    spoof = await client.post(
        "/api/v1/billing/bank-webhook",
        json={"reference_code": ref, "external_tx_id": "FT_999", "amount_vnd": 50000},
    )
    assert spoof.status_code == 403

    # Verified backend bank webhook credits balance atomically
    wh = await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ref, "external_tx_id": "FT_BANK_1001", "amount_vnd": 50000, "description": ref},
    )
    assert wh.status_code == 200
    assert wh.json()["balance_vnd"] == 50000

    # Replay same external_tx_id -> blocked (409 PAYMENT_DUPLICATE), balance stays 50,000!
    replay = await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ref, "external_tx_id": "FT_BANK_1001", "amount_vnd": 50000},
    )
    assert replay.status_code == 409
    assert replay.json()["error"]["code"] == "PAYMENT_DUPLICATE"

    hist = await client.get("/api/v1/billing/history", cookies=cookies)
    assert hist.json()["wallet"]["balance_vnd"] == 50000
    assert isinstance(hist.json()["wallet"]["balance_vnd"], int)


@pytest.mark.asyncio
async def test_plan_purchase_coupon_snapshot_protection_and_addons(app_env):
    app, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="buyer@example.com", username="buyer_user", tg_id="400002"
    )

    # Credit 100,000 VND via verified topup
    ord_resp = await client.post(
        "/api/v1/billing/topup", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"amount_vnd": 100000}
    )
    ref = ord_resp.json()["order"]["reference_code"]
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ref, "external_tx_id": "FT_BUY_1", "amount_vnd": 100000},
    )

    # Admin creates a 10% coupon
    await app.state.container.admin.create_coupon(
        code="SAVE10", discount_type="PERCENT", discount_value=10,
        min_order_vnd=9000, max_discount_vnd=10000, max_uses=5, valid_days=10,
        actor_id="owner", actor_role="OWNER", ip_address="127.0.0.1", request_id="r1",
    )

    # Buy STANDARD (22,000 VND - 10% = 19,800 VND)
    buy = await client.post(
        "/api/v1/billing/plans/purchase",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"plan_code": "STANDARD", "action": "PURCHASE", "coupon_code": "SAVE10"},
    )
    assert buy.status_code == 200
    bdata = buy.json()
    assert bdata["amount_paid_vnd"] == 19800
    assert bdata["discount_vnd"] == 2200
    assert bdata["balance_vnd"] == 80200
    assert bdata["subscription"]["snapshot_storage_mb"] == 500
    assert bdata["subscription"]["snapshot_rows_read_limit"] == 900_000

    # Admin changes STANDARD plan price & lowers storage_mb to 250MB
    await app.state.container.admin.update_plan(
        plan_code="STANDARD", fields={"price_vnd": 35000, "storage_mb": 250},
        actor_id="owner", actor_role="OWNER", ip_address="127.0.0.1", request_id="r2",
    )

    # Paid subscriber MUST retain original 500 MB snapshot entitlements!
    ent = await app.state.container.quota.get_active_entitlements(user["id"])
    assert ent.storage_limit_mb == 500
    assert ent.rows_read_limit == 900_000

    # Buy Add-on (+100 MB Storage = 5,000 VND & +1 Database = 3,000 VND)
    add1 = await client.post(
        "/api/v1/billing/addons/purchase",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"addon_code": "ADD_STORAGE_100MB", "quantity_multiplier": 1},
    )
    assert add1.status_code == 200
    assert add1.json()["amount_paid_vnd"] == 5000

    add2 = await client.post(
        "/api/v1/billing/addons/purchase",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"addon_code": "ADD_DB_1", "quantity_multiplier": 1},
    )
    assert add2.status_code == 200
    assert add2.json()["amount_paid_vnd"] == 3000

    # Effective entitlements now reflect base snapshot + add-ons!
    ent2 = await app.state.container.quota.get_active_entitlements(user["id"])
    assert ent2.storage_limit_mb == 600
    assert ent2.max_databases == 4
