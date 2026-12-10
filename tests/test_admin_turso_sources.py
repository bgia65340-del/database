"""Tests for Admin Panel RBAC (OWNER/ADMIN/SUPPORT/USER), Re-auth, Runtime Encrypted Turso Source
Onboarding, SSRF Protection, Balance Audit Logs, and Maintenance Mode.
"""

from __future__ import annotations

import pytest

from tests.conftest import register_and_link_user


async def _login_owner(client):
    client.cookies.clear()
    r = await client.post(
        "/api/v1/auth/login",
        json={
            "identifier": "owner@datarin.test",
            "password": "OwnerPass123!",
            "turnstile_token": "ok_1234567890",
        },
    )
    assert r.status_code == 200, r.text
    cookies = dict(r.cookies)
    client.cookies.clear()
    return r.json()["csrf_token"], cookies


@pytest.mark.asyncio
async def test_rbac_privilege_escalation_and_reauth(app_env):
    app, client, _ = app_env

    # Regular USER cannot access Admin endpoints
    user, u_csrf, u_ck = await register_and_link_user(
        client, email="plain@example.com", username="plain_user", tg_id="800001"
    )
    forbid = await client.get("/api/v1/admin/overview", cookies=u_ck)
    assert forbid.status_code == 403
    assert forbid.json()["error"]["code"] == "ACCESS_DENIED"

    # Promote a second user to SUPPORT: can read overview, CANNOT adjust balances, view audit logs, or add Turso sources
    sup, s_csrf, s_ck = await register_and_link_user(
        client, email="sup@example.com", username="support_agent", tg_id="800002", ip="198.51.100.81"
    )
    await app.state.container.db.auth_db.execute("UPDATE users SET role = 'SUPPORT' WHERE id = ?", [sup["id"]])
    sup_ov = await client.get("/api/v1/admin/overview", cookies=s_ck)
    assert sup_ov.status_code == 200
    sup_col = await client.get("/api/v1/admin/collections", cookies=s_ck)
    assert sup_col.status_code == 200
    assert sup_col.json()["audit_logs"] == []  # Restricted from SUPPORT!

    sup_adj = await client.post(
        f"/api/v1/admin/users/{user['id']}/adjust-balance",
        headers={"X-CSRF-Token": s_csrf},
        cookies=s_ck,
        json={"delta_vnd": 10000, "reason": "trying privilege escalation"},
    )
    assert sup_adj.status_code == 403

    # OWNER login -> sensitive actions require re-authentication first!
    o_csrf, o_ck = await _login_owner(client)
    no_reauth = await client.post(
        f"/api/v1/admin/users/{user['id']}/adjust-balance",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={"delta_vnd": 15000, "reason": "Compensation credit"},
    )
    assert no_reauth.status_code == 403
    assert no_reauth.json()["error"]["code"] == "REAUTH_REQUIRED"

    # Complete reauth -> balance adjust requires reason >= 5 chars and writes audit log
    reauth = await client.post(
        "/api/v1/auth/reauth",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={"password": "OwnerPass123!"},
    )
    assert reauth.status_code == 200

    bad_reason = await client.post(
        f"/api/v1/admin/users/{user['id']}/adjust-balance",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={"delta_vnd": 15000, "reason": "hi"},
    )
    assert bad_reason.status_code == 400

    ok_adj = await client.post(
        f"/api/v1/admin/users/{user['id']}/adjust-balance",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={"delta_vnd": 15000, "reason": "Hoàn tiền sự cố mạng khách hàng"},
    )
    assert ok_adj.status_code == 200
    assert ok_adj.json()["balance_after_vnd"] == 15000

    auds = (await app.state.container.db.system_db.execute(
        "SELECT action, reason FROM audit_logs WHERE action = 'ADMIN_ADJUST_BALANCE'"
    )).to_dicts()
    assert len(auds) == 1 and "Hoàn tiền" in auds[0]["reason"]


@pytest.mark.asyncio
async def test_turso_sources_runtime_add_encryption_ssrf_and_maintenance(app_env):
    app, client, _ = app_env
    o_csrf, o_ck = await _login_owner(client)
    await client.post(
        "/api/v1/auth/reauth",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={"password": "OwnerPass123!"},
    )

    # Confirm 7 initial customer sources exist (completing 3 mgmt + 7 customer = 10 Turso sources)
    init_srcs = (await client.get("/api/v1/admin/turso-sources", cookies=o_ck)).json()["sources"]
    assert len(init_srcs) == 7

    # SSRF Protection: reject AWS metadata or arbitrary URL in Turso api_base_url
    ssrf = await client.post(
        "/api/v1/admin/turso-sources",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={
            "code": "ssrf-evil",
            "name": "Evil SSRF",
            "org_slug": "evil-org",
            "api_base_url": "http://169.254.169.254/latest/meta-data",
            "platform_token": "secret_fake_token_xyz",
            "provider_mode": "TURSO_CLOUD",
        },
    )
    assert ssrf.status_code == 400

    # Add 8th source at runtime without redeploy; token stored AES-256-GCM encrypted & NEVER returned!
    secret_tok = "eyJhbGciOiJFZERTQSJ9.SUPER_SECRET_TURSO_PLATFORM_TOKEN"
    add_r = await client.post(
        "/api/v1/admin/turso-sources",
        headers={"X-CSRF-Token": o_csrf},
        cookies=o_ck,
        json={
            "code": "turso-pool-08",
            "name": "Runtime Added Pool 08",
            "org_slug": "datarin-pool-08",
            "platform_token": secret_tok,
            "provider_mode": "LOCAL_SQLITE",
            "commercial_verified": True,
            "can_create_databases": True,
            "total_storage_mb": 4096,
            "max_databases": 50,
        },
    )
    assert add_r.status_code == 200
    assert secret_tok not in add_r.text
    src_id = add_r.json()["source"]["id"]
    assert add_r.json()["source"]["has_platform_token"] == 1

    # Verify stored DB value is AES-256-GCM ciphertext (`v1:k1:...`) and NOT plaintext
    raw_row = (await app.state.container.db.system_db.execute(
        "SELECT platform_token_enc FROM turso_sources WHERE id = ?", [src_id]
    )).first_dict()
    assert raw_row["platform_token_enc"].startswith("v1:k1:")
    assert secret_tok not in raw_row["platform_token_enc"]

    # Update source status through ACTIVE / DRAINING / MAINTENANCE / OFFLINE
    for st in ("DRAINING", "MAINTENANCE", "OFFLINE", "ACTIVE"):
        u_r = await client.patch(
            f"/api/v1/admin/turso-sources/{src_id}",
            headers={"X-CSRF-Token": o_csrf},
            cookies=o_ck,
            json={"status": st},
        )
        assert u_r.status_code == 200 and u_r.json()["source"]["status"] == st

    # Maintenance mode blocks customer write APIs cleanly while Admin remains operable
    user, u_csrf, u_ck = await register_and_link_user(
        client, email="muser@example.com", username="maint_user", tg_id="800010", ip="198.51.100.88"
    )
    client.cookies.clear()
    cfg_r = await client.post(
        "/api/v1/admin/config",
        headers={"X-CSRF-Token": o_csrf, "Cookie": f"datarin_session={o_ck['datarin_session']}"},
        json={"key": "maintenance_mode", "value": "true"},
    )
    assert cfg_r.status_code == 200, cfg_r.text
    blocked_maint = await client.post(
        "/api/v1/databases",
        headers={"X-CSRF-Token": u_csrf, "Cookie": f"datarin_session={u_ck['datarin_session']}"},
        json={"name": "nope_db"},
    )
    assert blocked_maint.status_code == 503
    assert blocked_maint.json()["error"]["code"] == "MAINTENANCE_MODE"
