"""Tests for Authentication, Argon2id, Turnstile, 2FA TOTP, Sessions/CSRF, and Free Plan Anti-Abuse."""

from __future__ import annotations

import time
import pytest

from app.core.crypto import _totp_at
from tests.conftest import register_and_link_user


@pytest.mark.asyncio
async def test_register_login_turnstile_csrf_and_no_enumeration(app_env):
    app, client, _ = app_env

    # 1. Invalid Turnstile rejected
    bad_ts = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "fail@example.com",
            "username": "failuser",
            "password": "Password123",
            "turnstile_token": "INVALID_TURNSTILE",
        },
    )
    assert bad_ts.status_code == 400
    assert bad_ts.json()["error"]["code"] == "TURNSTILE_FAILED"

    # 2. Register success & Argon2id hash stored (never plaintext)
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@example.com",
            "username": "alice_dev",
            "password": "Password123",
            "turnstile_token": "valid_turnstile_12345",
        },
    )
    assert reg.status_code == 200
    csrf = reg.json()["csrf_token"]
    cookies = dict(reg.cookies)

    row = (await app.state.container.db.auth_db.execute(
        "SELECT password_hash FROM users WHERE email = 'alice@example.com'"
    )).first_dict()
    assert row["password_hash"].startswith("$argon2id$")

    # 3. CSRF protection rejects state-changing call missing X-CSRF-Token
    no_csrf = await client.post("/api/v1/telegram/link-code", cookies=cookies)
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "CSRF_FAILED"

    # 4. Login errors do NOT reveal whether user exists
    wrong_pw = await client.post(
        "/api/v1/auth/login",
        json={"identifier": "alice@example.com", "password": "WrongPassword99", "turnstile_token": "ok_1234567890"},
    )
    nonexistent = await client.post(
        "/api/v1/auth/login",
        json={"identifier": "nobody@example.com", "password": "WrongPassword99", "turnstile_token": "ok_1234567890"},
    )
    assert wrong_pw.status_code == 401
    assert nonexistent.status_code == 401
    assert wrong_pw.json()["error"]["message"] == nonexistent.json()["error"]["message"]

    # 5. Session rotation invalidates old cookie immediately
    client.cookies.clear()
    rot = await client.post(
        "/api/v1/auth/rotate-session",
        headers={"X-CSRF-Token": csrf, "Cookie": f"datarin_session={cookies['datarin_session']}"},
    )
    assert rot.status_code == 200
    new_cookies = dict(rot.cookies)
    client.cookies.clear()
    old_check = await client.get(
        "/api/v1/auth/me", headers={"Cookie": f"datarin_session={cookies['datarin_session']}"}
    )
    assert old_check.status_code == 401
    new_check = await client.get(
        "/api/v1/auth/me", headers={"Cookie": f"datarin_session={new_cookies['datarin_session']}"}
    )
    assert new_check.status_code == 200


@pytest.mark.asyncio
async def test_2fa_totp_setup_and_login_enforcement(app_env):
    _, client, _ = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="twofa@example.com", username="twofa_user", tg_id="200010"
    )
    setup = await client.post("/api/v1/auth/2fa/setup", headers={"X-CSRF-Token": csrf}, cookies=cookies)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    code = _totp_at(secret, int(time.time()) // 30)

    enable = await client.post(
        "/api/v1/auth/2fa/enable",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"totp_code": code},
    )
    assert enable.status_code == 200
    recovery_codes = enable.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    # Login WITHOUT Cloudflare Turnstile and without 2FA -> TWO_FACTOR_REQUIRED (never TURNSTILE_FAILED!)
    no_code = await client.post(
        "/api/v1/auth/login",
        json={"identifier": "twofa@example.com", "password": "StrongPass123"},
    )
    assert no_code.status_code == 401
    assert no_code.json()["error"]["code"] == "TWO_FACTOR_REQUIRED"

    # Step 2: Login WITHOUT Turnstile + valid TOTP (even with space formatting) -> 200 OK!
    raw_code = _totp_at(secret, int(time.time()) // 30)
    ok_login = await client.post(
        "/api/v1/auth/login",
        json={
            "identifier": "twofa@example.com",
            "password": "StrongPass123",
            "totp_code": f"{raw_code[:3]} {raw_code[3:]}",
        },
    )
    assert ok_login.status_code == 200

    # Login with recovery code (lowercase without hyphen) -> 200 OK & one-time burn!
    rec_plain = recovery_codes[0].replace("-", "").lower()
    rec_login = await client.post(
        "/api/v1/auth/login",
        json={
            "identifier": "twofa@example.com",
            "password": "StrongPass123",
            "totp_code": rec_plain,
        },
    )
    assert rec_login.status_code == 200

    rec_reuse = await client.post(
        "/api/v1/auth/login",
        json={
            "identifier": "twofa@example.com",
            "password": "StrongPass123",
            "totp_code": rec_plain,
        },
    )
    assert rec_reuse.status_code == 401

    # Disable 2FA -> subsequent login works with password alone (no 2FA, no Turnstile)
    dis = await client.post(
        "/api/v1/auth/2fa/disable",
        headers={"X-CSRF-Token": csrf, "Cookie": f"datarin_session={cookies['datarin_session']}"},
        json={"password": "StrongPass123", "totp_code": _totp_at(secret, int(time.time()) // 30)},
    )
    assert dis.status_code == 200
    after_dis = await client.post(
        "/api/v1/auth/login",
        json={"identifier": "twofa@example.com", "password": "StrongPass123"},
    )
    assert after_dis.status_code == 200


@pytest.mark.asyncio
async def test_telegram_start_link_prelink_registration_and_link_user_code(app_env):
    _, client, settings = app_env

    # 1. Pre-registration Start Link flow right inside /auth#register
    pre = await client.post("/api/v1/telegram/prelink-code", json={"username": "tg_reg_user"})
    assert pre.status_code == 200
    pdata = pre.json()
    assert pdata["start_link_url"].startswith(f"https://t.me/{pdata['bot_username']}?start=link_")
    assert pdata["command_with_user"] == f"/link tg_reg_user {pdata['code']}"

    st_before = await client.get(f"/api/v1/telegram/prelink-status?code={pdata['code']}")
    assert st_before.status_code == 200 and st_before.json()["verified"] is False

    # User taps Start Link in Telegram -> Telegram sends `/start link_<CODE>`
    wh_start = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 880001},
                "from": {"id": 880001, "username": "tg_newcomer"},
                "text": f"/start link_{pdata['code']}",
            }
        },
    )
    assert wh_start.status_code == 200
    assert "xác minh telegram thành công" in wh_start.json()["reply"].lower()

    st_after = await client.get(f"/api/v1/telegram/prelink-status?code={pdata['code']}")
    assert st_after.status_code == 200 and st_after.json()["verified"] is True
    assert st_after.json()["telegram_username"] == "tg_newcomer"

    # Register account with prelink code -> Telegram is ALREADY linked immediately!
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "tgreg@example.com",
            "username": "tg_reg_user",
            "password": "StrongPass123",
            "turnstile_token": "ok_1234567890",
            "telegram_prelink_code": pdata["code"],
        },
    )
    assert reg.status_code == 200
    assert reg.json()["user"]["telegram_linked"] is True
    assert reg.json()["user"]["telegram_username"] == "tg_newcomer"

    # 2. Logged-in user linking via `/link <username> <CODE>` (2-arg format!)
    reg2 = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "tg2@example.com",
            "username": "link_two_args",
            "password": "StrongPass123",
            "turnstile_token": "ok_1234567890",
        },
    )
    assert reg2.status_code == 200
    csrf2, ck2 = reg2.json()["csrf_token"], dict(reg2.cookies)
    client.cookies.clear()
    lc = await client.post(
        "/api/v1/telegram/link-code",
        headers={"X-CSRF-Token": csrf2, "Cookie": f"datarin_session={ck2['datarin_session']}"},
    )
    assert lc.status_code == 200
    ldata = lc.json()
    assert ldata["command_with_user"] == f"/link link_two_args {ldata['code']}"
    assert ldata["start_link_url"].endswith(f"?start=link_{ldata['code']}")

    wh_two = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 880002},
                "from": {"id": 880002, "username": "two_arg_tg"},
                "text": ldata["command_with_user"],
            }
        },
    )
    assert wh_two.status_code == 200
    assert "liên kết thành công" in wh_two.json()["reply"].lower()

    me2 = await client.get(
        "/api/v1/auth/me", headers={"Cookie": f"datarin_session={ck2['datarin_session']}"}
    )
    assert me2.status_code == 200
    assert me2.json()["user"]["telegram_linked"] is True
    assert me2.json()["user"]["telegram_username"] == "two_arg_tg"


@pytest.mark.asyncio
async def test_free_plan_claim_anti_abuse_and_shared_ip_fairness(app_env):
    app, client, _ = app_env

    # User 1 without Telegram cannot claim Free
    reg0 = await client.post(
        "/api/v1/auth/register",
        json={"email": "notg@example.com", "username": "notg_user", "password": "StrongPass123", "turnstile_token": "ok_1234567890"},
    )
    c0, ck0 = reg0.json()["csrf_token"], dict(reg0.cookies)
    f0 = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": c0},
        cookies=ck0,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f0.status_code == 400
    assert f0.json()["error"]["code"] == "TELEGRAM_LINK_REQUIRED"

    # User A linked to Telegram claims Free on shared IP 203.0.113.50
    u1, csrf1, ck1 = await register_and_link_user(
        client, email="u1@example.com", username="user_one", tg_id="300001", ip="203.0.113.50"
    )
    f1 = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf1, "X-Forwarded-For": "203.0.113.50"},
        cookies=ck1,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f1.status_code == 200
    sub = f1.json()["subscription"]
    assert sub["plan_code"] == "FREE"
    assert sub["snapshot_storage_mb"] == 36
    assert sub["snapshot_duration_days"] == 7

    # Duplicate claim by same user denied
    f1_dup = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf1, "X-Forwarded-For": "203.0.113.50"},
        cookies=ck1,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f1_dup.status_code == 409
    assert f1_dup.json()["error"]["code"] == "FREE_ALREADY_CLAIMED"

    # User B on SAME shared IP can STILL register cleanly (NOT banned!), auto-Free goes to PENDING_REVIEW
    u2, csrf2, ck2 = await register_and_link_user(
        client, email="u2@example.com", username="user_two", tg_id="300002", ip="203.0.113.50"
    )
    f2 = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf2, "X-Forwarded-For": "203.0.113.50"},
        cookies=ck2,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f2.status_code == 409
    assert f2.json()["error"]["details"]["pending_admin_review"] is True

    # Confirm User B account is still ACTIVE (never unfairly locked)
    me2 = await client.get("/api/v1/auth/me", cookies=ck2)
    assert me2.status_code == 200
    assert me2.json()["user"]["status"] == "ACTIVE"

    # Admin approves Free override for User B -> User B can now claim Free!
    await app.state.container.db.auth_db.execute(
        "UPDATE users SET free_override_approved_by = 'owner_test' WHERE id = ?", [u2["id"]]
    )
    f2_ok = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf2, "X-Forwarded-For": "203.0.113.50"},
        cookies=ck2,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f2_ok.status_code == 200
