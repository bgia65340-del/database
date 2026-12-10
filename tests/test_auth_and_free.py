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
    assert len(enable.json()["recovery_codes"]) == 8

    # Login without 2FA -> TWO_FACTOR_REQUIRED
    no_code = await client.post(
        "/api/v1/auth/login",
        json={"identifier": "twofa@example.com", "password": "StrongPass123", "turnstile_token": "ok_1234567890"},
    )
    assert no_code.status_code == 401
    assert no_code.json()["error"]["code"] == "TWO_FACTOR_REQUIRED"

    # Login with valid TOTP -> 200 OK
    ok_login = await client.post(
        "/api/v1/auth/login",
        json={
            "identifier": "twofa@example.com",
            "password": "StrongPass123",
            "totp_code": _totp_at(secret, int(time.time()) // 30),
            "turnstile_token": "ok_1234567890",
        },
    )
    assert ok_login.status_code == 200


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
