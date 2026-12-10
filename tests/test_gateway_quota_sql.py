"""Tests for 11-Step Database Gateway, Multi-Layer SQL Guard, Token Scoping & Revocation,
Read/Write/Storage Quota Enforcement, and Concurrency Race Conditions.
"""

from __future__ import annotations

import asyncio
import pytest

from tests.conftest import register_and_link_user


async def _setup_user_with_db_and_token(client, *, email: str, username: str, tg_id: str, ip: str):
    user, csrf, cookies = await register_and_link_user(
        client, email=email, username=username, tg_id=tg_id, ip=ip
    )
    f = await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": ip},
        cookies=cookies,
        json={"turnstile_token": "ok_1234567890"},
    )
    assert f.status_code == 200

    db_r = await client.post(
        "/api/v1/databases",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"name": f"{username}_db"},
    )
    assert db_r.status_code == 200
    db_meta = db_r.json()["database"]

    tok_r = await client.post(
        "/api/v1/tokens",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"name": "rw_tok", "permission": "READ_WRITE", "allowed_db_ids": [db_meta["id"]]},
    )
    assert tok_r.status_code == 200
    tok = tok_r.json()["token"]
    return user, csrf, cookies, db_meta, tok


@pytest.mark.asyncio
async def test_gateway_sql_guard_tokens_and_cross_tenant_isolation(app_env):
    app, client, _ = app_env

    # User A & User B on isolated databases
    uA, csrfA, ckA, dbA, tokA = await _setup_user_with_db_and_token(
        client, email="tA@example.com", username="tenant_a", tg_id="500001", ip="198.51.100.21"
    )
    uB, csrfB, ckB, dbB, tokB = await _setup_user_with_db_and_token(
        client, email="tB@example.com", username="tenant_b", tg_id="500002", ip="198.51.100.22"
    )

    # 0. Branded URL hides Turso completely
    assert "turso" not in dbA["database_url"].lower()
    assert f"/v1/database/{dbA['id']}" in dbA["database_url"]

    # 1. Token passed in query string MUST be rejected
    qs_tok = await client.post(
        f"/v1/database/{dbA['id']}/execute?token={tokA['token']}",
        json={"sql": "SELECT 1"},
    )
    assert qs_tok.status_code == 400
    assert qs_tok.json()["error"]["code"] == "TOKEN_IN_QUERY_FORBIDDEN"

    # 2. Cross-tenant access: User A token trying User B database -> DENIED
    cross = await client.post(
        f"/v1/database/{dbB['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT 1"},
    )
    assert cross.status_code in (403, 404)

    # 2b. Verify FREE plan 2 RPS rate limiter blocks rapid burst (3rd request within 1s -> 429 RATE_LIMITED)
    r_p1 = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT 1"},
    )
    r_p2 = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT 1"},
    )
    r_p3 = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT 1"},
    )
    assert r_p1.status_code == 200 and r_p2.status_code == 200
    assert r_p3.status_code == 429 and r_p3.json()["error"]["code"] == "RATE_LIMITED"

    # Raise User A RPS for the subsequent 15 functional/SQL-guard assertions
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET snapshot_rate_limit_rps = 50 WHERE user_id = ?", [uA["id"]]
    )

    # 3. Normal DDL + DML + SELECT via Gateway + accurate separated metrics
    c_tbl = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"},
    )
    assert c_tbl.status_code == 200

    b_ins = await client.post(
        f"/v1/database/{dbA['id']}/batch",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={
            "transactional": True,
            "statements": [
                {"sql": "INSERT INTO items(name) VALUES (?)", "params": ["Alpha"]},
                {"sql": "INSERT INTO items(name) VALUES (?)", "params": ["Beta"]},
                {"sql": "INSERT INTO items(name) VALUES (?)", "params": ["Gamma"]},
            ],
        },
    )
    assert b_ins.status_code == 200
    assert b_ins.json()["metrics"]["rows_written"] == 3

    # Full table scan returning 1 row MUST NOT pretend rows_read == rows_returned when scanning!
    sel = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT COUNT(*) AS cnt FROM items"},
    )
    assert sel.status_code == 200
    m = sel.json()["metrics"]
    assert m["rows_returned"] == 1
    assert m["rows_read"] >= 3  # scanned all 3 rows for COUNT(*)!
    assert m["rows_written"] == 0
    assert m["api_requests"] == 1

    # 4. Multi-layer SQL Guard blocks dangerous SQL (including comment-obfuscated attacks)
    malicious_queries = [
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "/* comment */ ATTACH DATABASE 'x' AS y",
        "SELECT load_extension('/tmp/evil.so')",
        "PRAGMA writable_schema = ON",
        "PRAGMA database_list",
        "VACUUM INTO '/tmp/leak.sqlite'",
        "SELECT 1; DROP TABLE items;",
        "WITH RECURSIVE bomb(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM bomb) SELECT * FROM bomb",
    ]
    for bad_sql in malicious_queries:
        r_bad = await client.post(
            f"/v1/database/{dbA['id']}/execute",
            headers={"Authorization": f"Bearer {tokA['token']}"},
            json={"sql": bad_sql},
        )
        assert r_bad.status_code in (400, 403), f"Expected block for: {bad_sql}, got {r_bad.status_code}"
        assert r_bad.json()["error"]["code"] == "SQL_BLOCKED"

    # 5. Instant Token Revocation stops access immediately
    rev = await client.delete(
        f"/api/v1/tokens/{tokA['id']}", headers={"X-CSRF-Token": csrfA}, cookies=ckA
    )
    assert rev.status_code == 200
    after_rev = await client.post(
        f"/v1/database/{dbA['id']}/execute",
        headers={"Authorization": f"Bearer {tokA['token']}"},
        json={"sql": "SELECT 1"},
    )
    assert after_rev.status_code == 401
    assert after_rev.json()["error"]["code"] == "TOKEN_REVOKED"


@pytest.mark.asyncio
async def test_read_only_token_ip_allowlist_and_quota_enforcement(app_env):
    app, client, _ = app_env
    user, csrf, cookies, db_meta, rw_tok = await _setup_user_with_db_and_token(
        client, email="quota@example.com", username="quota_user", tg_id="500003", ip="198.51.100.30"
    )
    # Increase plan max_tokens & RPS for testing multiple tokens cleanly
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET snapshot_max_tokens = 5, snapshot_rate_limit_rps = 50 WHERE user_id = ?",
        [user["id"]],
    )

    # Create table first
    await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT)"},
    )

    # Create READ_ONLY token with IP allowlist
    ro_r = await client.post(
        "/api/v1/tokens",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"name": "ro_ip", "permission": "READ_ONLY", "allowed_ips": ["198.51.100.30/32"]},
    )
    assert ro_r.status_code == 200
    ro_tok = ro_r.json()["token"]["token"]

    # Wrong IP rejected
    bad_ip = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {ro_tok}", "X-Forwarded-For": "203.0.113.99"},
        json={"sql": "SELECT * FROM logs"},
    )
    assert bad_ip.status_code == 403
    assert bad_ip.json()["error"]["code"] == "TOKEN_SCOPE_DENIED"

    # Right IP, READ allowed, WRITE rejected
    ok_read = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {ro_tok}", "X-Forwarded-For": "198.51.100.30"},
        json={"sql": "SELECT * FROM logs"},
    )
    assert ok_read.status_code == 200
    bad_write = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {ro_tok}", "X-Forwarded-For": "198.51.100.30"},
        json={"sql": "INSERT INTO logs(msg) VALUES ('nope')"},
    )
    assert bad_write.status_code == 403

    # Simulate hitting 100% WRITE quota -> DB flips to READ_ONLY_QUOTA, writes blocked, reads still work, data NOT deleted!
    await app.state.container.quota.flush_all()
    await app.state.container.db.system_db.execute(
        "UPDATE quota_usage SET rows_written = 3000 WHERE user_id = ?", [user["id"]]
    )
    w_blocked = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "INSERT INTO logs(msg) VALUES ('over')"},
    )
    assert w_blocked.status_code == 429
    assert w_blocked.json()["error"]["code"] == "WRITE_QUOTA_EXCEEDED"
    # Verify DB is READ_ONLY_QUOTA and still readable
    db_after = await client.get(f"/api/v1/databases/{db_meta['id']}", cookies=cookies)
    assert db_after.json()["database"]["status"] == "READ_ONLY_QUOTA"
    still_read = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "SELECT COUNT(*) FROM logs"},
    )
    assert still_read.status_code == 200

    # Simulate hitting 100% STORAGE quota -> INSERT blocked, Export & DELETE cleanup allowed!
    await app.state.container.db.system_db.execute(
        "UPDATE quota_usage SET rows_written = 10, storage_bytes = ? WHERE user_id = ?",
        [36 * 1024 * 1024, user["id"]],
    )
    await app.state.container.db.system_db.execute(
        "UPDATE customer_databases SET status = 'STORAGE_FULL' WHERE id = ?", [db_meta["id"]]
    )
    ins_full = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "INSERT INTO logs(msg) VALUES ('full')"},
    )
    assert ins_full.status_code == 429
    assert ins_full.json()["error"]["code"] == "STORAGE_QUOTA_EXCEEDED"
    # Export still allowed!
    exp_full = await client.get(f"/api/v1/databases/{db_meta['id']}/export?fmt=sql", cookies=cookies)
    assert exp_full.status_code == 200
    # Cleanup DELETE/VACUUM still allowed!
    clean_ok = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "DELETE FROM logs WHERE id = 999"},
    )
    assert clean_ok.status_code == 200

    # Simulate hitting 100% READ quota -> READ blocked!
    await app.state.container.db.system_db.execute(
        "UPDATE quota_usage SET rows_read = 30000 WHERE user_id = ?", [user["id"]]
    )
    r_blocked = await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "SELECT * FROM logs"},
    )
    assert r_blocked.status_code == 429
    assert r_blocked.json()["error"]["code"] == "READ_QUOTA_EXCEEDED"


@pytest.mark.asyncio
async def test_quota_concurrency_race_condition(app_env):
    app, client, _ = app_env
    user, csrf, cookies, db_meta, rw_tok = await _setup_user_with_db_and_token(
        client, email="race@example.com", username="race_user", tg_id="500004", ip="198.51.100.40"
    )
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET snapshot_rate_limit_rps = 100, snapshot_rows_written_limit = 5 WHERE user_id = ?",
        [user["id"]],
    )
    await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {rw_tok['token']}"},
        json={"sql": "CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER)"},
    )

    async def _one_insert(i: int):
        return await client.post(
            f"/v1/database/{db_meta['id']}/execute",
            headers={"Authorization": f"Bearer {rw_tok['token']}"},
            json={"sql": "INSERT INTO hits(v) VALUES (?)", "params": [i]},
        )

    # Fire 12 concurrent inserts against a limit of 5 writes
    resps = await asyncio.gather(*[_one_insert(i) for i in range(12)])
    ok_cnt = sum(1 for r in resps if r.status_code == 200)
    blocked_cnt = sum(1 for r in resps if r.status_code in (403, 429))
    assert ok_cnt <= 5
    assert blocked_cnt >= 7
