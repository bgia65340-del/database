"""Tests for HTTP Security Headers (CSP/Frame-Ancestors/no-store), Open Redirect,
Production Origin Bypass Protection, Zero Secret/Error Leakage, Simulated Render Restart Recovery,
Turso Disconnect Resilience, Concurrent Multi-User Load, and Static Repo Secret Scan.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from app.main import create_app
from tests.conftest import make_test_settings, register_and_link_user


@pytest.mark.asyncio
async def test_security_headers_open_redirect_and_zero_secret_leak(app_env):
    _, client, settings = app_env

    # 1. Landing & Dashboard headers
    r = await client.get("/")
    assert r.status_code == 200
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    csp = r.headers.get("content-security-policy", "")
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
    assert "x-request-id" in r.headers

    # Ensure zero backend secrets appear in public HTML
    for secret in settings.secret_values_for_scrubbing():
        assert secret not in r.text

    # 2. Open redirect defense on /auth?next=https://evil.com
    redir = await client.get("/auth?next=https://evil.com", follow_redirects=False)
    assert redir.status_code == 200
    assert 'data-next="/dashboard"' in redir.text
    assert "evil.com" not in redir.text

    # 3. API Cache-Control: no-store
    h = await client.get("/api/v1/health")
    assert "no-store" in h.headers.get("cache-control", "")


@pytest.mark.asyncio
async def test_production_origin_bypass_and_disabled_swagger(tmp_path: Path):
    settings = make_test_settings(
        tmp_path,
        app_env="production",
        debug=False,
        origin_auth_secret="cf_origin_super_secret_header_value_999",
    )
    app = create_app(settings)
    await app.state.container.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://datarin.test.local") as client:
            # Direct origin request WITHOUT X-Datarin-Origin-Secret -> 403 ACCESS_DENIED
            bypass = await client.get("/")
            assert bypass.status_code == 403
            assert bypass.json()["error"]["code"] == "ACCESS_DENIED"

            # Render /api/v1/health still reachable for platform health checks
            health = await client.get("/api/v1/health")
            assert health.status_code == 200

            # With valid Cloudflare origin secret -> 200 OK + HSTS header + OpenAPI disabled
            ok = await client.get(
                "/", headers={"X-Datarin-Origin-Secret": "cf_origin_super_secret_header_value_999"}
            )
            assert ok.status_code == 200
            assert "max-age=31536000" in ok.headers.get("strict-transport-security", "")

            no_docs = await client.get(
                "/docs", headers={"X-Datarin-Origin-Secret": "cf_origin_super_secret_header_value_999"}
            )
            assert no_docs.status_code == 200  # Our custom Developer Docs page, NOT Swagger
            no_openapi = await client.get(
                "/openapi.json", headers={"X-Datarin-Origin-Secret": "cf_origin_super_secret_header_value_999"}
            )
            assert no_openapi.status_code == 404
    finally:
        await app.state.container.shutdown()


@pytest.mark.asyncio
async def test_simulated_render_restart_preserves_quota_sessions_and_disconnect_safety(tmp_path: Path):
    settings = make_test_settings(tmp_path)

    # Instance 1: register, create DB, execute queries, then perform graceful shutdown (Render restart)
    app1 = create_app(settings)
    await app1.state.container.start()
    transport1 = httpx.ASGITransport(app=app1)
    async with httpx.AsyncClient(transport=transport1, base_url="http://testserver") as c1:
        user, csrf, cookies = await register_and_link_user(
            c1, email="restart@example.com", username="restart_user", tg_id="900001"
        )
        await c1.post(
            "/api/v1/billing/claim-free", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"turnstile_token": "ok_1234567890"}
        )
        await app1.state.container.db.billing_db.execute(
            "UPDATE subscriptions SET snapshot_rate_limit_rps = 20 WHERE user_id = ?", [user["id"]]
        )
        db_meta = (await c1.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "persist_db"})).json()["database"]
        tok = (await c1.post("/api/v1/tokens", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "t1", "permission": "READ_WRITE"})).json()["token"]["token"]

        await c1.post(f"/v1/database/{db_meta['id']}/execute", headers={"Authorization": f"Bearer {tok}"}, json={"sql": "CREATE TABLE t (x INT)"})
        await c1.post(f"/v1/database/{db_meta['id']}/execute", headers={"Authorization": f"Bearer {tok}"}, json={"sql": "INSERT INTO t VALUES (42)"})
        await c1.post(f"/v1/database/{db_meta['id']}/execute", headers={"Authorization": f"Bearer {tok}"}, json={"sql": "SELECT x FROM t"})

    # Graceful Render restart
    await app1.state.container.shutdown()

    # Instance 2: boots fresh from persisted DBs -> quota, session, token & customer data MUST survive!
    app2 = create_app(settings)
    await app2.state.container.start()
    try:
        transport2 = httpx.ASGITransport(app=app2)
        async with httpx.AsyncClient(transport=transport2, base_url="http://testserver") as c2:
            ov = await c2.get("/api/v1/dashboard/overview", cookies=cookies)
            assert ov.status_code == 200
            m = ov.json()["usage"]["metrics"]
            assert m["api_requests"] >= 3
            assert m["rows_written"]["used"] >= 1
            assert m["rows_read"]["used"] >= 1

            # Simulate Turso source OFFLINE/disconnect -> returns safe 503 DATABASE_UNAVAILABLE & NEVER deletes DB!
            await app2.state.container.db.system_db.execute("UPDATE turso_sources SET status = 'OFFLINE'")
            down = await c2.post(
                f"/v1/database/{db_meta['id']}/execute",
                headers={"Authorization": f"Bearer {tok}"},
                json={"sql": "SELECT x FROM t"},
            )
            assert down.status_code == 503
            assert down.json()["error"]["code"] == "DATABASE_UNAVAILABLE"
            assert "traceback" not in down.text.lower()

            # Bring source back ACTIVE -> customer data is intact!
            await app2.state.container.db.system_db.execute("UPDATE turso_sources SET status = 'ACTIVE'")
            back = await c2.post(
                f"/v1/database/{db_meta['id']}/execute",
                headers={"Authorization": f"Bearer {tok}"},
                json={"sql": "SELECT x FROM t"},
            )
            assert back.status_code == 200
            assert back.json()["results"][0]["rows"] == [[42]]
    finally:
        await app2.state.container.shutdown()


@pytest.mark.asyncio
async def test_concurrent_multi_user_load(app_env):
    app, client, _ = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="load@example.com", username="load_user", tg_id="900050", ip="198.51.100.70"
    )
    await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "198.51.100.70"},
        cookies=cookies,
        json={"turnstile_token": "ok_1234567890"},
    )
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET snapshot_rate_limit_rps = 50 WHERE user_id = ?", [user["id"]]
    )
    db_meta = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "load_db"})).json()["database"]
    tok = (await client.post("/api/v1/tokens", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "load_t", "permission": "READ_WRITE"})).json()["token"]["token"]

    await client.post(
        f"/v1/database/{db_meta['id']}/execute",
        headers={"Authorization": f"Bearer {tok}"},
        json={"sql": "CREATE TABLE bench (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)"},
    )

    async def _query(i: int):
        return await client.post(
            f"/v1/database/{db_meta['id']}/execute",
            headers={"Authorization": f"Bearer {tok}"},
            json={"sql": "INSERT INTO bench(v) VALUES (?)", "params": [f"row_{i}"]},
        )

    resps = await asyncio.gather(*[_query(i) for i in range(15)])
    # Some requests may hit per-user concurrency cap (6) cleanly with 429; zero 500 server errors!
    assert all(r.status_code in (200, 429) for r in resps)
    assert sum(1 for r in resps if r.status_code == 200) >= 6


def test_static_repo_secret_and_hygiene_scan():
    """Verify no real secrets, .env files, or backend Python source exist inside app/static/."""
    root = Path(__file__).resolve().parent.parent
    static_dir = root / "app" / "static"
    assert not (root / ".env").exists(), ".env must never be committed or shipped"
    assert list(static_dir.rglob("*.py")) == [], "No backend .py files allowed inside static/"

    forbidden_strings = ["TURSO_AUTH_DB_TOKEN=", "MASTER_ENCRYPTION_KEY=", "libsql://"]
    for asset in static_dir.rglob("*"):
        if asset.is_file():
            content = asset.read_text(encoding="utf-8", errors="ignore")
            for forbidden in forbidden_strings:
                assert forbidden not in content, f"Forbidden secret/infra string '{forbidden}' found in {asset}"
