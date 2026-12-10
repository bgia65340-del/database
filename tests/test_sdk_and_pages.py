"""Tests for Python SDK compatibility and all HTML page routes."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdks" / "python"))
from datarin_sdk import AsyncDatarinClient, DatarinAPIError  # noqa: E402
from tests.conftest import register_and_link_user  # noqa: E402


@pytest.mark.asyncio
async def test_all_html_pages_and_python_sdk_against_gateway(app_env):
    app, client, _ = app_env

    # Public pages return 200 HTML cleanly
    for path in ("/", "/auth", "/docs", "/legal", "/status"):
        r = await client.get(path)
        assert r.status_code == 200, f"Failed GET {path}"
        assert "DATARIN" in r.text

    # Protected pages redirect to /auth when logged out
    for path in ("/dashboard", "/admin"):
        r = await client.get(path, follow_redirects=False)
        assert r.status_code == 302
        assert r.headers["location"].startswith("/auth")

    # Register, link Telegram, claim Free, create DB & Token, visit dashboard & studio pages
    user, csrf, cookies = await register_and_link_user(
        client, email="sdk@example.com", username="sdk_user", tg_id="910001", ip="198.51.100.91"
    )
    await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "198.51.100.91"},
        cookies=cookies,
        json={"turnstile_token": "ok_1234567890"},
    )
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET snapshot_rate_limit_rps = 20 WHERE user_id = ?", [user["id"]]
    )
    db_meta = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "sdk_db"})).json()["database"]
    tok = (await client.post("/api/v1/tokens", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "sdk_tok", "permission": "READ_WRITE"})).json()["token"]["token"]

    dash_html = await client.get("/dashboard", cookies=cookies)
    assert dash_html.status_code == 200 and "Bảng điều khiển khách hàng" in dash_html.text

    studio_html = await client.get(f"/studio/{db_meta['id']}", cookies=cookies)
    assert studio_html.status_code == 200 and "SQL Editor" in studio_html.text

    # Test AsyncDatarinClient directly over ASGITransport
    sdk = AsyncDatarinClient(
        database_url=f"http://testserver/v1/database/{db_meta['id']}",
        token=tok,
    )
    sdk._client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers=sdk._headers,
    )
    try:
        h = await sdk.health()
        assert h["alive"] is True

        await sdk.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        await sdk.batch([
            ("INSERT INTO kv VALUES (?, ?)", ["hello", "datarin"]),
            ("INSERT INTO kv VALUES (?, ?)", ["ver", "1.0"]),
        ])
        res = await sdk.execute("SELECT k, v FROM kv ORDER BY k ASC")
        assert res["rows"] == [["hello", "datarin"], ["ver", "1.0"]]

        with pytest.raises(DatarinAPIError) as exc:
            await sdk.execute("ATTACH DATABASE '/tmp/x' AS x")
        assert exc.value.code == "SQL_BLOCKED"
    finally:
        await sdk.aclose()
