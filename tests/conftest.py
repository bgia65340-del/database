"""Pytest fixtures providing isolated 3-management-DB + 7-customer-source DATARIN instances."""

from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path
from typing import Any, Dict, Tuple

import httpx
import pytest
import pytest_asyncio

from app.config import Settings
from app.main import create_app


def make_test_settings(tmp_path: Path, **overrides: Any) -> Settings:
    master_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    defaults = dict(
        python_version="3.11.9",
        app_env="test",
        app_name="DATARIN",
        public_base_url="https://datarin.test.local",
        database_api_base_url="https://db.datarin.test.local",
        debug=False,
        session_secret=secrets.token_hex(32),
        master_encryption_key=master_key,
        master_encryption_key_id="k1",
        master_encryption_key_previous="",
        token_hash_secret=secrets.token_hex(32),
        turso_auth_db_url="",
        turso_auth_db_token="",
        turso_billing_db_url="",
        turso_billing_db_token="",
        turso_system_db_url="",
        turso_system_db_token="",
        bootstrap_owner_email="owner@datarin.test",
        bootstrap_owner_password="OwnerPass123!",
        telegram_bot_token="",
        telegram_webhook_secret="tg_wh_secret_test_123456",
        telegram_bot_username="DatarinTestBot",
        bank_api_url="",
        bank_api_token="bank_webhook_secret_test_123456",
        bank_account_number="0123456789",
        bank_account_name="DATARIN TEST",
        bank_id="970422",
        turnstile_site_key="",
        turnstile_secret_key="",
        origin_auth_secret="",
        trusted_proxy_enabled=True,
        cors_allowed_origins=["https://datarin.test.local"],
        scheduler_secret="sched_secret_test_123456",
        backup_storage_endpoint="",
        backup_storage_access_key="",
        backup_storage_secret_key="",
        backup_storage_bucket="",
        backup_storage_region="auto",
        backup_retention_hours=72,
        free_plan_enabled=True,
        free_plan_storage_mb=36,
        free_plan_duration_days=7,
        max_upload_mb=2048,
        local_dev_sqlite_dir=str(tmp_path / "datarin_data"),
    )
    defaults.update(overrides)
    return Settings(**defaults)


def make_auth_headers(cookies: Dict[str, str], csrf: str | None = None, extra: Dict[str, str] | None = None) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if extra:
        headers.update(extra)
    return headers


@pytest_asyncio.fixture
async def app_env(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    await app.state.container.start()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield app, client, settings
    await app.state.container.shutdown()


async def register_and_link_user(
    client: httpx.AsyncClient,
    *,
    email: str,
    username: str,
    password: str = "StrongPass123",
    tg_id: str = "100001",
    tg_username: str = "dev_tg",
    ip: str = "198.51.100.10",
    webhook_secret: str = "tg_wh_secret_test_123456",
) -> Tuple[Dict[str, Any], str, Dict[str, str]]:
    """Register user, link Telegram via webhook, and return (user, csrf, cookies_dict)."""
    client.cookies.clear()
    r = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "username": username,
            "password": password,
            "turnstile_token": "valid_test_token_12345",
        },
        headers={"X-Forwarded-For": ip},
    )
    assert r.status_code == 200, r.text
    data = r.json()
    csrf = data["csrf_token"]
    cookies = dict(r.cookies)
    client.cookies.clear()

    # Generate link code
    lc = await client.post(
        "/api/v1/telegram/link-code",
        headers=make_auth_headers(cookies, csrf),
    )
    assert lc.status_code == 200, lc.text
    code = lc.json()["code"]

    # Complete link via Telegram Webhook
    wh = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": webhook_secret},
        json={
            "message": {
                "chat": {"id": int(tg_id)},
                "from": {"id": int(tg_id), "username": tg_username},
                "text": f"/link {code}",
            }
        },
    )
    assert wh.status_code == 200, wh.text
    assert "thành công" in wh.json()["reply"].lower()
    return data["user"], csrf, cookies
