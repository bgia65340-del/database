"""Tests for Real Telegram Bot API Limits & 36 MB Multi-Part Streaming Backup/Restore (DATARIN V1.1 NO-R2).

Note: Full 36 MB / 100 MB / 500 MB / 1 GB / 2 GB benchmark & end-to-end scale verification
is implemented in `scripts/test_backup_scale.py` so routine `pytest` remains fast while still
exercising genuine multi-part 15 MB Telegram chunking at the FREE tier size (36 MB).
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

from app.config import Settings
from app.errors import DatarinError
from app.services.backup_storage import HARD_MAX_PART_BYTES
from tests.conftest import make_auth_headers, make_test_settings, register_and_link_user


def _populate_sized_sqlite(db_path: Path, target_mb: int, sentinel_tag: str) -> None:
    """Populate a real SQLite DB with verifiable sentinel rows + high-entropy 1 MB BLOBs to reach target_mb."""
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA synchronous = OFF;")
        conn.execute("PRAGMA journal_mode = OFF;")
        conn.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY, tag TEXT, idx INTEGER);")
        conn.execute("CREATE TABLE payloads (id INTEGER PRIMARY KEY, data BLOB);")
        conn.execute("BEGIN;")
        conn.execute("INSERT INTO sentinel(tag, idx) VALUES (?, ?)", (sentinel_tag, 1))
        block_size = 1024 * 1024
        for i in range(max(1, target_mb - 1)):
            conn.execute("INSERT INTO payloads(data) VALUES (?)", (os.urandom(block_size),))
        conn.execute("INSERT INTO sentinel(tag, idx) VALUES (?, ?)", (sentinel_tag, target_mb))
        conn.execute("COMMIT;")
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_telegram_bot_api_hard_limits_and_15mb_clamp(app_env, tmp_path: Path):
    app, _, settings = app_env

    # 1. Config MUST clamp backup_chunk_size_bytes strictly <= 15 MB (below 20 MB getFile cap)
    oversized_cfg = make_test_settings(tmp_path, backup_chunk_size_bytes=25 * 1024 * 1024)
    assert oversized_cfg.backup_chunk_size_bytes == HARD_MAX_PART_BYTES == 15 * 1024 * 1024
    assert oversized_cfg.telegram_bot_api_download_cap_bytes == 20 * 1024 * 1024
    assert oversized_cfg.telegram_bot_api_upload_cap_bytes == 50 * 1024 * 1024

    # 2. Telegram send_document rejects files > 50 MB (real Bot API upload ceiling)
    big_up = tmp_path / "over_50mb.bin"
    with big_up.open("wb") as fh:
        fh.seek(51 * 1024 * 1024 - 1)
        fh.write(b"\x00")
    with pytest.raises(DatarinError) as up_exc:
        await app.state.container.telegram.send_document("12345", big_up, "over.bin", "cap test")
    assert up_exc.value.code == "FILE_TOO_LARGE"
    assert up_exc.value.status_code == 413
    big_up.unlink(missing_ok=True)

    # 3. Telegram iter_download_file rejects files > 20 MB (real Bot API getFile ceiling)
    over_20mb = tmp_path / "over_20mb.bin"
    with over_20mb.open("wb") as fh:
        fh.seek(21 * 1024 * 1024 - 1)
        fh.write(b"\x00")
    app.state.container.telegram._mock_files["tgf_too_big"] = over_20mb
    with pytest.raises(DatarinError) as dl_exc:
        async for _ in app.state.container.telegram.iter_download_file("tgf_too_big"):
            pass
    assert dl_exc.value.code == "FILE_TOO_LARGE"
    assert dl_exc.value.status_code == 413
    over_20mb.unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_real_36mb_database_multipart_15mb_backup_and_manifest_restore(app_env):
    """End-to-end streaming test of a real 36 MB SQLite DB (FREE tier size) split into <= 15 MB parts."""
    app, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="scale36@example.com", username="scale36_user", tg_id="703600", ip="198.51.100.36"
    )

    # Activate BASIC (100 MB) so we can keep source DB and restore a second 36 MB copy or delete & restore cleanly
    ord_r = await client.post(
        "/api/v1/billing/topup",
        headers=make_auth_headers(cookies, csrf),
        json={"amount_vnd": 30000},
    )
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ord_r.json()["order"]["reference_code"], "external_tx_id": "FT_36MB", "amount_vnd": 30000},
    )
    buy_r = await client.post(
        "/api/v1/billing/plans/purchase",
        headers=make_auth_headers(cookies, csrf),
        json={"plan_code": "STANDARD"},
    )
    assert buy_r.status_code == 200
    restore_code = buy_r.json()["restore_code"]["code"]

    db_meta = (
        await client.post(
            "/api/v1/databases",
            headers=make_auth_headers(cookies, csrf),
            json={"name": "db_36mb"},
        )
    ).json()["database"]

    # Populate real 36 MB SQLite file
    db_row = await app.state.container.databases._get_owned_db(user["id"], db_meta["id"])
    db_client = app.state.container.databases._client_for(db_row)
    _populate_sized_sqlite(db_client.db_path, target_mb=36, sentinel_tag="SENTINEL_36MB_OK")
    actual_bytes = db_client.db_path.stat().st_size
    assert actual_bytes >= 35 * 1024 * 1024

    tmp_dir = Path(tempfile.gettempdir())
    before_tmp = {p.name for p in tmp_dir.glob("datarin_*") if not p.name.startswith("datarin_tg_mock_")}

    # Create full encrypted chunked backup (strictly <= 15 MB per part)
    b_res = await app.state.container.backup_engine.create_backup(
        user_id=user["id"], db_id=db_meta["id"], trigger_type="MANUAL", lock_for_expiry=False
    )
    assert b_res["download_verified"] is True
    assert b_res["restore_verified"] is True
    assert b_res["total_parts"] >= 3  # 35+ MB incompressible -> at least 3 parts of <= 15 MB

    chunks = await app.state.container.backup_engine.get_backup_chunks(b_res["backup_id"])
    assert len(chunks) == b_res["total_parts"]
    assert all(0 < c["size_bytes"] <= HARD_MAX_PART_BYTES for c in chunks)

    # Restore via Telegram reply to Manifest with `/up CODE_GOI`
    up_r = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 703600},
                "from": {"id": 703600},
                "text": f"/up {restore_code}",
                "reply_to_message": {
                    "message_id": b_res["manifest_message_id"],
                    "document": {"file_id": b_res["manifest_file_id"]},
                },
            }
        },
    )
    assert up_r.status_code == 200
    assert "thành công" in up_r.json()["reply"].lower()

    # Verify sentinel rows & row count in restored 36 MB DB!
    dbs_now = (await client.get("/api/v1/databases", headers=make_auth_headers(cookies))).json()["databases"]
    restored = [d for d in dbs_now if d["id"] != db_meta["id"]][0]
    q = await client.post(
        f"/api/v1/databases/{restored['id']}/sql",
        headers=make_auth_headers(cookies, csrf),
        json={"sql": "SELECT tag, idx FROM sentinel ORDER BY idx ASC"},
    )
    assert q.status_code == 200
    assert q.json()["results"][0]["rows"] == [["SENTINEL_36MB_OK", 1], ["SENTINEL_36MB_OK", 36]]

    # Zero leaked temp files!
    after_tmp = {p.name for p in tmp_dir.glob("datarin_*") if not p.name.startswith("datarin_tg_mock_")}
    assert after_tmp - before_tmp == set()
