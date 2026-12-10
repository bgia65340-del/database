"""Tests for Encrypted Backup (11-step Expiry + 72h Retention), Telegram 12 Commands,
`/up CODE_GOI` Reply Restore, Tampering, Zip Bomb, Path Traversal, Spoofed File, and Large Chunking.
"""

from __future__ import annotations

import gzip
import os
import struct
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.timezone import utc_after_iso
from app.errors import DatarinError
from app.services.backup_storage import (
    STREAM_MAGIC,
    stream_decrypt_and_decompress,
    validate_safe_object_key,
)
from tests.conftest import register_and_link_user


@pytest.mark.asyncio
async def test_expiry_backup_72h_retention_and_telegram_up_restore(app_env):
    app, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="bkp@example.com", username="bkp_user", tg_id="700001"
    )

    # Activate Free, create DB, write data
    await client.post(
        "/api/v1/billing/claim-free",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"turnstile_token": "ok_1234567890"},
    )
    db1 = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "vault_db"})).json()["database"]
    await client.post(
        f"/api/v1/databases/{db1['id']}/sql",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"sql": "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"},
    )
    await client.post(
        f"/api/v1/databases/{db1['id']}/sql",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"sql": "INSERT INTO notes(body) VALUES (?)", "params": ["Critical Customer Record"]},
    )

    # Test Telegram webhook secret rejection
    bad_wh = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong_secret"},
        json={"message": {"chat": {"id": 700001}, "from": {"id": 700001}, "text": "/start"}},
    )
    assert bad_wh.status_code == 403

    # Test Telegram commands: /start, /help, /plans, /status, /usage, /balance, /db, /renew, /backup
    for cmd in ["/start", "/help", "/plans", "/status", "/usage", "/balance", "/db", "/renew", "/backup"]:
        r = await client.post(
            "/api/v1/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
            json={"message": {"chat": {"id": 700001}, "from": {"id": 700001}, "text": cmd}},
        )
        assert r.status_code == 200 and r.json()["handled"] is True

    # Simulate subscription expiry -> run external authenticated scheduler tick
    await app.state.container.db.billing_db.execute(
        "UPDATE subscriptions SET expires_at = ? WHERE user_id = ?",
        [utc_after_iso(minutes=-5), user["id"]],
    )
    tick_unauth = await client.post("/api/v1/internal/scheduler/tick")
    assert tick_unauth.status_code == 403

    tick = await client.post(
        "/api/v1/internal/scheduler/tick",
        headers={"X-Datarin-Scheduler-Secret": settings.scheduler_secret},
    )
    assert tick.status_code == 200
    tdata = tick.json()
    assert tdata["lifecycle"]["expired"] == 1
    assert tdata["task_queue"]["completed"] >= 1

    # Verify DB is in GRACE_RETENTION (>=72h) and NOT deleted yet!
    db_row = (await app.state.container.db.system_db.execute(
        "SELECT * FROM customer_databases WHERE id = ?", [db1["id"]]
    )).first_dict()
    assert db_row["status"] == "GRACE_RETENTION"
    assert db_row["retention_until"] is not None

    # Find verified backup & Telegram message_id
    bkp_row = (await app.state.container.db.system_db.execute(
        "SELECT * FROM backups WHERE db_id = ? AND trigger_type = 'EXPIRY_AUTO' LIMIT 1", [db1["id"]]
    )).first_dict()
    assert bkp_row["status"] == "VERIFIED_RESTORABLE"
    assert bkp_row["restore_verified"] == 1
    assert bkp_row["telegram_message_id"] is not None

    # Simulate 73 hours passing -> scheduler safely reclaims old DB
    await app.state.container.db.system_db.execute(
        "UPDATE customer_databases SET retention_until = ? WHERE id = ?",
        [utc_after_iso(hours=-1), db1["id"]],
    )
    tick2 = await client.post(
        "/api/v1/internal/scheduler/tick",
        headers={"X-Datarin-Scheduler-Secret": settings.scheduler_secret},
    )
    assert tick2.json()["retention_reclaim"]["reclaimed"] == 1

    # Now user tops up & buys BASIC plan -> receives one-time restore code -> restores old deleted DB via Telegram `/up CODE_GOI`!
    ord_r = await client.post(
        "/api/v1/billing/topup", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"amount_vnd": 20000}
    )
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ord_r.json()["order"]["reference_code"], "external_tx_id": "FT_UP_1", "amount_vnd": 20000},
    )
    buy_r = await client.post(
        "/api/v1/billing/plans/purchase",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"plan_code": "BASIC"},
    )
    assert buy_r.status_code == 200
    restore_code = buy_r.json()["restore_code"]["code"]

    # Another user (700099) tries `/up` replying to victim's backup -> BLOCKED!
    await register_and_link_user(
        client, email="thief@example.com", username="thief_tg", tg_id="700099", ip="198.51.100.99"
    )
    cross_up = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 700001},
                "from": {"id": 700099},
                "text": f"/up {restore_code}",
                "reply_to_message": {"message_id": bkp_row["telegram_message_id"]},
            }
        },
    )
    assert "không có quyền" in cross_up.json()["reply"].lower() or "thất bại" in cross_up.json()["reply"].lower()

    # Legitimate owner replies to backup message with `/up CODE_GOI` -> RESTORED even though old DB was deleted!
    ok_up = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 700001},
                "from": {"id": 700001},
                "text": f"/up {restore_code}",
                "reply_to_message": {"message_id": bkp_row["telegram_message_id"]},
            }
        },
    )
    assert ok_up.status_code == 200
    assert "thành công" in ok_up.json()["reply"].lower()

    # Verify restored DB actually contains "Critical Customer Record"!
    client.cookies.clear()
    dbs_now = (
        await client.get("/api/v1/databases", headers={"Cookie": f"datarin_session={cookies['datarin_session']}"})
    ).json()["databases"]
    assert len(dbs_now) == 1
    restored_id = dbs_now[0]["id"]
    q = await client.post(
        f"/api/v1/databases/{restored_id}/sql",
        headers={"X-CSRF-Token": csrf, "Cookie": f"datarin_session={cookies['datarin_session']}"},
        json={"sql": "SELECT body FROM notes"},
    )
    assert q.status_code == 200
    assert q.json()["results"][0]["rows"] == [["Critical Customer Record"]]

    # Reusing the same one-time `/up` restore code MUST fail!
    reuse_up = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 700001},
                "from": {"id": 700001},
                "text": f"/up {restore_code}",
                "reply_to_message": {"message_id": bkp_row["telegram_message_id"]},
            }
        },
    )
    assert "đã được sử dụng" in reuse_up.json()["reply"].lower()

    # Test `/unlink` requires confirmation challenge
    un1 = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={"message": {"chat": {"id": 700001}, "from": {"id": 700001}, "text": "/unlink"}},
    )
    assert "/unlink UNLK" in un1.json()["reply"]


@pytest.mark.asyncio
async def test_backup_security_tampering_zip_bomb_path_traversal_and_large_chunking(app_env, tmp_path: Path):
    app, client, _ = app_env

    # 1. Path traversal guard
    for bad_key in ["../etc/passwd", "a/../../secret", "/abs/path", "foo\\bar"]:
        with pytest.raises(DatarinError) as exc_info:
            validate_safe_object_key(bad_key)
        assert exc_info.value.code == "UNSAFE_ARCHIVE"

    # 2. Zip bomb defense: craft a tiny gzip of 10 MB zeros encrypted cleanly, decompress with 1 MB cap -> ABORTED!
    dek = os.urandom(32)
    aad = "backup:bomb_test:u1"
    raw_gz = gzip.compress(b"\x00" * (10 * 1024 * 1024), compresslevel=9)
    assert len(raw_gz) < 25000  # >400x compression ratio!

    bomb_enc = tmp_path / "bomb.drnbk"
    out_dec = tmp_path / "bomb.out"
    nonce_prefix = os.urandom(8)
    aes = AESGCM(dek)
    ct = aes.encrypt(nonce_prefix + struct.pack(">I", 0), raw_gz, aad.encode() + struct.pack(">I", 0))
    bomb_enc.write_bytes(STREAM_MAGIC + nonce_prefix + struct.pack(">I", len(ct)) + ct + struct.pack(">I", 0))

    with pytest.raises(DatarinError) as z_exc:
        stream_decrypt_and_decompress(
            bomb_enc, out_dec, dek, aad, max_decompressed_bytes=1024 * 1024, max_expansion_ratio=50.0
        )
    assert z_exc.value.code == "UNSAFE_ARCHIVE"

    # 3. Backup Tampering: flip 1 byte in encrypted file -> SHA-256 & AES-GCM fail!
    tampered = bytearray(bomb_enc.read_bytes())
    tampered[-10] ^= 0xFF
    tampered_path = tmp_path / "tampered.drnbk"
    tampered_path.write_bytes(bytes(tampered))

    with pytest.raises(DatarinError) as t_exc:
        stream_decrypt_and_decompress(
            tampered_path, out_dec, dek, aad, expected_sha256="0" * 64
        )
    assert t_exc.value.code == "RESTORE_FAILED"

    with pytest.raises(DatarinError) as gcm_exc:
        stream_decrypt_and_decompress(tampered_path, out_dec, dek, aad, expected_sha256=None)
    assert gcm_exc.value.code == "RESTORE_FAILED"

    # 4. Large backup chunked Telegram delivery test (force low threshold to test multi-part split)
    user, csrf, cookies = await register_and_link_user(
        client, email="bigbkp@example.com", username="big_user", tg_id="700050", ip="198.51.100.55"
    )
    await client.post(
        "/api/v1/billing/claim-free", headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "198.51.100.55"},
        cookies=cookies, json={"turnstile_token": "ok_1234567890"}
    )
    db_big = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "big_db"})).json()["database"]
    await client.post(
        f"/api/v1/databases/{db_big['id']}/sql",
        headers={"X-CSRF-Token": csrf}, cookies=cookies,
        json={"sql": "CREATE TABLE blobdata (id INTEGER PRIMARY KEY, txt TEXT)"},
    )
    # Insert incompressible random-looking hex rows so encrypted output exceeds test chunk threshold
    batch_rows = [("INSERT INTO blobdata(txt) VALUES (?)", [os.urandom(200).hex()]) for _ in range(25)]
    await app.state.container.gateway.execute_for_dashboard_user(
        db_id=db_big["id"], user_id=user["id"], statements=batch_rows,
        transactional=True, client_ip="127.0.0.1", request_id="r_big"
    )
    # Temporarily lower chunking thresholds on settings object via monkeypatch-safe attribute override
    object.__setattr__(app.state.container.settings, "telegram_max_direct_upload_bytes", 2048)
    object.__setattr__(app.state.container.settings, "backup_chunk_size_bytes", 1500)

    b_res = await app.state.container.backup_engine.create_backup(
        user_id=user["id"], db_id=db_big["id"], trigger_type="MANUAL", lock_for_expiry=False
    )
    assert b_res["restore_verified"] is True
    assert "TELEGRAM_CHUNKED" in b_res["storage_backend"]
