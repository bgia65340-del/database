"""Tests for DATARIN V1.1 (NO-R2) Telegram-Native Encrypted Chunked Backup & Manifest Auto-Restore.

Covers:
- 11-step Expiry Lifecycle + >= 72h Retention + Refusal to delete when download_verified=0
- Multi-part <= 15 MB chunking + Turso 03 `backup_chunks` persistence + Signed JSON Manifest
- Reply to Manifest with `/up CODE_GOI` auto-downloading & reassembling all parts (zero manual re-upload)
- Independent user streaming download of `.drnbk` and `.manifest.json`
- Telegram disconnect retry recovery (upload & download retries)
- Tampering (ciphertext & manifest), Zip Bomb, Path Traversal, Cross-Tenant `/up`, One-time Code Reuse
- Zero leftover temp files after completion
"""

from __future__ import annotations

import gzip
import hashlib
import json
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
    verify_signed_manifest,
)
from tests.conftest import make_auth_headers, register_and_link_user


@pytest.mark.asyncio
async def test_expiry_backup_72h_retention_and_telegram_up_restore(app_env):
    app, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="bkp@example.com", username="bkp_user", tg_id="700001"
    )

    # Activate Free, create DB, write verifiable data
    r_free = await client.post(
        "/api/v1/billing/claim-free",
        headers=make_auth_headers(cookies, csrf),
        json={"turnstile_token": "ok_1234567890"},
    )
    assert r_free.status_code == 200, r_free.text

    db1 = (
        await client.post(
            "/api/v1/databases",
            headers=make_auth_headers(cookies, csrf),
            json={"name": "vault_db"},
        )
    ).json()["database"]

    await client.post(
        f"/api/v1/databases/{db1['id']}/sql",
        headers=make_auth_headers(cookies, csrf),
        json={"sql": "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"},
    )
    await client.post(
        f"/api/v1/databases/{db1['id']}/sql",
        headers=make_auth_headers(cookies, csrf),
        json={"sql": "INSERT INTO notes(body) VALUES (?)", "params": ["Critical Customer Record"]},
    )

    # Test Telegram webhook secret rejection
    bad_wh = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong_secret"},
        json={"message": {"chat": {"id": 700001}, "from": {"id": 700001}, "text": "/start"}},
    )
    assert bad_wh.status_code == 403

    # Test all required Telegram commands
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
    db_row = (
        await app.state.container.db.system_db.execute(
            "SELECT * FROM customer_databases WHERE id = ?", [db1["id"]]
        )
    ).first_dict()
    assert db_row["status"] == "GRACE_RETENTION"
    assert db_row["retention_until"] is not None

    # Find verified backup, manifest metadata & Turso 03 backup_chunks
    bkp_row = (
        await app.state.container.db.system_db.execute(
            "SELECT * FROM backups WHERE db_id = ? AND trigger_type = 'EXPIRY_AUTO' LIMIT 1", [db1["id"]]
        )
    ).first_dict()
    assert bkp_row["status"] == "VERIFIED_RESTORABLE"
    assert bkp_row["storage_backend"] == "TELEGRAM_CHUNKED_MANIFEST"
    assert bkp_row["download_verified"] == 1
    assert bkp_row["restore_verified"] == 1
    assert bkp_row["total_parts"] >= 1
    assert bkp_row["manifest_message_id"] is not None
    assert bkp_row["manifest_file_id"] is not None
    assert bkp_row["manifest_sha256"] is not None

    chunks = await app.state.container.backup_engine.get_backup_chunks(bkp_row["id"])
    assert len(chunks) == bkp_row["total_parts"]
    assert all(c["telegram_file_id"] and c["telegram_message_id"] and c["sha256"] for c in chunks)

    # Test independent user streaming download of encrypted `.drnbk` & signed `.manifest.json`
    dl_bkp = await client.get(
        f"/api/v1/databases/{db1['id']}/backups/{bkp_row['id']}/download",
        headers=make_auth_headers(cookies),
    )
    assert dl_bkp.status_code == 200
    assert "attachment" in dl_bkp.headers.get("content-disposition", "")
    assert hashlib.sha256(dl_bkp.content).hexdigest() == bkp_row["sha256_checksum"]

    dl_man = await client.get(
        f"/api/v1/databases/{db1['id']}/backups/{bkp_row['id']}/manifest",
        headers=make_auth_headers(cookies),
    )
    assert dl_man.status_code == 200
    assert "attachment" in dl_man.headers.get("content-disposition", "")
    parsed_man = verify_signed_manifest(
        dl_man.content,
        signing_secret=settings.token_hash_secret,
        expected_backup_id=bkp_row["id"],
        expected_manifest_sha256=bkp_row["manifest_sha256"],
    )
    assert parsed_man["total_parts"] == len(chunks)

    # SAFETY INVARIANT: Simulate 73h elapsed, but mark ALL backups for this DB as download_verified=0 -> MUST NOT DELETE!
    await app.state.container.db.system_db.execute(
        "UPDATE customer_databases SET retention_until = ? WHERE id = ?",
        [utc_after_iso(hours=-1), db1["id"]],
    )
    await app.state.container.db.system_db.execute(
        "UPDATE backups SET download_verified = 0 WHERE db_id = ?",
        [db1["id"]],
    )
    tick_refuse = await client.post(
        "/api/v1/internal/scheduler/tick",
        headers={"X-Datarin-Scheduler-Secret": settings.scheduler_secret},
    )
    assert tick_refuse.json()["retention_reclaim"]["reclaimed"] == 0
    assert tick_refuse.json()["retention_reclaim"]["skipped"] >= 1

    # Now restore download_verified=1 -> scheduler safely reclaims old DB after >= 72h
    await app.state.container.db.system_db.execute(
        "UPDATE backups SET download_verified = 1 WHERE id = ?",
        [bkp_row["id"]],
    )
    tick2 = await client.post(
        "/api/v1/internal/scheduler/tick",
        headers={"X-Datarin-Scheduler-Secret": settings.scheduler_secret},
    )
    assert tick2.json()["retention_reclaim"]["reclaimed"] == 1

    # Top up & buy BASIC plan -> receive one-time restore code -> restore deleted DB via reply to Manifest `/up CODE_GOI`
    ord_r = await client.post(
        "/api/v1/billing/topup",
        headers=make_auth_headers(cookies, csrf),
        json={"amount_vnd": 20000},
    )
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ord_r.json()["order"]["reference_code"], "external_tx_id": "FT_UP_1", "amount_vnd": 20000},
    )
    buy_r = await client.post(
        "/api/v1/billing/plans/purchase",
        headers=make_auth_headers(cookies, csrf),
        json={"plan_code": "BASIC"},
    )
    assert buy_r.status_code == 200
    restore_code = buy_r.json()["restore_code"]["code"]

    # Another user (700099) tries `/up` replying to victim's Manifest -> BLOCKED!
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
                "reply_to_message": {"message_id": bkp_row["manifest_message_id"]},
            }
        },
    )
    assert "không có quyền" in cross_up.json()["reply"].lower() or "thất bại" in cross_up.json()["reply"].lower()

    # Legitimate owner replies to Manifest message with `/up CODE_GOI` -> RESTORED even though old DB was deleted!
    ok_up = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 700001},
                "from": {"id": 700001},
                "text": f"/up {restore_code}",
                "reply_to_message": {
                    "message_id": bkp_row["manifest_message_id"],
                    "document": {"file_id": bkp_row["manifest_file_id"]},
                },
            }
        },
    )
    assert ok_up.status_code == 200
    assert "thành công" in ok_up.json()["reply"].lower()

    # Verify restored DB actually contains "Critical Customer Record"
    dbs_now = (
        await client.get("/api/v1/databases", headers=make_auth_headers(cookies))
    ).json()["databases"]
    assert len(dbs_now) == 1
    restored_id = dbs_now[0]["id"]
    q = await client.post(
        f"/api/v1/databases/{restored_id}/sql",
        headers=make_auth_headers(cookies, csrf),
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
                "reply_to_message": {"message_id": bkp_row["manifest_message_id"]},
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
async def test_backup_security_multipart_manifest_retry_and_temp_cleanup(app_env, tmp_path: Path):
    app, client, settings = app_env

    # 1. Path traversal guard
    for bad_key in ["../etc/passwd", "a/../../secret", "/abs/path", "foo\\bar"]:
        with pytest.raises(DatarinError) as exc_info:
            validate_safe_object_key(bad_key)
        assert exc_info.value.code == "UNSAFE_ARCHIVE"

    # 2. Zip bomb defense: craft tiny gzip of 10 MB zeros encrypted cleanly, decompress with 1 MB cap -> ABORTED!
    dek = os.urandom(32)
    aad = "backup:bomb_test:u1"
    raw_gz = gzip.compress(b"\x00" * (10 * 1024 * 1024), compresslevel=9)
    assert len(raw_gz) < 25000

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
        stream_decrypt_and_decompress(tampered_path, out_dec, dek, aad, expected_sha256="0" * 64)
    assert t_exc.value.code == "RESTORE_FAILED"

    with pytest.raises(DatarinError) as gcm_exc:
        stream_decrypt_and_decompress(tampered_path, out_dec, dek, aad, expected_sha256=None)
    assert gcm_exc.value.code == "RESTORE_FAILED"

    # 4. Multi-part <= chunk_size splitting + Telegram transient disconnect retry + Manifest-reply auto-restore!
    user, csrf, cookies = await register_and_link_user(
        client, email="bigbkp@example.com", username="big_user", tg_id="700050", ip="198.51.100.55"
    )
    # Buy STANDARD plan (allows 3 DBs so we can restore alongside original DB)
    ord_r = await client.post(
        "/api/v1/billing/topup",
        headers=make_auth_headers(cookies, csrf),
        json={"amount_vnd": 30000},
    )
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ord_r.json()["order"]["reference_code"], "external_tx_id": "FT_STD_1", "amount_vnd": 30000},
    )
    buy_std = await client.post(
        "/api/v1/billing/plans/purchase",
        headers=make_auth_headers(cookies, csrf),
        json={"plan_code": "STANDARD"},
    )
    assert buy_std.status_code == 200
    restore_code = buy_std.json()["restore_code"]["code"]

    db_big = (
        await client.post(
            "/api/v1/databases",
            headers=make_auth_headers(cookies, csrf),
            json={"name": "multipart_db"},
        )
    ).json()["database"]

    await client.post(
        f"/api/v1/databases/{db_big['id']}/sql",
        headers=make_auth_headers(cookies, csrf),
        json={"sql": "CREATE TABLE blobdata (id INTEGER PRIMARY KEY, txt TEXT)"},
    )
    expected_rows = [os.urandom(350).hex() for _ in range(25)]
    batch_rows = [("INSERT INTO blobdata(txt) VALUES (?)", [v]) for v in expected_rows]
    await app.state.container.gateway.execute_for_dashboard_user(
        db_id=db_big["id"],
        user_id=user["id"],
        statements=batch_rows,
        transactional=True,
        client_ip="127.0.0.1",
        request_id="r_big",
    )

    # Lower chunk limit to 2048 bytes to verify multi-part chunking + simulate transient Telegram failures!
    object.__setattr__(app.state.container.settings, "backup_chunk_size_bytes", 2048)
    app.state.container.telegram.mock_fail_next_uploads = 2
    app.state.container.telegram.mock_fail_next_downloads = 2

    tmp_dir = Path(tempfile.gettempdir())
    before_tmp = {p.name for p in tmp_dir.glob("datarin_*") if not p.name.startswith("datarin_tg_mock_")}

    b_res = await app.state.container.backup_engine.create_backup(
        user_id=user["id"], db_id=db_big["id"], trigger_type="MANUAL", lock_for_expiry=False
    )
    assert b_res["download_verified"] is True
    assert b_res["restore_verified"] is True
    assert b_res["storage_backend"] == "TELEGRAM_CHUNKED_MANIFEST"
    assert b_res["total_parts"] >= 4
    assert app.state.container.telegram.mock_fail_next_uploads == 0
    assert app.state.container.telegram.mock_fail_next_downloads == 0

    chunks = await app.state.container.backup_engine.get_backup_chunks(b_res["backup_id"])
    assert len(chunks) == b_res["total_parts"]
    assert [c["part_index"] for c in chunks] == list(range(1, b_res["total_parts"] + 1))
    assert all(c["size_bytes"] <= 2048 for c in chunks)

    # Verify manifest tampering is strictly caught
    _, manifest_bytes = await app.state.container.backup_engine.download_manifest_for_user(
        user["id"], db_big["id"], b_res["backup_id"]
    )
    bad_man = json.loads(manifest_bytes.decode("utf-8"))
    bad_man["total_parts"] = 999
    with pytest.raises(DatarinError) as man_exc:
        verify_signed_manifest(
            json.dumps(bad_man).encode("utf-8"),
            signing_secret=settings.token_hash_secret,
        )
    assert man_exc.value.code == "RESTORE_FAILED"

    # Simulate transient download failures during `/up` restore replying ONLY to Manifest (no manual part re-sending!)
    app.state.container.telegram.mock_fail_next_downloads = 2
    up_r = await client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": settings.telegram_webhook_secret},
        json={
            "message": {
                "chat": {"id": 700050},
                "from": {"id": 700050},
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
    assert str(b_res["total_parts"]) in up_r.json()["reply"]

    # Verify all 30 random rows restored identically in the new DB!
    dbs_after = (await client.get("/api/v1/databases", headers=make_auth_headers(cookies))).json()["databases"]
    restored = [d for d in dbs_after if d["id"] != db_big["id"]][0]
    q = await client.post(
        f"/api/v1/databases/{restored['id']}/sql",
        headers=make_auth_headers(cookies, csrf),
        json={"sql": "SELECT txt FROM blobdata ORDER BY id ASC"},
    )
    assert q.status_code == 200
    assert [r[0] for r in q.json()["results"][0]["rows"]] == expected_rows

    # Verify ZERO leaked temp files on disk!
    after_tmp = {p.name for p in tmp_dir.glob("datarin_*") if not p.name.startswith("datarin_tg_mock_")}
    assert after_tmp - before_tmp == set()
