"""End-to-End Scale Verification for DATARIN V1.1 (NO-R2) Telegram Chunked Backup & Manifest Restore.

Tests REAL SQLite databases across all 5 service tiers:
  - 36 MB   (FREE)
  - 100 MB  (BASIC)
  - 500 MB  (STANDARD)
  - 1024 MB (1 GB — PREMIUM)
  - 2048 MB (2 GB — VIP)

For EACH tier, this script runs the real DATARIN V1.1 pipeline:
  1. Creates an isolated SQLite customer database populated with real high-entropy BLOB rows
     plus deterministic sentinel rows so compression cannot cheat multi-part <= 15 MB chunking.
  2. Executes `BackupEngine.create_backup()`:
     - Consistent snapshot + PRAGMA integrity_check
     - Streaming gzip + 1 MiB framed AES-256-GCM + <= 15 MB chunk split
     - Sequential upload to Telegram transport + immediate Turso 03 `backup_chunks` persistence
     - Signed JSON Manifest upload
     - Full re-download from Telegram + SHA-256 + decrypt + gunzip + PRAGMA integrity_check verification
  3. Deletes the source database (after verifying >=72h retention & download/restore verification)
     to simulate real expiry reclamation.
  4. Executes `RestoreEngine.restore_via_telegram_reply()` (replying ONLY to the Manifest message
     with `/up CODE_GOI`) -> automatically downloads all parts 1..N, verifies SHA-256 & HMAC,
     decrypts, restores SQLite, runs PRAGMA integrity_check, and verifies sentinel rows + row count!
  5. Confirms ZERO leaked temp files and tracks peak process RSS RAM & elapsed durations.

Run:
    python scripts/test_backup_scale.py
"""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes
import gc
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.timezone import utc_after_iso
from app.main import create_app
from app.services.backup_storage import HARD_MAX_PART_BYTES
from tests.conftest import make_test_settings


def get_process_rss_mb() -> float:
    """Return current process RSS memory in MiB (cross-platform without mandatory psutil)."""
    try:
        import psutil  # type: ignore

        return round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
    except Exception:
        pass
    if os.name == "nt":
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        hproc = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(hproc, ctypes.byref(counters), counters.cb):
            return round(counters.WorkingSetSize / (1024 * 1024), 2)
    return 0.0


def build_real_sqlite_db(db_path: Path, target_mb: int, sentinel_tag: str) -> Dict[str, Any]:
    """Create a real SQLite database closely targeting `target_mb` MiB (<= target_mb MiB).

    Uses 1 MiB high-entropy random BLOB rows so gzip output remains incompressible and
    genuinely exercises multi-part <= 15 MB Telegram chunk splitting across all tiers!
    """
    t0 = time.perf_counter()
    # Account for ~0.4% SQLite B-tree/overflow page overhead so final DB size stays <= target_mb MiB
    # (critical so 36 MB fits FREE, 100 MB fits BASIC, 500 MB fits STANDARD, 1 GB fits PREMIUM, 2 GB fits VIP!)
    blob_count = max(1, int(target_mb * 0.992))
    block_bytes = 1024 * 1024  # 1 MiB per row

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA page_size = 4096;")
        conn.execute("PRAGMA synchronous = OFF;")
        conn.execute("PRAGMA journal_mode = OFF;")
        conn.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY, tag TEXT NOT NULL, row_num INTEGER NOT NULL);")
        conn.execute("CREATE TABLE chunks_data (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);")

        conn.execute("BEGIN;")
        conn.execute("INSERT INTO sentinel(tag, row_num) VALUES (?, ?)", (sentinel_tag, 1))
        for i in range(1, blob_count + 1):
            conn.execute("INSERT INTO chunks_data(payload) VALUES (?)", (os.urandom(block_bytes),))
            if i % 64 == 0:
                conn.execute("COMMIT;")
                conn.execute("BEGIN;")
        conn.execute("INSERT INTO sentinel(tag, row_num) VALUES (?, ?)", (sentinel_tag, blob_count))
        conn.execute("COMMIT;")
        conn.execute("PRAGMA journal_mode = DELETE;")
    finally:
        conn.close()

    size_bytes = db_path.stat().st_size
    return {
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 2),
        "blob_rows": blob_count,
        "build_sec": round(time.perf_counter() - t0, 2),
    }


async def run_tier(tier_label: str, target_mb: int, plan_code: str) -> Dict[str, Any]:
    tier_dir = Path(tempfile.mkdtemp(prefix=f"datarin_scale_{target_mb}mb_"))
    tmp_root = Path(tempfile.gettempdir())
    before_tmp = {p.name for p in tmp_root.glob("datarin_*") if not p.name.startswith(("datarin_scale_", "datarin_tg_mock_"))}

    rss_samples: List[float] = [get_process_rss_mb()]
    settings = make_test_settings(
        tier_dir,
        backup_chunk_size_bytes=HARD_MAX_PART_BYTES,
        telegram_chunk_pace_seconds=0.0,
    )
    app = create_app(settings)
    await app.state.container.start()

    try:
        c = app.state.container
        # 1. Create & link user directly via backend services
        reg = await c.auth.register(
            email=f"scale_{target_mb}@datarin.test",
            username=f"scale_{target_mb}m",
            password="StrongPass123!",
            turnstile_token="valid_test_token_12345",
            ip_address="198.51.100.200",
            user_agent="datarin-scale-verifier/1.1",
            request_id=f"req_scale_{target_mb}",
        )
        uid = reg["user"]["id"]
        link = await c.auth.create_telegram_link_code(uid)
        tg_id = str(900000 + target_mb)
        await c.auth.complete_telegram_link(code=link["code"], telegram_id=tg_id, telegram_username=f"tg_{target_mb}")

        # 2. Provision matching plan (FREE / BASIC / STANDARD / PREMIUM / VIP)
        if plan_code == "FREE":
            free_res = await c.billing.activate_free_plan(
                user_id=uid,
                ip_address="198.51.100.200",
                turnstile_token="valid_test_token_12345",
                request_id=f"req_free_{target_mb}",
            )
            rc = await c.billing.create_restore_code(user_id=uid, subscription_id=free_res["subscription"]["id"])
        else:
            await c.billing.admin_adjust_balance(
                target_user_id=uid,
                delta_vnd=100000,
                reason=f"Scale test {tier_label}",
                actor_id=uid,
                actor_role="OWNER",
                ip_address="127.0.0.1",
                request_id=f"req_bal_{target_mb}",
            )
            buy = await c.billing.purchase_plan(user_id=uid, plan_code=plan_code)
            rc = buy["restore_code"]
        restore_code = rc["code"]

        # 3. Create isolated customer database and populate with exact target_mb SQLite data
        db_meta = await c.databases.create_database(uid, f"scale_{target_mb}mb")
        db_row = await c.databases._get_owned_db(uid, db_meta["id"])
        db_client = c.databases._client_for(db_row)

        sentinel_tag = f"DATARIN_SCALE_{target_mb}MB_VERIFIED"
        build_info = build_real_sqlite_db(db_client.db_path, target_mb=target_mb, sentinel_tag=sentinel_tag)
        rss_samples.append(get_process_rss_mb())
        print(
            f"[{tier_label}] Built real SQLite DB: {build_info['size_mb']} MB "
            f"({build_info['blob_rows']} x 1 MiB blobs) in {build_info['build_sec']}s | RSS={rss_samples[-1]} MB",
            flush=True,
        )

        # 4. Run full DATARIN V1.1 BackupEngine (snapshot -> gzip -> AES-256-GCM -> <=15MB chunks -> Telegram -> Manifest -> Re-download & Integrity verify!)
        t_bkp0 = time.perf_counter()
        bkp = await c.backup_engine.create_backup(
            user_id=uid, db_id=db_meta["id"], trigger_type="EXPIRY_AUTO", lock_for_expiry=True
        )
        bkp_sec = round(time.perf_counter() - t_bkp0, 2)
        rss_samples.append(get_process_rss_mb())

        chunks = await c.backup_engine.get_backup_chunks(bkp["backup_id"])
        max_chunk = max(ch["size_bytes"] for ch in chunks)
        assert bkp["download_verified"] is True
        assert bkp["restore_verified"] is True
        assert len(chunks) == bkp["total_parts"]
        assert max_chunk <= HARD_MAX_PART_BYTES, f"Chunk exceeded 15 MB: {max_chunk}"

        print(
            f"[{tier_label}] Backup VERIFIED in {bkp_sec}s: parts={bkp['total_parts']}, "
            f"max_part={round(max_chunk / (1024 * 1024), 2)} MB, "
            f"enc={round(bkp['encrypted_size_bytes'] / (1024 * 1024), 2)} MB | RSS={rss_samples[-1]} MB",
            flush=True,
        )

        # 5. Reclaim expired source DB (simulate >= 72h elapsed so storage quota frees up for restore, matching real lifecycle!)
        await c.db.system_db.execute(
            "UPDATE customer_databases SET retention_until = ? WHERE id = ?",
            [utc_after_iso(hours=-1), db_meta["id"]],
        )
        await c.db.billing_db.execute(
            "UPDATE subscriptions SET status = 'EXPIRED' WHERE user_id = ?", [uid]
        )
        reclaim = await c.backup_engine.reclaim_eligible_expired_databases()
        assert reclaim["reclaimed"] == 1
        # Reactivate plan & sync storage usage = 0 to simulate buying new plan before `/up CODE_GOI`
        await c.db.billing_db.execute(
            "UPDATE subscriptions SET status = 'ACTIVE' WHERE user_id = ?", [uid]
        )
        await c.db.system_db.execute(
            "UPDATE quota_usage SET storage_bytes = 0 WHERE user_id = ?", [uid]
        )

        # 6. Restore via Telegram Manifest reply `/up CODE_GOI` (auto-downloads all parts 1..N, decrypts, verifies integrity!)
        t_rst0 = time.perf_counter()
        rst = await c.restore_engine.restore_via_telegram_reply(
            telegram_id=tg_id,
            restore_code=restore_code,
            chat_id=tg_id,
            replied_message_id=bkp["manifest_message_id"],
            replied_file_id=bkp["manifest_file_id"],
        )
        rst_sec = round(time.perf_counter() - t_rst0, 2)
        rss_samples.append(get_process_rss_mb())

        assert rst["ok"] is True
        assert rst["parts_downloaded"] == bkp["total_parts"]

        # 7. Verify restored DB sentinel rows, blob row count, and SQLite PRAGMA integrity_check!
        restored_row = await c.databases._get_owned_db(uid, rst["database"]["id"])
        restored_client = c.databases._client_for(restored_row)
        s_res = await restored_client.execute("SELECT tag, row_num FROM sentinel ORDER BY row_num ASC", read_only=True)
        cnt_res = await restored_client.execute("SELECT COUNT(*) FROM chunks_data", read_only=True)
        assert s_res.rows == [[sentinel_tag, 1], [sentinel_tag, build_info["blob_rows"]]]
        assert int(cnt_res.rows[0][0]) == build_info["blob_rows"]

        # Verify ZERO leaked temp files outside the tier sandbox
        after_tmp = {p.name for p in tmp_root.glob("datarin_*") if not p.name.startswith(("datarin_scale_", "datarin_tg_mock_"))}
        leaked = sorted(after_tmp - before_tmp)
        assert not leaked, f"Leaked temp files: {leaked}"

        result = {
            "tier": tier_label,
            "plan": plan_code,
            "target_mb": target_mb,
            "source_sqlite_mb": build_info["size_mb"],
            "encrypted_mb": round(bkp["encrypted_size_bytes"] / (1024 * 1024), 2),
            "total_parts": bkp["total_parts"],
            "max_part_mb": round(max_chunk / (1024 * 1024), 2),
            "backup_verify_sec": bkp_sec,
            "restore_sec": rst_sec,
            "restored_sqlite_mb": round(rst["restored_bytes"] / (1024 * 1024), 2),
            "peak_rss_mb": max(rss_samples),
            "download_verified": bkp["download_verified"],
            "restore_verified": bkp["restore_verified"],
            "sentinel_match": True,
            "leaked_temp_files": len(leaked),
            "status": "PASS",
        }
        print(
            f"[{tier_label}] Restore PASS in {rst_sec}s: restored={result['restored_sqlite_mb']} MB, "
            f"rows={build_info['blob_rows']}, peak_RSS={result['peak_rss_mb']} MB, leaked_tmp=0\n",
            flush=True,
        )
        return result
    finally:
        await app.state.container.shutdown()
        shutil.rmtree(tier_dir, ignore_errors=True)
        gc.collect()


async def main() -> None:
    tiers = [
        ("36 MB", 36, "FREE"),
        ("100 MB", 100, "BASIC"),
        ("500 MB", 500, "STANDARD"),
        ("1 GB", 1024, "PREMIUM"),
        ("2 GB", 2048, "VIP"),
    ]
    print("=== DATARIN V1.1 (NO-R2) Full Backup & Restore Scale Verification (36 MB -> 2 GB) ===\n", flush=True)
    results: List[Dict[str, Any]] = []
    for label, mb, plan in tiers:
        res = await run_tier(label, mb, plan)
        results.append(res)

    print("\n=== SUMMARY TABLE ===")
    print("| Tier | Plan | Source DB | Encrypted | Parts (<=15MB) | Max Part | Backup+Verify | Restore (/up) | Peak RSS | Leaked Tmp | Status |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in results:
        print(
            f"| {r['tier']} | {r['plan']} | {r['source_sqlite_mb']} MB | {r['encrypted_mb']} MB | "
            f"{r['total_parts']} | {r['max_part_mb']} MB | {r['backup_verify_sec']}s | "
            f"{r['restore_sec']}s | {r['peak_rss_mb']} MB | {r['leaked_temp_files']} | **{r['status']}** |"
        )
    print("\nJSON_RESULTS=" + json.dumps(results, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
