"""Versioned SQL migrations & deterministic reference data seeder for all 3 Turso management DBs.

Seeds:
- Exact 5 Plans (FREE, BASIC, STANDARD, PREMIUM, VIP) from Section IV
- Exact 7 Add-ons from Section XV
- Exact 7 Initial Customer Turso Sources (src-01 .. src-07) completing the 10-source architecture
- Default system_config keys
- Optional initial OWNER account if configured via env vars
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Tuple

from app.config import Settings
from app.core.crypto import generate_short_id, hash_password
from app.core.timezone import utc_now_iso
from app.db.client import DatabaseClient
from app.db.manager import DatabaseManager

logger = logging.getLogger("datarin.migrator")

MIGRATIONS_ROOT = Path(__file__).parent / "migrations"


def _split_sql_statements(script: str) -> List[str]:
    """Split a migration SQL script into individual statements safely."""
    stmts: List[str] = []
    buff: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        # Skip -- line comments outside quotes
        if not in_single and not in_double and ch == "-" and i + 1 < n and script[i + 1] == "-":
            while i < n and script[i] != "\n":
                i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buff.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buff.append(ch)
        elif ch == ";" and not in_single and not in_double:
            stmt = "".join(buff).strip()
            if stmt:
                stmts.append(stmt)
            buff = []
        else:
            buff.append(ch)
        i += 1
    tail = "".join(buff).strip()
    if tail:
        stmts.append(tail)
    return stmts


async def _apply_migrations(db: DatabaseClient, folder: str) -> None:
    mig_dir = MIGRATIONS_ROOT / folder
    files = sorted(mig_dir.glob("*.sql"))
    await db.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    existing_res = await db.execute("SELECT version FROM schema_migrations")
    applied = {row[0] for row in existing_res.rows}

    for fpath in files:
        version = fpath.name
        if version in applied:
            continue
        sql_text = fpath.read_text(encoding="utf-8")
        statements = _split_sql_statements(sql_text)
        batch = [(stmt, None) for stmt in statements]
        batch.append(
            (
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                [version, utc_now_iso()],
            )
        )
        await db.execute_batch(batch, transactional=True, read_only=False)
        logger.info("Applied migration %s/%s", folder, version)


async def seed_plans_and_addons(billing_db: DatabaseClient, settings: Settings) -> None:
    now = utc_now_iso()
    plans: List[Tuple] = [
        # code, name, desc_vi, desc_en, price_vnd, storage_mb, rows_read, rows_written, max_db, max_tok, rps, days, sort
        (
            "FREE",
            "Free",
            "Gói trải nghiệm 7 ngày dành cho dự án cá nhân & bot nhỏ.",
            "7-day starter tier for personal projects & lightweight bots.",
            0,
            settings.free_plan_storage_mb,
            30_000,
            3_000,
            1,
            1,
            2,
            settings.free_plan_duration_days,
            1,
        ),
        (
            "BASIC",
            "Basic",
            "Phù hợp website giới thiệu, tool nhỏ và bot Telegram cá nhân.",
            "Ideal for small websites, utilities, and personal Telegram bots.",
            9_000,
            100,
            300_000,
            30_000,
            1,
            3,
            5,
            30,
            2,
        ),
        (
            "STANDARD",
            "Standard",
            "Dành cho SaaS nhỏ, đa môi trường dev/prod và hệ thống bán hàng.",
            "Built for micro-SaaS, dev/prod separation, and storefronts.",
            22_000,
            500,
            900_000,
            90_000,
            3,
            5,
            10,
            30,
            3,
        ),
        (
            "PREMIUM",
            "Premium",
            "Hiệu năng cao cho ứng dụng tăng trưởng và nhiều dịch vụ kết nối.",
            "High performance for growing apps and multi-service workloads.",
            36_000,
            1_024,
            1_400_000,
            140_000,
            5,
            10,
            15,
            30,
            4,
        ),
        (
            "VIP",
            "VIP",
            "Tài nguyên tối đa cho hệ thống sản xuất lưu lượng lớn.",
            "Maximum pooled capacity for production high-traffic systems.",
            59_000,
            2_048,
            3_000_000,
            300_000,
            10,
            20,
            20,
            30,
            5,
        ),
    ]
    for p in plans:
        await billing_db.execute(
            """
            INSERT OR IGNORE INTO plans (
                code, name, description_vi, description_en, price_vnd,
                storage_mb, rows_read_limit, rows_written_limit,
                max_databases, max_tokens, rate_limit_rps, duration_days,
                is_active, is_public, sort_order, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
            """,
            [*p, now],
        )

    addons: List[Tuple] = [
        # code, name_vi, name_en, resource_type, quantity, price_vnd, duration_days, sort_order
        ("ADD_STORAGE_100MB", "+100 MB Dung lượng", "+100 MB Storage", "STORAGE_MB", 100, 5_000, 30, 1),
        ("ADD_READ_100K", "+100.000 Dòng đọc", "+100,000 Rows Read", "ROWS_READ", 100_000, 2_000, 30, 2),
        ("ADD_READ_500K", "+500.000 Dòng đọc", "+500,000 Rows Read", "ROWS_READ", 500_000, 7_000, 30, 3),
        ("ADD_READ_1M", "+1.000.000 Dòng đọc", "+1,000,000 Rows Read", "ROWS_READ", 1_000_000, 12_000, 30, 4),
        ("ADD_WRITE_10K", "+10.000 Dòng ghi", "+10,000 Rows Written", "ROWS_WRITTEN", 10_000, 2_000, 30, 5),
        ("ADD_WRITE_50K", "+50.000 Dòng ghi", "+50,000 Rows Written", "ROWS_WRITTEN", 50_000, 7_000, 30, 6),
        ("ADD_DB_1", "+1 Database", "+1 Database Slot", "EXTRA_DB", 1, 3_000, 30, 7),
    ]
    for a in addons:
        await billing_db.execute(
            """
            INSERT OR IGNORE INTO addon_catalog (
                code, name_vi, name_en, resource_type, quantity,
                price_vnd, duration_days, is_active, sort_order, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            [*a, now],
        )


async def seed_system_defaults(system_db: DatabaseClient, settings: Settings) -> None:
    now = utc_now_iso()
    defaults = [
        ("free_plan_enabled", "true" if settings.free_plan_enabled else "false"),
        ("free_min_system_storage_mb", "256"),
        ("maintenance_mode", "false"),
        ("maintenance_message", "Hệ thống đang bảo trì định kỳ. Vui lòng quay lại sau ít phút."),
        ("backup_retention_hours", str(settings.backup_retention_hours)),
    ]
    for k, v in defaults:
        await system_db.execute(
            """
            INSERT OR IGNORE INTO system_config (key, value, is_secret, updated_at)
            VALUES (?, ?, 0, ?)
            """,
            [k, v, now],
        )

    # Seed the 7 initial Customer Turso Sources (completing 3 Mgmt + 7 Customer = 10 Turso sources)
    # In local/test mode, sources initialize as LOCAL_SQLITE & ACTIVE so every workflow works out of the box.
    # In production, they initialize as TURSO_CLOUD & OFFLINE until the Admin supplies verified encrypted tokens
    # via the Admin Panel (zero hardcoded tokens, zero provider-limit circumvention).
    is_local_mode = not settings.is_production
    mode = "LOCAL_SQLITE" if is_local_mode else "TURSO_CLOUD"
    init_status = "ACTIVE" if is_local_mode else "OFFLINE"
    init_conn = "HEALTHY" if is_local_mode else "UNKNOWN"
    init_commercial = 1 if is_local_mode else 0

    for idx in range(1, 8):
        code = f"turso-pool-{idx:02d}"
        sid = f"src_{idx:02d}"
        await system_db.execute(
            """
            INSERT OR IGNORE INTO turso_sources (
                id, code, name, org_slug, group_name, api_base_url,
                provider_mode, commercial_verified, can_create_databases,
                total_storage_mb, used_storage_mb, committed_storage_mb,
                max_databases, database_count,
                rows_read_capacity, rows_read_used,
                rows_written_capacity, rows_written_used,
                connection_status, status, provisioning_enabled,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'default', 'https://api.turso.tech',
                      ?, ?, 1,
                      9216, 0, 0,
                      100, 0,
                      1000000000, 0,
                      25000000, 0,
                      ?, ?, 1,
                      ?, ?)
            """,
            [
                sid,
                code,
                f"Customer Cluster Pool {idx:02d}",
                f"datarin-pool-{idx:02d}",
                mode,
                init_commercial,
                init_conn,
                init_status,
                now,
                now,
            ],
        )


async def seed_bootstrap_owner(auth_db: DatabaseClient, billing_db: DatabaseClient, settings: Settings) -> None:
    if not settings.bootstrap_owner_email or not settings.bootstrap_owner_password:
        return
    existing = await auth_db.execute("SELECT id FROM users WHERE role = 'OWNER' LIMIT 1")
    if existing.rows:
        return
    now = utc_now_iso()
    uid = generate_short_id("usr")
    pw_hash = hash_password(settings.bootstrap_owner_password)
    await auth_db.execute(
        """
        INSERT INTO users (
            id, email, username, password_hash, role, status, email_verified,
            created_at, updated_at
        ) VALUES (?, ?, 'owner', ?, 'OWNER', 'ACTIVE', 1, ?, ?)
        """,
        [uid, settings.bootstrap_owner_email.lower(), pw_hash, now, now],
    )
    await billing_db.execute(
        """
        INSERT OR IGNORE INTO wallets (user_id, balance_vnd, total_deposited_vnd, total_spent_vnd, updated_at)
        VALUES (?, 0, 0, 0, ?)
        """,
        [uid, now],
    )
    logger.info("Bootstrapped initial OWNER account.")


async def run_all_migrations(db_manager: DatabaseManager, settings: Settings) -> None:
    await _apply_migrations(db_manager.auth_db, "auth")
    await _apply_migrations(db_manager.billing_db, "billing")
    await _apply_migrations(db_manager.system_db, "system")
    await seed_plans_and_addons(db_manager.billing_db, settings)
    await seed_system_defaults(db_manager.system_db, settings)
    await seed_bootstrap_owner(db_manager.auth_db, db_manager.billing_db, settings)
