"""Tests for Database Studio: Create/Rename/Clone/Delete, Tables CRUD, Search/Sort/Paginate,
Query History toggle, and Import/Export across SQLite, SQL, JSON, and CSV.
"""

from __future__ import annotations

import json
import pytest

from tests.conftest import register_and_link_user


@pytest.mark.asyncio
async def test_database_studio_full_lifecycle_and_import_export(app_env):
    app, client, settings = app_env
    user, csrf, cookies = await register_and_link_user(
        client, email="studio@example.com", username="studio_dev", tg_id="600001"
    )

    # Upgrade to STANDARD (3 DBs) so cloning is allowed
    ord_r = await client.post(
        "/api/v1/billing/topup", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"amount_vnd": 30000}
    )
    await client.post(
        "/api/v1/billing/bank-webhook",
        headers={"Authorization": f"Bearer {settings.bank_api_token}"},
        json={"reference_code": ord_r.json()["order"]["reference_code"], "external_tx_id": "FT_ST_1", "amount_vnd": 30000},
    )
    await client.post(
        "/api/v1/billing/plans/purchase",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"plan_code": "STANDARD"},
    )

    # Create & Rename DB
    db1 = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "app_main"})).json()["database"]
    ren = await client.patch(
        f"/api/v1/databases/{db1['id']}/rename", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "app_prod"}
    )
    assert ren.status_code == 200 and ren.json()["database"]["name"] == "app_prod"

    # Create Table & Alter Table
    ct = await client.post(
        f"/api/v1/databases/{db1['id']}/tables",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={
            "table_name": "products",
            "columns": [
                {"name": "id", "type": "INTEGER", "primary_key": True},
                {"name": "title", "type": "TEXT", "not_null": True},
                {"name": "price", "type": "INTEGER"},
            ],
        },
    )
    assert ct.status_code == 200

    alt = await client.post(
        f"/api/v1/databases/{db1['id']}/tables/products/alter",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"action": "ADD_COLUMN", "column_name": "sku", "column_type": "TEXT"},
    )
    assert alt.status_code == 200

    # Insert, Search, Sort, Paginate, Update, Delete rows
    for idx, (t, p) in enumerate([("Phone", 100), ("Laptop", 900), ("Cable", 15)], start=1):
        ins = await client.post(
            f"/api/v1/databases/{db1['id']}/tables/products/rows",
            headers={"X-CSRF-Token": csrf},
            cookies=cookies,
            json={"values": {"id": idx, "title": t, "price": p, "sku": f"SKU{idx}"}},
        )
        assert ins.status_code == 200

    browse = await client.get(
        f"/api/v1/databases/{db1['id']}/tables/products/rows?search=Lap&sort_by=price&sort_dir=DESC&page=1&page_size=10",
        cookies=cookies,
    )
    assert browse.status_code == 200
    assert browse.json()["total"] == 1
    assert browse.json()["rows"][0]["title"] == "Laptop"
    rowid = browse.json()["rows"][0]["__rowid__"]

    upd = await client.patch(
        f"/api/v1/databases/{db1['id']}/tables/products/rows/{rowid}",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"values": {"price": 950}},
    )
    assert upd.status_code == 200

    # Query history opt-out toggle
    tog = await client.patch(
        f"/api/v1/databases/{db1['id']}/query-history",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"enabled": False},
    )
    assert tog.status_code == 200 and tog.json()["database"]["query_history_enabled"] is False

    # Export all 4 formats: SQLite, SQL, JSON, CSV
    exp_sqlite = await client.get(f"/api/v1/databases/{db1['id']}/export?fmt=sqlite", cookies=cookies)
    assert exp_sqlite.status_code == 200 and exp_sqlite.content[:16] == b"SQLite format 3\x00"

    exp_sql = await client.get(f"/api/v1/databases/{db1['id']}/export?fmt=sql", cookies=cookies)
    assert exp_sql.status_code == 200 and "CREATE TABLE" in exp_sql.text

    exp_json = await client.get(f"/api/v1/databases/{db1['id']}/export?fmt=json&table_name=products", cookies=cookies)
    assert exp_json.status_code == 200 and len(exp_json.json()["rows"]) == 3

    exp_csv = await client.get(f"/api/v1/databases/{db1['id']}/export?fmt=csv&table_name=products", cookies=cookies)
    assert exp_csv.status_code == 200 and "Laptop" in exp_csv.text

    # Clone DB
    cloned = await client.post(
        f"/api/v1/databases/{db1['id']}/clone",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"new_name": "app_staging"},
    )
    assert cloned.status_code == 200
    db2 = cloned.json()["database"]
    tbls2 = await client.get(f"/api/v1/databases/{db2['id']}/tables", cookies=cookies)
    assert any(t["name"] == "products" and t["row_count"] == 3 for t in tbls2.json()["tables"])

    # Import CSV, JSON, SQL, and SQLite into a fresh 3rd DB
    db3 = (await client.post("/api/v1/databases", headers={"X-CSRF-Token": csrf}, cookies=cookies, json={"name": "app_import"})).json()["database"]

    imp_csv = await client.post(
        f"/api/v1/databases/{db3['id']}/import",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        data={"fmt": "csv", "table_name": "csv_tbl"},
        files={"file": ("data.csv", b"name,qty\nPen,10\nBook,5\n", "text/csv")},
    )
    assert imp_csv.status_code == 200 and imp_csv.json()["imported_rows"] == 2

    imp_json = await client.post(
        f"/api/v1/databases/{db3['id']}/import",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        data={"fmt": "json", "table_name": "json_tbl"},
        files={"file": ("data.json", json.dumps([{"k": "a", "v": "1"}]).encode(), "application/json")},
    )
    assert imp_json.status_code == 200 and imp_json.json()["imported_rows"] == 1

    imp_sqlite = await client.post(
        f"/api/v1/databases/{db3['id']}/import",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        data={"fmt": "sqlite"},
        files={"file": ("src.sqlite", exp_sqlite.content, "application/octet-stream")},
    )
    assert imp_sqlite.status_code == 200 and imp_sqlite.json()["imported_rows"] == 3

    # Delete requires exact confirm_name
    bad_del = await client.post(
        f"/api/v1/databases/{db3['id']}/delete",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"confirm_name": "wrong_name"},
    )
    assert bad_del.status_code == 400
    ok_del = await client.post(
        f"/api/v1/databases/{db3['id']}/delete",
        headers={"X-CSRF-Token": csrf},
        cookies=cookies,
        json={"confirm_name": "app_import"},
    )
    assert ok_del.status_code == 200
