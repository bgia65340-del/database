"""Database Management, Studio, SQL Editor, Import/Export, and Backup/Restore routes."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel

from app.container import AppContainer
from app.errors import DatarinError, ErrorCode
from app.routers.deps import AuthContext, get_container, require_auth, require_not_maintenance

router = APIRouter(prefix="/api/v1/databases", tags=["databases"])


class CreateDBBody(BaseModel):
    name: str


class RenameDBBody(BaseModel):
    name: str


class DeleteDBBody(BaseModel):
    confirm_name: str


class CloneDBBody(BaseModel):
    new_name: str


class ToggleHistoryBody(BaseModel):
    enabled: bool


class CreateTableBody(BaseModel):
    table_name: str
    columns: List[Dict[str, Any]]


class AlterTableBody(BaseModel):
    action: str
    column_name: Optional[str] = None
    column_type: Optional[str] = None
    default: Optional[Any] = None
    new_table_name: Optional[str] = None
    old_column_name: Optional[str] = None
    new_column_name: Optional[str] = None


class RowPayloadBody(BaseModel):
    values: Dict[str, Any]


class StudioSQLBody(BaseModel):
    sql: str
    params: Optional[List[Any]] = None


class RestoreBackupBody(BaseModel):
    backup_id: str
    restore_code: Optional[str] = None
    target_db_id: Optional[str] = None
    confirm_overwrite: bool = False
    new_db_name: Optional[str] = None


@router.get("")
async def list_databases(
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    return {"ok": True, "databases": await container.databases.list_databases(ctx.user["id"])}


@router.post("")
async def create_database(
    body: CreateDBBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    db = await container.databases.create_database(ctx.user["id"], body.name)
    return {"ok": True, "database": db}


@router.get("/{db_id}")
async def get_database(
    db_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    return {"ok": True, "database": await container.databases.get_database(ctx.user["id"], db_id)}


@router.patch("/{db_id}/rename")
async def rename_database(
    db_id: str,
    body: RenameDBBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    db = await container.databases.rename_database(ctx.user["id"], db_id, body.name)
    return {"ok": True, "database": db}


@router.patch("/{db_id}/query-history")
async def toggle_query_history(
    db_id: str,
    body: ToggleHistoryBody,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    db = await container.databases.toggle_query_history(ctx.user["id"], db_id, body.enabled)
    return {"ok": True, "database": db}


@router.get("/{db_id}/query-history")
async def list_query_history(
    db_id: str,
    limit: int = Query(50, ge=1, le=100),
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    items = await container.databases.list_query_history(ctx.user["id"], db_id, limit=limit)
    return {"ok": True, "history": items}


@router.post("/{db_id}/delete")
async def delete_database(
    db_id: str,
    body: DeleteDBBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    await container.databases.delete_database(ctx.user["id"], db_id, body.confirm_name)
    return {"ok": True, "deleted": True}


@router.post("/{db_id}/clone")
async def clone_database(
    db_id: str,
    body: CloneDBBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    db = await container.databases.clone_database(ctx.user["id"], db_id, body.new_name)
    return {"ok": True, "database": db}


@router.get("/{db_id}/tables")
async def list_tables(
    db_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    tables = await container.databases.list_tables(ctx.user["id"], db_id)
    return {"ok": True, "tables": tables}


@router.post("/{db_id}/tables")
async def create_table(
    db_id: str,
    body: CreateTableBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.databases.create_table(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=body.table_name,
        columns=body.columns,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.post("/{db_id}/tables/{table_name}/alter")
async def alter_table(
    db_id: str,
    table_name: str,
    body: AlterTableBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.databases.alter_table(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=table_name,
        action=body.action,
        params=body.model_dump(),
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.get("/{db_id}/tables/{table_name}/rows")
async def browse_rows(
    db_id: str,
    table_name: str,
    search: str = "",
    sort_by: Optional[str] = None,
    sort_dir: str = "ASC",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    data = await container.databases.browse_rows(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=table_name,
        search=search,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )
    return {"ok": True, **data}


@router.post("/{db_id}/tables/{table_name}/rows")
async def insert_row(
    db_id: str,
    table_name: str,
    body: RowPayloadBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.databases.insert_row(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=table_name,
        values=body.values,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.patch("/{db_id}/tables/{table_name}/rows/{rowid}")
async def update_row(
    db_id: str,
    table_name: str,
    rowid: int,
    body: RowPayloadBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.databases.update_row(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=table_name,
        rowid=rowid,
        values=body.values,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.delete("/{db_id}/tables/{table_name}/rows/{rowid}")
async def delete_row(
    db_id: str,
    table_name: str,
    rowid: int,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.databases.delete_row(
        user_id=ctx.user["id"],
        db_id=db_id,
        table_name=table_name,
        rowid=rowid,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.post("/{db_id}/sql")
async def execute_studio_sql(
    db_id: str,
    body: StudioSQLBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.gateway.execute_for_dashboard_user(
        db_id=db_id,
        user_id=ctx.user["id"],
        statements=[(body.sql, body.params)],
        transactional=False,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
        record_history=True,
    )


@router.get("/{db_id}/export")
async def export_database(
    db_id: str,
    fmt: str = Query("sql", pattern="^(sqlite|sql|json|csv)$"),
    table_name: Optional[str] = None,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    db_meta = await container.databases.get_database(ctx.user["id"], db_id)
    safe_name = db_meta["name"]

    if fmt == "sqlite":
        tmp_path = await container.databases.export_to_sqlite_tempfile(ctx.user["id"], db_id)

        def _stream_and_cleanup():
            try:
                with tmp_path.open("rb") as fh:
                    while True:
                        chunk = fh.read(64 * 1024)
                        if not chunk:
                            break
                        yield chunk
            finally:
                for suf in ("", "-wal", "-shm", "-journal"):
                    Path(f"{tmp_path}{suf}").unlink(missing_ok=True)

        return StreamingResponse(
            _stream_and_cleanup(),
            media_type="application/vnd.sqlite3",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}.sqlite"'},
        )

    if fmt == "sql":
        sql_text = await container.databases.export_as_sql_text(ctx.user["id"], db_id)
        return PlainTextResponse(
            sql_text,
            media_type="application/sql; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}.sql"'},
        )

    if fmt == "csv":
        if not table_name:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Xuất CSV yêu cầu chọn tên bảng (table_name).", 400)
        csv_text = await container.databases.export_as_csv(ctx.user["id"], db_id, table_name)
        return PlainTextResponse(
            csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_{table_name}.csv"'},
        )

    payload = await container.databases.export_as_json(ctx.user["id"], db_id, table_name=table_name)
    fname = f"{safe_name}_{table_name}.json" if table_name else f"{safe_name}.json"
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/{db_id}/import")
async def import_database(
    db_id: str,
    fmt: str = Form(...),
    table_name: Optional[str] = Form(None),
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    max_bytes = container.settings.max_request_body_bytes
    chunks = []
    total = 0
    while True:
        chunk = await file.read(256 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise DatarinError(ErrorCode.FILE_TOO_LARGE, "Tệp import vượt giới hạn kích thước HTTP (25 MB).", 413)
        chunks.append(chunk)
    raw = b"".join(chunks)
    return await container.databases.import_data(
        user_id=ctx.user["id"],
        db_id=db_id,
        fmt=fmt,
        raw_bytes=raw,
        table_name=table_name,
        client_ip=ctx.ip_address,
        request_id=ctx.request_id,
    )


@router.get("/{db_id}/backups")
async def list_db_backups(
    db_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    await container.databases.get_database(ctx.user["id"], db_id)
    items = await container.backup_engine.list_backups(ctx.user["id"], db_id=db_id)
    return {"ok": True, "backups": items}


@router.post("/{db_id}/backups")
async def create_manual_backup(
    db_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    return await container.backup_engine.create_backup(
        user_id=ctx.user["id"], db_id=db_id, trigger_type="MANUAL", lock_for_expiry=False
    )


@router.get("/{db_id}/backups/{backup_id}/download")
async def download_encrypted_backup(
    db_id: str,
    backup_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    """Stream encrypted backup directly from Telegram chunks (1..N) to user's device (zero Render disk storage)."""
    bkp, chunk_stream = await container.backup_engine.stream_encrypted_backup_to_user(
        ctx.user["id"], db_id, backup_id
    )
    return StreamingResponse(
        chunk_stream,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{bkp["db_name"]}_{backup_id}.drnbk"'},
    )


@router.get("/{db_id}/backups/{backup_id}/manifest")
async def download_backup_manifest(
    db_id: str,
    backup_id: str,
    ctx: AuthContext = Depends(require_auth),
    container: AppContainer = Depends(get_container),
):
    """Download the signed JSON Manifest file for independent storage."""
    bkp, raw_manifest = await container.backup_engine.download_manifest_for_user(
        ctx.user["id"], db_id, backup_id
    )
    return PlainTextResponse(
        raw_manifest.decode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{bkp["db_name"]}_{backup_id}.manifest.json"'},
    )


@router.post("/restore")
async def restore_from_backup(
    body: RestoreBackupBody,
    ctx: AuthContext = Depends(require_not_maintenance),
    container: AppContainer = Depends(get_container),
):
    return await container.restore_engine.restore_backup(
        user_id=ctx.user["id"],
        backup_id=body.backup_id,
        restore_code=body.restore_code,
        require_restore_code=bool(body.restore_code),
        target_db_id=body.target_db_id,
        confirm_overwrite=body.confirm_overwrite,
        new_db_name=body.new_db_name,
    )
