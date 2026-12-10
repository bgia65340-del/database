"""Unified async database client supporting:
1. Turso / libSQL over Hrana HTTP v2 Pipeline (`/v2/pipeline`) — returns official
   engine-level `rows_read`, `rows_written`, `affected_row_count`, `query_duration_ms`.
2. Local SQLite (`aiosqlite`) — used strictly in local dev/testing or when a local
   customer source is configured, with genuine read-only URI enforcement and
   explicit `metrics_source="sqlite_local_estimated"` transparency (never faking
   `rows_returned` as `rows_read`).
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

import aiosqlite
import httpx

from app.errors import DatarinError, ErrorCode

logger = logging.getLogger("datarin.db")


@dataclass
class QueryResult:
    columns: List[str] = field(default_factory=list)
    rows: List[List[Any]] = field(default_factory=list)
    rows_returned: int = 0
    rows_read: int = 0
    rows_written: int = 0
    affected_row_count: int = 0
    last_insert_rowid: Optional[int] = None
    duration_ms: float = 0.0
    metrics_source: str = "turso_hrana_v2"
    engine_metrics_exact: bool = True

    def to_dicts(self) -> List[Dict[str, Any]]:
        return [dict(zip(self.columns, row)) for row in self.rows]

    def first_dict(self) -> Optional[Dict[str, Any]]:
        if not self.rows:
            return None
        return dict(zip(self.columns, self.rows[0]))


class DatabaseClient:
    """Abstract async SQL client interface."""

    async def execute(
        self,
        sql: str,
        params: Optional[Sequence[Any]] = None,
        *,
        read_only: bool = False,
        timeout_s: float = 10.0,
        max_rows: int = 5000,
    ) -> QueryResult:
        raise NotImplementedError

    async def execute_batch(
        self,
        statements: Sequence[Tuple[str, Optional[Sequence[Any]]]],
        *,
        transactional: bool = True,
        read_only: bool = False,
        timeout_s: float = 15.0,
        max_rows: int = 5000,
    ) -> List[QueryResult]:
        raise NotImplementedError

    async def get_storage_bytes(self) -> int:
        res = await self.execute("PRAGMA page_count;", read_only=True)
        res2 = await self.execute("PRAGMA page_size;", read_only=True)
        page_count = int(res.rows[0][0]) if res.rows and res.rows[0][0] is not None else 0
        page_size = int(res2.rows[0][0]) if res2.rows and res2.rows[0][0] is not None else 4096
        return max(0, page_count * page_size)

    async def health_check(self) -> Tuple[bool, float, Optional[str]]:
        t0 = time.perf_counter()
        try:
            res = await self.execute("SELECT 1;", read_only=True, timeout_s=5.0)
            ok = bool(res.rows and res.rows[0][0] == 1)
            return ok, round((time.perf_counter() - t0) * 1000, 2), None
        except Exception as exc:
            return False, round((time.perf_counter() - t0) * 1000, 2), type(exc).__name__


def _normalize_turso_http_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if cleaned.startswith("libsql://"):
        return "https://" + cleaned[len("libsql://") :]
    if cleaned.startswith("wss://"):
        return "https://" + cleaned[len("wss://") :]
    if cleaned.startswith("ws://"):
        return "http://" + cleaned[len("ws://") :]
    if not cleaned.startswith(("http://", "https://")):
        return "https://" + cleaned
    return cleaned


def _encode_hrana_arg(val: Any) -> Dict[str, Any]:
    if val is None:
        return {"type": "null"}
    if isinstance(val, bool):
        return {"type": "integer", "value": "1" if val else "0"}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    if isinstance(val, float):
        return {"type": "float", "value": val}
    if isinstance(val, (bytes, bytearray)):
        return {"type": "blob", "base64": base64.b64encode(bytes(val)).decode("ascii")}
    return {"type": "text", "value": str(val)}


def _decode_hrana_value(cell: Dict[str, Any]) -> Any:
    ctype = cell.get("type")
    if ctype == "null":
        return None
    if ctype == "integer":
        return int(cell["value"])
    if ctype == "float":
        return float(cell["value"])
    if ctype == "blob":
        return base64.b64decode(cell.get("base64", ""))
    return cell.get("value")


class TursoHranaClient(DatabaseClient):
    """Official Turso / libSQL Hrana v2 HTTP pipeline client (`/v2/pipeline`)."""

    def __init__(
        self,
        url: str,
        auth_token: str,
        http_client: httpx.AsyncClient,
        *,
        ro_auth_token: Optional[str] = None,
    ) -> None:
        self.base_url = _normalize_turso_http_url(url)
        self.pipeline_url = f"{self.base_url}/v2/pipeline"
        self._auth_token = auth_token
        self._ro_auth_token = ro_auth_token or auth_token
        self._http = http_client

    def _headers(self, read_only: bool = False) -> Dict[str, str]:
        token = self._ro_auth_token if read_only else self._auth_token
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _build_stmt(self, sql: str, params: Optional[Sequence[Any]]) -> Dict[str, Any]:
        stmt: Dict[str, Any] = {"sql": sql}
        if params:
            stmt["args"] = [_encode_hrana_arg(p) for p in params]
        return stmt

    async def execute(
        self,
        sql: str,
        params: Optional[Sequence[Any]] = None,
        *,
        read_only: bool = False,
        timeout_s: float = 10.0,
        max_rows: int = 5000,
    ) -> QueryResult:
        results = await self.execute_batch(
            [(sql, params)],
            transactional=False,
            read_only=read_only,
            timeout_s=timeout_s,
            max_rows=max_rows,
        )
        return results[0]

    async def execute_batch(
        self,
        statements: Sequence[Tuple[str, Optional[Sequence[Any]]]],
        *,
        transactional: bool = True,
        read_only: bool = False,
        timeout_s: float = 15.0,
        max_rows: int = 5000,
    ) -> List[QueryResult]:
        if not statements:
            return []

        requests_payload: List[Dict[str, Any]] = []
        if transactional and len(statements) > 1:
            steps: List[Dict[str, Any]] = [{"stmt": {"sql": "BEGIN"}}]
            for sql, params in statements:
                steps.append(
                    {
                        "condition": {"type": "ok", "step": len(steps) - 1},
                        "stmt": self._build_stmt(sql, params),
                    }
                )
            steps.append(
                {
                    "condition": {"type": "ok", "step": len(steps) - 1},
                    "stmt": {"sql": "COMMIT"},
                }
            )
            steps.append(
                {
                    "condition": {"type": "not", "cond": {"type": "ok", "step": len(steps) - 1}},
                    "stmt": {"sql": "ROLLBACK"},
                }
            )
            requests_payload.append({"type": "batch", "batch": {"steps": steps}})
        else:
            for sql, params in statements:
                requests_payload.append(
                    {"type": "execute", "stmt": self._build_stmt(sql, params)}
                )
        requests_payload.append({"type": "close"})

        t0 = time.perf_counter()
        try:
            resp = await self._http.post(
                self.pipeline_url,
                headers=self._headers(read_only=read_only),
                json={"requests": requests_payload},
                timeout=timeout_s,
            )
        except httpx.TimeoutException as exc:
            raise DatarinError(
                ErrorCode.QUERY_TIMEOUT,
                "Database query timed out.",
                status_code=504,
            ) from exc
        except httpx.HTTPError as exc:
            logger.error("Turso upstream network error: %s", type(exc).__name__)
            raise DatarinError(
                ErrorCode.DATABASE_UNAVAILABLE,
                "Database engine is temporarily unreachable.",
                status_code=503,
            ) from exc

        if resp.status_code in (401, 403):
            logger.error("Turso upstream auth failure status=%s", resp.status_code)
            raise DatarinError(
                ErrorCode.DATABASE_UNAVAILABLE,
                "Database engine rejected credentials or permission.",
                status_code=503,
            )
        if resp.status_code >= 500:
            logger.error("Turso upstream 5xx status=%s", resp.status_code)
            raise DatarinError(
                ErrorCode.DATABASE_UNAVAILABLE,
                "Database engine is temporarily unavailable.",
                status_code=503,
            )
        if resp.status_code >= 400:
            raise DatarinError(
                ErrorCode.SQL_EXECUTION_ERROR,
                "Database statement failed validation on engine.",
                status_code=400,
            )

        data = resp.json()
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
        raw_results = data.get("results", [])

        parsed: List[QueryResult] = []
        if transactional and len(statements) > 1:
            batch_item = raw_results[0]
            if batch_item.get("type") == "error":
                raise DatarinError(
                    ErrorCode.SQL_EXECUTION_ERROR,
                    "Transactional batch execution failed.",
                    status_code=400,
                )
            batch_res = batch_item["response"]["result"]
            step_errors = batch_res.get("step_errors", [])
            for err in step_errors:
                if err is not None:
                    raise DatarinError(
                        ErrorCode.SQL_EXECUTION_ERROR,
                        self._sanitize_sql_error(err.get("message", "SQL error")),
                        status_code=400,
                    )
            step_results = batch_res.get("step_results", [])
            # Skip step 0 (BEGIN) and trailing COMMIT/ROLLBACK
            for sr in step_results[1 : 1 + len(statements)]:
                parsed.append(self._parse_exec_result(sr or {}, elapsed_ms, max_rows))
        else:
            for item in raw_results[: len(statements)]:
                if item.get("type") == "error":
                    msg = item.get("error", {}).get("message", "SQL error")
                    raise DatarinError(
                        ErrorCode.SQL_EXECUTION_ERROR,
                        self._sanitize_sql_error(msg),
                        status_code=400,
                    )
                exec_res = item.get("response", {}).get("result", {})
                parsed.append(self._parse_exec_result(exec_res, elapsed_ms, max_rows))

        return parsed

    @staticmethod
    def _sanitize_sql_error(raw_msg: str) -> str:
        """Return safe SQLite error context without leaking upstream Turso/host info."""
        cleaned = re.sub(r"https?://\S+", "[redacted]", raw_msg or "")
        cleaned = re.sub(r"libsql://\S+", "[redacted]", cleaned)
        cleaned = re.sub(r"turso\.io\S*", "[redacted]", cleaned, flags=re.IGNORECASE)
        return cleaned[:240] or "SQL statement failed."

    @staticmethod
    def _parse_exec_result(res: Dict[str, Any], fallback_ms: float, max_rows: int) -> QueryResult:
        cols = [c.get("name", f"col_{i}") for i, c in enumerate(res.get("cols", []))]
        raw_rows = res.get("rows", [])
        if len(raw_rows) > max_rows:
            raise DatarinError(
                ErrorCode.RESULT_TOO_LARGE,
                f"Query returned more than {max_rows} rows. Add a LIMIT clause.",
                status_code=413,
            )
        rows = [[_decode_hrana_value(cell) for cell in r] for r in raw_rows]
        last_id_raw = res.get("last_insert_rowid")
        last_id = int(last_id_raw) if last_id_raw is not None else None
        rows_read = int(res.get("rows_read", 0) or 0)
        rows_written = int(res.get("rows_written", 0) or 0)
        affected = int(res.get("affected_row_count", 0) or 0)
        duration = float(res.get("query_duration_ms") or fallback_ms)
        return QueryResult(
            columns=cols,
            rows=rows,
            rows_returned=len(rows),
            rows_read=rows_read,
            rows_written=rows_written,
            affected_row_count=affected,
            last_insert_rowid=last_id,
            duration_ms=round(duration, 3),
            metrics_source="turso_hrana_v2",
            engine_metrics_exact=True,
        )


_TABLE_REF_RE = re.compile(r"\b(?:FROM|JOIN)\s+[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?", re.IGNORECASE)


class LocalSQLiteClient(DatabaseClient):
    """Async isolated SQLite client for local dev/testing.

    Honest metering guarantee (Section VII):
    - `rows_written` uses exact SQLite `total_changes` delta.
    - `rows_read` is NEVER blindly copied from `rows_returned`; for table scans
      we inspect EXPLAIN QUERY PLAN / table row count to produce a conservative
      engine scan estimate, and always tag `metrics_source="sqlite_local_estimated"`
      with `engine_metrics_exact=False`.
    """

    _locks: Dict[str, asyncio.Lock] = {}

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        key = str(self.db_path)
        if key not in self._locks:
            self._locks[key] = asyncio.Lock()
        self._lock = self._locks[key]

    def _uri(self, read_only: bool) -> str:
        posix = self.db_path.as_posix()
        encoded = quote(posix, safe="/:")
        mode = "ro" if read_only else "rwc"
        return f"file:{encoded}?mode={mode}"

    async def _estimate_rows_read(
        self, conn: aiosqlite.Connection, sql: str, params: Sequence[Any], rows_returned: int
    ) -> int:
        stripped = sql.strip().lstrip("(").upper()
        if not (stripped.startswith("SELECT") or stripped.startswith("WITH") or stripped.startswith("EXPLAIN")):
            return 0
        # Inspect EXPLAIN QUERY PLAN to distinguish full SCAN vs indexed SEARCH
        try:
            cur = await conn.execute(f"EXPLAIN QUERY PLAN {sql}", params)
            plan_rows = await cur.fetchall()
            await cur.close()
            plan_text = " ".join(str(r[-1]) for r in plan_rows).upper()
        except Exception:
            plan_text = ""

        tables = _TABLE_REF_RE.findall(sql)
        if not tables:
            return max(1, rows_returned)

        scanned_est = 0
        for tbl in dict.fromkeys(tables):
            if f"SCAN {tbl.upper()}" in plan_text or "SCAN TABLE" in plan_text:
                try:
                    c = await conn.execute(f'SELECT COUNT(*) FROM "{tbl}"')
                    cnt_row = await c.fetchone()
                    await c.close()
                    scanned_est += int(cnt_row[0]) if cnt_row else 0
                except Exception:
                    scanned_est += rows_returned
            else:
                scanned_est += max(rows_returned, 1)
        return max(scanned_est, rows_returned, 1 if stripped.startswith("SELECT") else 0)

    async def execute(
        self,
        sql: str,
        params: Optional[Sequence[Any]] = None,
        *,
        read_only: bool = False,
        timeout_s: float = 10.0,
        max_rows: int = 5000,
    ) -> QueryResult:
        results = await self.execute_batch(
            [(sql, params)],
            transactional=False,
            read_only=read_only,
            timeout_s=timeout_s,
            max_rows=max_rows,
        )
        return results[0]

    async def execute_batch(
        self,
        statements: Sequence[Tuple[str, Optional[Sequence[Any]]]],
        *,
        transactional: bool = True,
        read_only: bool = False,
        timeout_s: float = 15.0,
        max_rows: int = 5000,
    ) -> List[QueryResult]:
        if not statements:
            return []

        async with self._lock:
            # Ensure file exists before opening in read-only URI mode
            if read_only and not self.db_path.exists():
                async with aiosqlite.connect(str(self.db_path)) as init_conn:
                    await init_conn.execute("PRAGMA journal_mode=WAL;")
                    await init_conn.commit()

            uri = self._uri(read_only)
            try:
                async with aiosqlite.connect(uri, uri=True, timeout=timeout_s) as conn:
                    if not read_only:
                        await conn.execute("PRAGMA foreign_keys = ON;")
                        await conn.execute("PRAGMA busy_timeout = 5000;")
                    else:
                        await conn.execute("PRAGMA query_only = ON;")

                    results: List[QueryResult] = []
                    if transactional and not read_only and len(statements) > 1:
                        await conn.execute("BEGIN IMMEDIATE")

                    try:
                        for sql, params in statements:
                            p = tuple(params) if params is not None else ()
                            changes_before = conn.total_changes
                            t0 = time.perf_counter()

                            async def _run_one(s: str, bind: tuple) -> Tuple[List[str], List[List[Any]], int, Optional[int]]:
                                cur = await conn.execute(s, bind)
                                cols = [d[0] for d in cur.description] if cur.description else []
                                fetched: List[List[Any]] = []
                                if cols:
                                    raw = await cur.fetchmany(max_rows + 1)
                                    if len(raw) > max_rows:
                                        await cur.close()
                                        raise DatarinError(
                                            ErrorCode.RESULT_TOO_LARGE,
                                            f"Query returned more than {max_rows} rows. Add a LIMIT clause.",
                                            status_code=413,
                                        )
                                    fetched = [list(r) for r in raw]
                                rc = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
                                lid = cur.lastrowid if not cols else None
                                await cur.close()
                                return cols, fetched, rc, lid

                            cols, rows, rowcount, last_id = await asyncio.wait_for(
                                _run_one(sql, p), timeout=timeout_s
                            )
                            elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
                            changes_delta = max(0, conn.total_changes - changes_before)
                            est_read = await self._estimate_rows_read(conn, sql, p, len(rows))

                            results.append(
                                QueryResult(
                                    columns=cols,
                                    rows=rows,
                                    rows_returned=len(rows),
                                    rows_read=est_read,
                                    rows_written=changes_delta,
                                    affected_row_count=rowcount if rowcount else changes_delta,
                                    last_insert_rowid=last_id,
                                    duration_ms=elapsed_ms,
                                    metrics_source="sqlite_local_estimated",
                                    engine_metrics_exact=False,
                                )
                            )

                        if not read_only:
                            await conn.commit()
                    except DatarinError:
                        if not read_only:
                            await conn.rollback()
                        raise
                    except asyncio.TimeoutError as exc:
                        if not read_only:
                            await conn.rollback()
                        raise DatarinError(
                            ErrorCode.QUERY_TIMEOUT,
                            "Database query exceeded execution timeout.",
                            status_code=504,
                        ) from exc
                    except sqlite3.OperationalError as exc:
                        if not read_only:
                            await conn.rollback()
                        msg = str(exc)
                        if "readonly" in msg.lower():
                            raise DatarinError(
                                ErrorCode.DATABASE_READ_ONLY,
                                "Database is currently in read-only mode.",
                                status_code=403,
                            ) from exc
                        raise DatarinError(
                            ErrorCode.SQL_EXECUTION_ERROR,
                            msg[:240],
                            status_code=400,
                        ) from exc
                    except sqlite3.Error as exc:
                        if not read_only:
                            await conn.rollback()
                        raise DatarinError(
                            ErrorCode.SQL_EXECUTION_ERROR,
                            str(exc)[:240],
                            status_code=400,
                        ) from exc

                    return results
            except DatarinError:
                raise
            except Exception as exc:
                logger.error("Local SQLite engine error: %s", type(exc).__name__)
                raise DatarinError(
                    ErrorCode.DATABASE_UNAVAILABLE,
                    "Database engine failed to open.",
                    status_code=503,
                ) from exc

    async def get_storage_bytes(self) -> int:
        if self.db_path.exists():
            return os.path.getsize(self.db_path)
        return 0
