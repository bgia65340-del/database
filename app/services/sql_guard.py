"""Multi-layer SQL Security Analyzer & Classifier (Section XVI.4).

Not a naive regex filter: uses a proper SQLite lexical scanner that strips/handles
string literals, quoted identifiers, and comments accurately before inspecting
keywords, function calls, PRAGMAs, statement stacking, and recursive CTE bounds.
Paired with engine-level read-only tokens, timeouts, and row/byte caps.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List, Tuple

from app.errors import DatarinError, ErrorCode


class StatementKind(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    CLEANUP = "CLEANUP"
    TX_CONTROL = "TX_CONTROL"


@dataclass(frozen=True)
class AnalyzedSQL:
    sql: str
    kind: StatementKind
    first_keyword: str
    is_recursive_cte: bool


# Explicitly allowlisted safe read-only schema/integrity PRAGMAs.
# database_list is intentionally excluded so internal file paths are never exposed.
SAFE_READ_PRAGMAS = {
    "TABLE_INFO",
    "TABLE_XINFO",
    "TABLE_LIST",
    "INDEX_LIST",
    "INDEX_INFO",
    "INDEX_XINFO",
    "FOREIGN_KEY_LIST",
    "FOREIGN_KEY_CHECK",
    "PAGE_COUNT",
    "PAGE_SIZE",
    "FREELIST_COUNT",
    "INTEGRITY_CHECK",
    "QUICK_CHECK",
}

FORBIDDEN_KEYWORDS = {
    "ATTACH",
    "DETACH",
}

FORBIDDEN_FUNCTIONS = {
    "LOAD_EXTENSION",
    "SQLITE_COMPILEOPTION_USED",
    "SQLITE_COMPILEOPTION_GET",
    "FTS3_TOKENIZER",
}

WRITE_KEYWORDS = {
    "INSERT",
    "UPDATE",
    "REPLACE",
    "CREATE",
    "ALTER",
    "REINDEX",
    "ANALYZE",
}

CLEANUP_KEYWORDS = {
    "DELETE",
    "DROP",
    "VACUUM",
}

TX_KEYWORDS = {
    "BEGIN",
    "COMMIT",
    "END",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
}


def _tokenize_sql(sql: str) -> List[Tuple[str, str]]:
    """Lex SQL into (token_type, token_value) pairs, ignoring comments cleanly.

    Token types: WORD, STRING, NUMBER, SYMBOL, SEMI
    """
    tokens: List[Tuple[str, str]] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        # Whitespace
        if ch.isspace():
            i += 1
            continue
        # -- Line comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # /* Block comment */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise DatarinError(
                    ErrorCode.SQL_SYNTAX_ERROR,
                    "Unterminated SQL block comment.",
                    status_code=400,
                )
            i = end + 2
            continue
        # Single-quoted string literal
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            if j >= n:
                raise DatarinError(
                    ErrorCode.SQL_SYNTAX_ERROR,
                    "Unterminated SQL string literal.",
                    status_code=400,
                )
            tokens.append(("STRING", sql[i : j + 1]))
            i = j + 1
            continue
        # Double-quoted or backtick identifier
        if ch in ('"', "`"):
            quote_char = ch
            j = i + 1
            while j < n:
                if sql[j] == quote_char:
                    if j + 1 < n and sql[j + 1] == quote_char:
                        j += 2
                        continue
                    break
                j += 1
            if j >= n:
                raise DatarinError(
                    ErrorCode.SQL_SYNTAX_ERROR,
                    "Unterminated SQL quoted identifier.",
                    status_code=400,
                )
            tokens.append(("IDENT", sql[i + 1 : j]))
            i = j + 1
            continue
        # Bracketed identifier [name]
        if ch == "[":
            end = sql.find("]", i + 1)
            if end == -1:
                raise DatarinError(
                    ErrorCode.SQL_SYNTAX_ERROR,
                    "Unterminated bracketed identifier.",
                    status_code=400,
                )
            tokens.append(("IDENT", sql[i + 1 : end]))
            i = end + 1
            continue
        # Semicolon
        if ch == ";":
            tokens.append(("SEMI", ";"))
            i += 1
            continue
        # Word / keyword / unquoted identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            tokens.append(("WORD", sql[i:j].upper()))
            i = j
            continue
        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (sql[j].isdigit() or sql[j] == "."):
                j += 1
            tokens.append(("NUMBER", sql[i:j]))
            i = j
            continue
        # Symbol
        tokens.append(("SYMBOL", ch))
        i += 1

    return tokens


def analyze_single_statement(
    sql: str,
    *,
    max_sql_bytes: int = 256 * 1024,
    max_recursive_limit: int = 5000,
    allow_tx_control: bool = False,
) -> AnalyzedSQL:
    if not sql or not sql.strip():
        raise DatarinError(ErrorCode.SQL_SYNTAX_ERROR, "Câu lệnh SQL không được để trống.", 400)
    if len(sql.encode("utf-8")) > max_sql_bytes:
        raise DatarinError(
            ErrorCode.SQL_BLOCKED,
            f"Câu lệnh SQL vượt quá giới hạn kích thước ({max_sql_bytes // 1024} KB).",
            status_code=413,
        )

    tokens = _tokenize_sql(sql)
    # Strip trailing semicolons only; forbid stacked statements in single-statement execute
    while tokens and tokens[-1][0] == "SEMI":
        tokens.pop()
    if not tokens:
        raise DatarinError(ErrorCode.SQL_SYNTAX_ERROR, "Câu lệnh SQL trống.", 400)

    if any(t[0] == "SEMI" for t in tokens):
        raise DatarinError(
            ErrorCode.SQL_BLOCKED,
            "Không cho phép ghép nhiều câu lệnh SQL trong một lần gọi execute. Hãy sử dụng endpoint /batch.",
            status_code=400,
        )

    words = [v for t, v in tokens if t == "WORD"]
    if not words:
        raise DatarinError(ErrorCode.SQL_SYNTAX_ERROR, "Câu lệnh SQL không hợp lệ.", 400)

    # 1. Block dangerous keywords anywhere in token stream
    for idx, (ttype, val) in enumerate(tokens):
        if ttype == "WORD":
            if val in FORBIDDEN_KEYWORDS:
                raise DatarinError(
                    ErrorCode.SQL_BLOCKED,
                    f"Lệnh SQL '{val}' bị chặn vì lý do bảo mật cách ly dữ liệu.",
                    status_code=403,
                )
            if val in FORBIDDEN_FUNCTIONS:
                raise DatarinError(
                    ErrorCode.SQL_BLOCKED,
                    f"Hàm hệ thống '{val}' bị chặn vì lý do bảo mật.",
                    status_code=403,
                )
            # Block VACUUM INTO (filesystem export escape)
            if val == "VACUUM" and idx + 1 < len(tokens) and tokens[idx + 1] == ("WORD", "INTO"):
                raise DatarinError(
                    ErrorCode.SQL_BLOCKED,
                    "Lệnh 'VACUUM INTO' bị chặn để bảo vệ hệ thống tệp.",
                    status_code=403,
                )

    first_kw = words[0]

    # 2. PRAGMA allowlist check
    if first_kw == "PRAGMA":
        # Must be `PRAGMA safe_name` or `PRAGMA safe_name(...)`, NEVER `PRAGMA x = y`
        has_equals = any(t == ("SYMBOL", "=") for t in tokens)
        if has_equals or len(words) < 2 or words[1] not in SAFE_READ_PRAGMAS:
            raise DatarinError(
                ErrorCode.SQL_BLOCKED,
                "Chỉ cho phép một số lệnh PRAGMA chỉ đọc an toàn (table_info, index_list, integrity_check, ...).",
                status_code=403,
            )
        return AnalyzedSQL(sql=sql.strip(), kind=StatementKind.READ, first_keyword="PRAGMA", is_recursive_cte=False)

    # 3. Recursive CTE DoS protection: require explicit bounded LIMIT
    is_recursive = False
    for idx in range(len(words) - 1):
        if words[idx] == "WITH" and words[idx + 1] == "RECURSIVE":
            is_recursive = True
            break

    if is_recursive:
        # Locate final LIMIT <number>
        limit_val = None
        for idx, (ttype, val) in enumerate(tokens):
            if ttype == "WORD" and val == "LIMIT" and idx + 1 < len(tokens):
                next_t, next_v = tokens[idx + 1]
                if next_t == "NUMBER" and next_v.isdigit():
                    limit_val = int(next_v)
        if limit_val is None or limit_val > max_recursive_limit:
            raise DatarinError(
                ErrorCode.SQL_BLOCKED,
                f"Truy vấn WITH RECURSIVE bắt buộc có giới hạn LIMIT <= {max_recursive_limit} để chống treo tài nguyên.",
                status_code=400,
            )

    # 4. Classify statement kind
    if first_kw in TX_KEYWORDS:
        if not allow_tx_control:
            raise DatarinError(
                ErrorCode.SQL_BLOCKED,
                "Không chạy lệnh transaction thủ công qua /execute. Hãy dùng /batch với transactional=true.",
                status_code=400,
            )
        return AnalyzedSQL(sql=sql.strip(), kind=StatementKind.TX_CONTROL, first_keyword=first_kw, is_recursive_cte=False)

    if first_kw == "WITH":
        # A CTE can lead into SELECT, INSERT, UPDATE, DELETE, REPLACE
        if any(w in ("INSERT", "UPDATE", "REPLACE") for w in words):
            kind = StatementKind.WRITE
        elif "DELETE" in words:
            kind = StatementKind.CLEANUP
        else:
            kind = StatementKind.READ
        return AnalyzedSQL(sql=sql.strip(), kind=kind, first_keyword="WITH", is_recursive_cte=is_recursive)

    if first_kw in ("SELECT", "VALUES", "EXPLAIN"):
        # EXPLAIN followed by forbidden statement is already checked above
        return AnalyzedSQL(sql=sql.strip(), kind=StatementKind.READ, first_keyword=first_kw, is_recursive_cte=is_recursive)

    if first_kw in CLEANUP_KEYWORDS:
        return AnalyzedSQL(sql=sql.strip(), kind=StatementKind.CLEANUP, first_keyword=first_kw, is_recursive_cte=is_recursive)

    if first_kw in WRITE_KEYWORDS:
        return AnalyzedSQL(sql=sql.strip(), kind=StatementKind.WRITE, first_keyword=first_kw, is_recursive_cte=is_recursive)

    raise DatarinError(
        ErrorCode.SQL_BLOCKED,
        f"Câu lệnh SQL bắt đầu bằng '{first_kw}' không được hỗ trợ.",
        status_code=400,
    )
