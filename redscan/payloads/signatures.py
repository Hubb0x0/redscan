"""Regex signatures and payload sets shared by detection modules."""

from __future__ import annotations

import re

# --- SQL error signatures (DBMS-specific error strings) -----------------------
# Each tuple is (dbms, compiled regex).
_SQL_ERROR_PATTERNS: list[tuple[str, str]] = [
    ("MySQL", r"SQL syntax.*MySQL"),
    ("MySQL", r"Warning.*\bmysqli?_"),
    ("MySQL", r"MySqlException"),
    ("MySQL", r"valid MySQL result"),
    ("MySQL", r"check the manual that corresponds to your (MySQL|MariaDB) server version"),
    ("PostgreSQL", r"PostgreSQL.*ERROR"),
    ("PostgreSQL", r"\bpg_(query|exec)\(\)"),
    ("PostgreSQL", r"PG::SyntaxError"),
    ("PostgreSQL", r"unterminated quoted string at or near"),
    ("Microsoft SQL Server", r"Microsoft SQL (Server|Native Client)"),
    ("Microsoft SQL Server", r"ODBC SQL Server Driver"),
    ("Microsoft SQL Server", r"Unclosed quotation mark after the character string"),
    ("Microsoft SQL Server", r"System\.Data\.SqlClient\.SqlException"),
    ("Oracle", r"\bORA-\d{4,5}\b"),
    ("Oracle", r"Oracle error"),
    ("Oracle", r"quoted string not properly terminated"),
    ("SQLite", r"SQLite/JDBCDriver"),
    ("SQLite", r"SQLite\.Exception"),
    ("SQLite", r"sqlite3\.OperationalError"),
    ("SQLite", r"unrecognized token:"),
    ("Generic", r"SQLSTATE\[\d+\]"),
    ("Generic", r"Syntax error or access violation"),
    ("Generic", r"you have an error in your sql syntax"),
]

SQL_ERRORS: list[tuple[str, re.Pattern[str]]] = [
    (dbms, re.compile(pat, re.IGNORECASE)) for dbms, pat in _SQL_ERROR_PATTERNS
]


def match_sql_error(text: str) -> tuple[str, str] | None:
    """Return (dbms, matched_text) if a SQL error signature is present."""
    for dbms, pattern in SQL_ERRORS:
        m = pattern.search(text)
        if m:
            return dbms, m.group(0)
    return None


# --- LFI / path-traversal signatures ------------------------------------------
LFI_SIGNATURES: list[re.Pattern[str]] = [
    re.compile(r"root:.*:0:0:", re.IGNORECASE),  # /etc/passwd
    re.compile(r"\[(extensions|fonts|mci)\]", re.IGNORECASE),  # win.ini
    re.compile(r"for 16-bit app support", re.IGNORECASE),  # win.ini
    re.compile(r"daemon:.*:/usr/sbin", re.IGNORECASE),
]


def match_lfi(text: str) -> str | None:
    for pattern in LFI_SIGNATURES:
        m = pattern.search(text)
        if m:
            return m.group(0)
    return None
