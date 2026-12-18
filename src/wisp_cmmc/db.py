"""SQLite database helpers for WISP and CMMC compliance storage."""

from __future__ import annotations

import sqlite3
from pathlib import Path

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "init.sql"
DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "wisp_cmmc.db"


def get_connection(db_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled and Row factory set."""
    resolved = Path(db_path)
    if str(db_path) != ":memory:":
        resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(
    db_path: str | Path = DEFAULT_DB_PATH,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
) -> sqlite3.Connection:
    """Initialize the SQLite database using the provided schema file."""
    schema_sql = Path(schema_path).read_text(encoding="utf-8")
    conn = get_connection(db_path)
    conn.executescript(schema_sql)
    conn.commit()
    return conn
