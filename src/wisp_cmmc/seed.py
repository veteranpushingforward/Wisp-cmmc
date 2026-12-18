"""Idempotent seed script mapping WISP and NIST SP 800-171 / CMMC practices."""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path
from typing import Iterable

from wisp_cmmc.controls_catalog import CORE_CONTROLS, ControlDefinition
from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, init_db


UPSERT_CONTROL_SQL = """
INSERT INTO controls (
    control_id,
    framework,
    domain,
    nist_800_171_ref,
    cmmc_practice_id,
    wisp_section,
    title,
    description,
    cmmc_level,
    owner
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(control_id) DO UPDATE SET
    framework = excluded.framework,
    domain = excluded.domain,
    nist_800_171_ref = excluded.nist_800_171_ref,
    cmmc_practice_id = excluded.cmmc_practice_id,
    wisp_section = excluded.wisp_section,
    title = excluded.title,
    description = excluded.description,
    cmmc_level = excluded.cmmc_level,
    owner = excluded.owner,
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now');
"""


def seed_controls(
    conn: sqlite3.Connection,
    controls: Iterable[ControlDefinition] = CORE_CONTROLS,
) -> int:
    """Insert or update control definitions in the SQLite controls table."""
    rows = [
        (
            c.control_id,
            c.framework,
            c.domain,
            c.nist_800_171_ref,
            c.cmmc_practice_id,
            c.wisp_section,
            c.title,
            c.description,
            c.cmmc_level,
            c.owner,
        )
        for c in controls
    ]
    conn.executemany(UPSERT_CONTROL_SQL, rows)
    conn.commit()
    return len(rows)


def seed_database(
    db_path: str | Path = DEFAULT_DB_PATH,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
) -> int:
    """Initialize schema if needed and seed WISP / CMMC controls into the database."""
    conn = init_db(db_path=db_path, schema_path=schema_path)
    try:
        return seed_controls(conn)
    finally:
        conn.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the seed script."""
    parser = argparse.ArgumentParser(
        description="Initialize SQLite schema and seed WISP / NIST 800-171 / CMMC controls."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help=f"Path to schema SQL file (default: {DEFAULT_SCHEMA_PATH})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for seeding controls."""
    args = parse_args(argv)
    count = seed_database(db_path=args.db, schema_path=args.schema)
    print(f"Seeded {count} WISP/CMMC controls into {args.db}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
