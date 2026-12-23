"""Evidence ingestion command running local posture collection into SQLite."""

from __future__ import annotations

import argparse
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from collectors.local_posture import (
    DEFAULT_OUTPUT_DIR,
    CollectionResult,
    collect_local_posture,
    write_posture_artifact,
)
from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, init_db

UPSERT_EVIDENCE_SQL = """
INSERT INTO evidence_artifacts (
    artifact_id,
    control_id,
    asset_id,
    collector_name,
    artifact_type,
    file_path,
    timestamp,
    sha256,
    summary,
    metadata_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(artifact_id) DO UPDATE SET
    control_id = excluded.control_id,
    asset_id = excluded.asset_id,
    collector_name = excluded.collector_name,
    artifact_type = excluded.artifact_type,
    file_path = excluded.file_path,
    timestamp = excluded.timestamp,
    sha256 = excluded.sha256,
    summary = excluded.summary,
    metadata_json = excluded.metadata_json;
"""


@dataclass(frozen=True)
class IngestionResult:
    """Summary of an ingested evidence artifact and its SQLite linkage."""

    artifact_path: Path
    digest_path: Path
    timestamp: str
    payload_sha256: str
    file_sha256: str
    linked_controls: tuple[str, ...]
    records_written: int


def write_sha256_sidecar(artifact_path: Path, file_sha256: str) -> Path:
    """Write a standard sha256sum sidecar file next to the JSON artifact."""
    digest_path = Path(f"{artifact_path}.sha256")
    digest_path.write_text(
        f"{file_sha256}  {artifact_path.name}\n",
        encoding="utf-8",
    )
    return digest_path


class UnknownControlError(ValueError):
    """Raised when one or more requested control IDs do not exist in the controls table."""


def validate_control_codes(conn: sqlite3.Connection, control_codes: Sequence[str]) -> list[str]:
    """Return normalized control codes, raising UnknownControlError for unknown IDs."""
    unique_codes = list(dict.fromkeys(code.strip() for code in control_codes if code.strip()))
    if not unique_codes:
        raise ValueError("At least one control ID must be specified.")
    placeholders = ", ".join("?" for _ in unique_codes)
    known = {
        str(row["control_id"])
        for row in conn.execute(
            f"SELECT control_id FROM controls WHERE control_id IN ({placeholders});",
            unique_codes,
        ).fetchall()
    }
    unknown = [code for code in unique_codes if code not in known]
    if unknown:
        raise UnknownControlError(
            "Unknown control ID(s): "
            + ", ".join(unknown)
            + ". No evidence was linked. Check the IDs against the seeded controls table."
        )
    return unique_codes


def _resolve_control_pks(
    conn: sqlite3.Connection,
    control_codes: Sequence[str],
) -> list[tuple[int, str]]:
    """Look up primary keys for the given control_id strings."""
    unique_codes = list(dict.fromkeys(code.strip() for code in control_codes if code.strip()))
    if not unique_codes:
        return []
    placeholders = ", ".join("?" for _ in unique_codes)
    rows = conn.execute(
        f"SELECT id, control_id FROM controls WHERE control_id IN ({placeholders}) ORDER BY control_id;",
        unique_codes,
    ).fetchall()
    return [(int(row["id"]), str(row["control_id"])) for row in rows]


def _resolve_asset_pk(conn: sqlite3.Connection, asset_id: str | None) -> int | None:
    """Resolve optional asset_id string to its assets primary key."""
    if not asset_id:
        return None
    row = conn.execute(
        "SELECT id FROM assets WHERE asset_id = ?;",
        (asset_id,),
    ).fetchone()
    if row is None:
        raise ValueError(f"Asset '{asset_id}' not found in assets table.")
    return int(row["id"])


def record_evidence_artifact(
    conn: sqlite3.Connection,
    collection: CollectionResult,
    digest_path: Path,
    control_ids: Sequence[str] | None = None,
    asset_id: str | None = None,
) -> IngestionResult:
    """Record a collected artifact in evidence_artifacts linked to relevant controls."""
    target_codes = (
        list(control_ids)
        if control_ids is not None
        else [str(c) for c in collection.artifact.get("control_mappings", [])]
    )
    matched_controls = _resolve_control_pks(conn, target_codes)
    if control_ids is not None:
        validate_control_codes(conn, control_ids)
    asset_pk = _resolve_asset_pk(conn, asset_id)

    hostname = (
        collection.artifact.get("payload", {})
        .get("system_identity", {})
        .get("hostname", "local-host")
    )
    artifact_stem = collection.artifact_path.stem
    metadata = json.dumps(
        {
            "payload_sha256": collection.payload_sha256,
            "digest_file": str(digest_path),
            "control_mappings": target_codes,
            "hostname": hostname,
        },
        sort_keys=True,
    )

    rows_to_insert: list[tuple[object, ...]] = []
    linked_codes: list[str] = []

    if matched_controls:
        for control_pk, control_code in matched_controls:
            linked_codes.append(control_code)
            rows_to_insert.append(
                (
                    f"{artifact_stem}:{control_code}",
                    control_pk,
                    asset_pk,
                    str(collection.artifact.get("collector", "local_posture")),
                    "json",
                    str(collection.artifact_path),
                    collection.timestamp,
                    collection.file_sha256,
                    f"Read-only local posture snapshot for {hostname} ({control_code})",
                    metadata,
                )
            )
    else:
        rows_to_insert.append(
            (
                artifact_stem,
                None,
                asset_pk,
                str(collection.artifact.get("collector", "local_posture")),
                "json",
                str(collection.artifact_path),
                collection.timestamp,
                collection.file_sha256,
                f"Read-only local posture snapshot for {hostname} (unlinked)",
                metadata,
            )
        )

    conn.executemany(UPSERT_EVIDENCE_SQL, rows_to_insert)
    conn.commit()

    return IngestionResult(
        artifact_path=collection.artifact_path,
        digest_path=digest_path,
        timestamp=collection.timestamp,
        payload_sha256=collection.payload_sha256,
        file_sha256=collection.file_sha256,
        linked_controls=tuple(linked_codes),
        records_written=len(rows_to_insert),
    )


def ingest_local_posture(
    db_path: str | Path = DEFAULT_DB_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
    control_ids: Sequence[str] | None = None,
    asset_id: str | None = None,
) -> IngestionResult:
    """Collect local posture, save JSON + SHA-256 files, and record in SQLite."""
    artifact = collect_local_posture()
    collection = write_posture_artifact(output_dir=output_dir, artifact=artifact)
    digest_path = write_sha256_sidecar(collection.artifact_path, collection.file_sha256)

    conn = init_db(db_path=db_path, schema_path=schema_path)
    try:
        return record_evidence_artifact(
            conn=conn,
            collection=collection,
            digest_path=digest_path,
            control_ids=control_ids,
            asset_id=asset_id,
        )
    finally:
        conn.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for evidence ingestion."""
    parser = argparse.ArgumentParser(
        description="Run read-only local posture collector and ingest evidence into SQLite."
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
        help=f"Path to SQLite schema file (default: {DEFAULT_SCHEMA_PATH})",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for saved JSON and SHA-256 artifacts (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--controls",
        type=str,
        default=None,
        help="Optional comma-separated control IDs to link instead of collector defaults.",
    )
    parser.add_argument(
        "--asset-id",
        type=str,
        default=None,
        help="Optional existing assets.asset_id to link to the evidence records.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for local posture evidence ingestion."""
    args = parse_args(argv)
    control_ids = (
        [c.strip() for c in args.controls.split(",") if c.strip()]
        if args.controls
        else None
    )
    if control_ids is not None:
        # Validate before collecting so a typo never produces stray artifacts or rows.
        conn = init_db(db_path=args.db, schema_path=args.schema)
        try:
            from wisp_cmmc.seed import seed_controls

            if conn.execute("SELECT COUNT(*) FROM controls;").fetchone()[0] == 0:
                seed_controls(conn)
            validate_control_codes(conn, control_ids)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 2
        finally:
            conn.close()
    try:
        result = ingest_local_posture(
            db_path=args.db,
            output_dir=args.output_dir,
            schema_path=args.schema,
            control_ids=control_ids,
            asset_id=args.asset_id,
        )
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2
    linked = ", ".join(result.linked_controls) if result.linked_controls else "none"
    print(f"Artifact saved:   {result.artifact_path}")
    print(f"Digest saved:     {result.digest_path}")
    print(f"File SHA-256:     {result.file_sha256}")
    print(f"Payload SHA-256:  {result.payload_sha256}")
    print(f"Linked controls:  {linked}")
    print(f"DB rows written:  {result.records_written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
