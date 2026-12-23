"""CLI and library helpers for managing POA&M items, control status, and manual evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, init_db

VALID_CONTROL_STATUSES = (
    "not_assessed",
    "implemented",
    "partially_implemented",
    "planned",
    "not_applicable",
)

VALID_POAM_STATUSES = (
    "open",
    "in_progress",
    "completed",
    "risk_accepted",
    "closed",
)

UPSERT_MANUAL_EVIDENCE_SQL = """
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
class PoamUpdateResult:
    """Result returned after updating a POA&M record."""

    poam_id: str
    status: str
    responsible_party: str | None
    milestones: str | None
    scheduled_completion_date: str | None
    updated_fields: tuple[str, ...]


@dataclass(frozen=True)
class ControlUpdateResult:
    """Result returned after updating a control record."""

    control_id: str
    status: str
    owner: str | None
    updated_fields: tuple[str, ...]


@dataclass(frozen=True)
class ManualEvidenceResult:
    """Result returned after linking a manual policy or attestation artifact."""

    file_path: Path
    sha256: str
    digest_path: Path | None
    timestamp: str
    artifact_type: str
    collector_name: str
    linked_controls: tuple[str, ...]
    records_written: int


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_iso_date(date_str: str) -> str:
    try:
        datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(
            f"Invalid target date '{date_str}'; expected YYYY-MM-DD format."
        ) from exc
    return date_str


def _validate_sha256_hex(sha256_hex: str) -> str:
    normalized = sha256_hex.strip().lower()
    if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
        raise ValueError(f"Invalid SHA-256 digest '{sha256_hex}'; expected 64 hex characters.")
    return normalized


def update_poam_item(
    conn: sqlite3.Connection,
    poam_id: str,
    *,
    owner: str | None = None,
    milestone: str | None = None,
    target_date: str | None = None,
    status: str | None = None,
) -> PoamUpdateResult:
    """Update owner, milestone, target_date, and/or status on an existing POA&M item."""
    updates: list[str] = []
    params: list[object] = []
    updated_fields: list[str] = []

    if owner is not None:
        updates.append("responsible_party = ?")
        params.append(owner.strip())
        updated_fields.append("owner")

    if milestone is not None:
        updates.append("milestones = ?")
        params.append(milestone.strip())
        updated_fields.append("milestone")

    if target_date is not None:
        validated_date = _validate_iso_date(target_date.strip())
        updates.append("scheduled_completion_date = ?")
        params.append(validated_date)
        updated_fields.append("target_date")

    if status is not None:
        normalized_status = status.strip()
        if normalized_status not in VALID_POAM_STATUSES:
            raise ValueError(
                f"Invalid POA&M status '{status}'. Valid values: {', '.join(VALID_POAM_STATUSES)}."
            )
        updates.append("status = ?")
        params.append(normalized_status)
        updated_fields.append("status")

    if not updates:
        raise ValueError(
            "At least one field (--owner, --milestone, --target-date, or --status) must be specified."
        )

    existing = conn.execute(
        "SELECT id FROM poam_items WHERE poam_id = ?;",
        (poam_id,),
    ).fetchone()
    if existing is None:
        raise ValueError(f"POA&M item '{poam_id}' not found in poam_items table.")

    updates.append("updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
    params.append(poam_id)
    sql = f"UPDATE poam_items SET {', '.join(updates)} WHERE poam_id = ?;"
    conn.execute(sql, params)
    conn.commit()

    row = conn.execute(
        """
        SELECT poam_id, status, responsible_party, milestones, scheduled_completion_date
        FROM poam_items
        WHERE poam_id = ?;
        """,
        (poam_id,),
    ).fetchone()
    return PoamUpdateResult(
        poam_id=str(row["poam_id"]),
        status=str(row["status"]),
        responsible_party=row["responsible_party"],
        milestones=row["milestones"],
        scheduled_completion_date=row["scheduled_completion_date"],
        updated_fields=tuple(updated_fields),
    )


def update_control_status(
    conn: sqlite3.Connection,
    control_id: str,
    *,
    status: str | None = None,
    owner: str | None = None,
) -> ControlUpdateResult:
    """Update status and/or owner on an existing control."""
    updates: list[str] = []
    params: list[object] = []
    updated_fields: list[str] = []

    if status is not None:
        normalized_status = status.strip()
        if normalized_status not in VALID_CONTROL_STATUSES:
            raise ValueError(
                f"Invalid control status '{status}'. Valid values: {', '.join(VALID_CONTROL_STATUSES)}."
            )
        updates.append("status = ?")
        params.append(normalized_status)
        updated_fields.append("status")

    if owner is not None:
        updates.append("owner = ?")
        params.append(owner.strip())
        updated_fields.append("owner")

    if not updates:
        raise ValueError("At least one field (--status or --owner) must be specified.")

    existing = conn.execute(
        "SELECT id FROM controls WHERE control_id = ?;",
        (control_id,),
    ).fetchone()
    if existing is None:
        raise ValueError(f"Control '{control_id}' not found in controls table.")

    updates.append("updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
    params.append(control_id)
    sql = f"UPDATE controls SET {', '.join(updates)} WHERE control_id = ?;"
    conn.execute(sql, params)
    conn.commit()

    row = conn.execute(
        "SELECT control_id, status, owner FROM controls WHERE control_id = ?;",
        (control_id,),
    ).fetchone()
    return ControlUpdateResult(
        control_id=str(row["control_id"]),
        status=str(row["status"]),
        owner=row["owner"],
        updated_fields=tuple(updated_fields),
    )


def link_manual_evidence(
    conn: sqlite3.Connection,
    file_path: str | Path,
    control_ids: Sequence[str],
    *,
    artifact_type: str = "policy",
    collector_name: str = "manual_attestation",
    asset_id: str | None = None,
    summary: str | None = None,
    expected_sha256: str | None = None,
    timestamp: str | None = None,
    artifact_id_prefix: str | None = None,
    write_sidecar: bool = True,
) -> ManualEvidenceResult:
    """Compute SHA-256 of a manual policy/attestation file and link it to controls.

    A ``<file>.sha256`` sidecar is written by default so the audit-bundle export can
    verify the linked file. Pass ``write_sidecar=False`` (CLI: ``--no-sidecar``) to skip.
    """
    resolved_file = Path(file_path)
    if not resolved_file.is_file():
        raise FileNotFoundError(f"Evidence file not found: {resolved_file}")

    unique_codes = list(dict.fromkeys(code.strip() for code in control_ids if code.strip()))
    if not unique_codes:
        raise ValueError("At least one control ID must be specified.")

    placeholders = ", ".join("?" for _ in unique_codes)
    matched_rows = conn.execute(
        f"SELECT id, control_id FROM controls WHERE control_id IN ({placeholders}) ORDER BY control_id;",
        unique_codes,
    ).fetchall()
    matched_map = {str(row["control_id"]): int(row["id"]) for row in matched_rows}
    missing_controls = [code for code in unique_codes if code not in matched_map]
    if missing_controls:
        raise ValueError(
            f"Control(s) not found in controls table: {', '.join(missing_controls)}."
        )

    asset_pk: int | None = None
    if asset_id:
        asset_row = conn.execute(
            "SELECT id FROM assets WHERE asset_id = ?;",
            (asset_id,),
        ).fetchone()
        if asset_row is None:
            raise ValueError(f"Asset '{asset_id}' not found in assets table.")
        asset_pk = int(asset_row["id"])

    file_sha256 = _compute_file_sha256(resolved_file)
    if expected_sha256 is not None:
        normalized_expected = _validate_sha256_hex(expected_sha256)
        if normalized_expected != file_sha256:
            raise ValueError(
                f"SHA-256 mismatch for {resolved_file}: expected {normalized_expected}, got {file_sha256}."
            )

    digest_path: Path | None = None
    if write_sidecar:
        digest_path = Path(f"{resolved_file}.sha256")
        digest_path.write_text(
            f"{file_sha256}  {resolved_file.name}\n",
            encoding="utf-8",
        )

    ts = timestamp or _utc_now_iso()
    clean_type = artifact_type.strip() or "policy"
    clean_collector = collector_name.strip() or "manual_attestation"
    id_prefix = artifact_id_prefix or f"manual:{file_sha256[:12]}:{resolved_file.stem}"

    metadata = json.dumps(
        {
            "manual_evidence": True,
            "file_name": resolved_file.name,
            "digest_file": str(digest_path) if digest_path is not None else None,
            "control_mappings": unique_codes,
        },
        sort_keys=True,
    )

    rows_to_insert: list[tuple[object, ...]] = []
    linked_codes: list[str] = []
    for code in sorted(matched_map):
        control_pk = matched_map[code]
        linked_codes.append(code)
        item_summary = summary or f"Manual {clean_type} artifact ({resolved_file.name}) for {code}"
        rows_to_insert.append(
            (
                f"{id_prefix}:{code}",
                control_pk,
                asset_pk,
                clean_collector,
                clean_type,
                str(resolved_file),
                ts,
                file_sha256,
                item_summary,
                metadata,
            )
        )

    conn.executemany(UPSERT_MANUAL_EVIDENCE_SQL, rows_to_insert)
    conn.commit()

    return ManualEvidenceResult(
        file_path=resolved_file,
        sha256=file_sha256,
        digest_path=digest_path,
        timestamp=ts,
        artifact_type=clean_type,
        collector_name=clean_collector,
        linked_controls=tuple(linked_codes),
        records_written=len(rows_to_insert),
    )


def _add_db_args(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    db_default: object = argparse.SUPPRESS if suppress_defaults else DEFAULT_DB_PATH
    schema_default: object = argparse.SUPPRESS if suppress_defaults else DEFAULT_SCHEMA_PATH
    parser.add_argument(
        "--db",
        type=Path,
        default=db_default,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=schema_default,
        help=f"Path to SQLite schema file (default: {DEFAULT_SCHEMA_PATH})",
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for POA&M, control status, and manual evidence management."""
    parser = argparse.ArgumentParser(
        description="Manage WISP/CMMC POA&M items, control statuses, and manual evidence artifacts."
    )
    _add_db_args(parser, suppress_defaults=False)
    subparsers = parser.add_subparsers(dest="command", required=True)

    poam_parser = subparsers.add_parser(
        "update-poam",
        help="Update owner, milestone, target date, and/or status of a POA&M item.",
    )
    _add_db_args(poam_parser, suppress_defaults=True)
    poam_parser.add_argument(
        "--poam-id",
        required=True,
        help="Unique POA&M identifier (e.g., POAM-2026-001).",
    )
    poam_parser.add_argument(
        "--owner",
        type=str,
        default=None,
        help="Responsible party / owner for remediation.",
    )
    poam_parser.add_argument(
        "--milestone",
        type=str,
        default=None,
        help="Updated milestone text.",
    )
    poam_parser.add_argument(
        "--target-date",
        type=str,
        default=None,
        help="Scheduled completion date in YYYY-MM-DD format.",
    )
    poam_parser.add_argument(
        "--status",
        choices=VALID_POAM_STATUSES,
        default=None,
        help="Updated POA&M status.",
    )

    ctrl_parser = subparsers.add_parser(
        "update-control",
        help="Update implementation status and/or owner of a control.",
    )
    _add_db_args(ctrl_parser, suppress_defaults=True)
    ctrl_parser.add_argument(
        "--control-id",
        required=True,
        help="Control identifier (e.g., WISP-01, AC.L1-3.1.1).",
    )
    ctrl_parser.add_argument(
        "--status",
        choices=VALID_CONTROL_STATUSES,
        default=None,
        help="Updated control implementation status.",
    )
    ctrl_parser.add_argument(
        "--owner",
        type=str,
        default=None,
        help="Updated control owner.",
    )

    evd_parser = subparsers.add_parser(
        "link-evidence",
        help="Compute SHA-256 and link a manual policy or attestation artifact to controls.",
    )
    _add_db_args(evd_parser, suppress_defaults=True)
    evd_parser.add_argument(
        "--controls",
        required=True,
        help="Comma-separated control IDs to link (e.g., WISP-01,WISP-02).",
    )
    evd_parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Path to the policy, procedure, or attestation artifact file.",
    )
    evd_parser.add_argument(
        "--artifact-type",
        type=str,
        default="policy",
        help="Artifact type label (e.g., policy, attestation, procedure; default: policy).",
    )
    evd_parser.add_argument(
        "--collector-name",
        type=str,
        default="manual_attestation",
        help="Collector/source label stored in evidence_artifacts (default: manual_attestation).",
    )
    evd_parser.add_argument(
        "--asset-id",
        type=str,
        default=None,
        help="Optional existing assets.asset_id to associate with the evidence.",
    )
    evd_parser.add_argument(
        "--summary",
        type=str,
        default=None,
        help="Optional summary description for the linked evidence rows.",
    )
    evd_parser.add_argument(
        "--sha256",
        type=str,
        default=None,
        help="Optional expected 64-hex SHA-256 checksum to verify against the file.",
    )
    evd_parser.add_argument(
        "--artifact-id",
        type=str,
        default=None,
        help="Optional custom artifact_id prefix (defaults to deterministic manual:<sha12>:<stem>).",
    )
    sidecar_group = evd_parser.add_mutually_exclusive_group()
    sidecar_group.add_argument(
        "--write-sidecar",
        dest="write_sidecar",
        action="store_true",
        default=True,
        help="Write a <file>.sha256 sidecar file alongside the evidence artifact (default).",
    )
    sidecar_group.add_argument(
        "--no-sidecar",
        dest="write_sidecar",
        action="store_false",
        help="Do not write a <file>.sha256 sidecar (export can generate a missing one).",
    )

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for POA&M, control status, and manual evidence management."""
    args = parse_args(argv)
    conn = init_db(db_path=args.db, schema_path=args.schema)
    try:
        if args.command == "update-poam":
            res = update_poam_item(
                conn,
                args.poam_id,
                owner=args.owner,
                milestone=args.milestone,
                target_date=args.target_date,
                status=args.status,
            )
            print(
                f"Updated POA&M {res.poam_id}: status={res.status}, "
                f"owner={res.responsible_party}, target_date={res.scheduled_completion_date}, "
                f"fields={','.join(res.updated_fields)}"
            )
            return 0

        if args.command == "update-control":
            res = update_control_status(
                conn,
                args.control_id,
                status=args.status,
                owner=args.owner,
            )
            print(
                f"Updated control {res.control_id}: status={res.status}, "
                f"owner={res.owner}, fields={','.join(res.updated_fields)}"
            )
            return 0

        if args.command == "link-evidence":
            control_ids = [c.strip() for c in args.controls.split(",") if c.strip()]
            res = link_manual_evidence(
                conn,
                file_path=args.file,
                control_ids=control_ids,
                artifact_type=args.artifact_type,
                collector_name=args.collector_name,
                asset_id=args.asset_id,
                summary=args.summary,
                expected_sha256=args.sha256,
                artifact_id_prefix=args.artifact_id,
                write_sidecar=args.write_sidecar,
            )
            print(f"Evidence linked:  {res.file_path}")
            print(f"File SHA-256:     {res.sha256}")
            if res.digest_path is not None:
                print(f"Digest saved:     {res.digest_path}")
            print(f"Linked controls:  {', '.join(res.linked_controls)}")
            print(f"DB rows written:  {res.records_written}")
            return 0

        raise ValueError(f"Unsupported command: {args.command}")
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}")
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
