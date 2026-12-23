"""Audit-bundle export command with checksum verification and SQLite snapshot."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wisp_cmmc.db import DEFAULT_DB_PATH, get_connection

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT_PATH = PROJECT_ROOT / "reports" / "wisp_ssp_draft.md"
DEFAULT_ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
DEFAULT_POLICIES_DIR = PROJECT_ROOT / "policies"
DEFAULT_DIST_DIR = PROJECT_ROOT / "dist"


@dataclass(frozen=True)
class VerifiedFile:
    """A verified file and its SHA-256 digest ready for bundling."""

    source_path: Path
    archive_path: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class ExportBundleResult:
    """Summary returned after creating and signing an audit bundle zip."""

    bundle_path: Path
    digest_path: Path
    bundle_sha256: str
    timestamp: str
    total_controls: int
    evidence_count: int
    bundled_files: tuple[VerifiedFile, ...]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_file_sha256(path: Path) -> str:
    """Compute the SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256_sidecar(sidecar_path: Path) -> tuple[str, str]:
    """Parse a sha256sum-style sidecar file into (expected_hex, target_filename)."""
    content = sidecar_path.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"Empty SHA-256 sidecar file: {sidecar_path}")
    first_line = content.splitlines()[0].strip()
    parts = first_line.split(None, 1)
    if len(parts) != 2:
        raise ValueError(f"Malformed SHA-256 sidecar line in {sidecar_path}: {first_line!r}")
    digest_hex, target_name = parts[0].lower(), parts[1].strip()
    if len(digest_hex) != 64 or any(ch not in "0123456789abcdef" for ch in digest_hex):
        raise ValueError(f"Invalid SHA-256 hex digest in {sidecar_path}: {digest_hex!r}")
    return digest_hex, Path(target_name).name


def verify_sidecar_pair(sidecar_path: Path) -> tuple[Path, str]:
    """Verify a .sha256 sidecar against its corresponding file."""
    if not sidecar_path.is_file():
        raise FileNotFoundError(f"SHA-256 sidecar not found: {sidecar_path}")

    expected_sha, target_name = parse_sha256_sidecar(sidecar_path)
    inferred_target_name = (
        sidecar_path.name[: -len(".sha256")]
        if sidecar_path.name.endswith(".sha256")
        else target_name
    )
    if target_name != inferred_target_name:
        raise ValueError(
            f"Sidecar target mismatch in {sidecar_path}: "
            f"listed {target_name!r}, expected {inferred_target_name!r}"
        )

    target_path = sidecar_path.parent / target_name
    if not target_path.is_file():
        raise FileNotFoundError(
            f"Target file missing for sidecar {sidecar_path}: {target_path}"
        )

    actual_sha = compute_file_sha256(target_path)
    if actual_sha != expected_sha:
        raise ValueError(
            f"SHA-256 checksum mismatch for {target_path}: "
            f"expected {expected_sha}, got {actual_sha}"
        )
    return target_path, actual_sha


def _resolve_evidence_path(raw_path: str, base_dir: Path) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return (base_dir / candidate).resolve()


def verify_artifacts_and_policies(
    conn: sqlite3.Connection,
    *,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    policies_dir: Path = DEFAULT_POLICIES_DIR,
    project_root: Path | None = None,
) -> tuple[list[VerifiedFile], list[VerifiedFile]]:
    """Verify all .sha256 sidecars in artifacts/ and linked files in policies/."""
    resolved_artifacts: list[VerifiedFile] = []
    if artifacts_dir.is_dir():
        sidecars = sorted(artifacts_dir.glob("*.sha256"))
        non_sidecars = sorted(
            p for p in artifacts_dir.iterdir() if p.is_file() and not p.name.endswith(".sha256")
        )
        sidecar_targets: set[Path] = set()
        for sidecar in sidecars:
            target_path, actual_sha = verify_sidecar_pair(sidecar)
            sidecar_targets.add(target_path.resolve())
            resolved_artifacts.append(
                VerifiedFile(
                    source_path=target_path,
                    archive_path=f"artifacts/{target_path.name}",
                    sha256=actual_sha,
                    size_bytes=target_path.stat().st_size,
                )
            )
            resolved_artifacts.append(
                VerifiedFile(
                    source_path=sidecar,
                    archive_path=f"artifacts/{sidecar.name}",
                    sha256=compute_file_sha256(sidecar),
                    size_bytes=sidecar.stat().st_size,
                )
            )

        for artifact_file in non_sidecars:
            if artifact_file.resolve() not in sidecar_targets:
                raise FileNotFoundError(
                    f"Missing .sha256 sidecar for artifact file: {artifact_file}"
                )

    base_root = project_root.resolve() if project_root is not None else policies_dir.resolve().parent
    resolved_policies_dir = policies_dir.resolve()
    linked_rows = conn.execute(
        "SELECT DISTINCT file_path, sha256 FROM evidence_artifacts ORDER BY file_path ASC;"
    ).fetchall()

    verified_policies_map: dict[Path, VerifiedFile] = {}
    for row in linked_rows:
        raw_file = str(row["file_path"])
        db_sha = str(row["sha256"]).lower()
        resolved_file = _resolve_evidence_path(raw_file, base_root)

        is_in_policies = (
            resolved_file.parent == resolved_policies_dir
            or resolved_policies_dir in resolved_file.parents
        )
        if not is_in_policies:
            continue

        if not resolved_file.is_file():
            raise FileNotFoundError(
                f"Linked policy evidence file missing: {resolved_file}"
            )

        actual_sha = compute_file_sha256(resolved_file)
        if actual_sha != db_sha:
            raise ValueError(
                f"SHA-256 mismatch between database and policy file {resolved_file}: "
                f"DB has {db_sha}, file has {actual_sha}"
            )

        sidecar = Path(f"{resolved_file}.sha256")
        if not sidecar.exists():
            # The file already matched its recorded database SHA-256, so a missing
            # sidecar can be regenerated safely instead of failing the export.
            sidecar.write_text(f"{actual_sha}  {resolved_file.name}\n", encoding="utf-8")
        verify_sidecar_pair(sidecar)

        rel_policy = resolved_file.relative_to(resolved_policies_dir)
        verified_policies_map[resolved_file] = VerifiedFile(
            source_path=resolved_file,
            archive_path=f"policies/{rel_policy.as_posix()}",
            sha256=actual_sha,
            size_bytes=resolved_file.stat().st_size,
        )
        verified_policies_map[sidecar] = VerifiedFile(
            source_path=sidecar,
            archive_path=f"policies/{rel_policy.as_posix()}.sha256",
            sha256=compute_file_sha256(sidecar),
            size_bytes=sidecar.stat().st_size,
        )

    # Also verify any standalone .sha256 sidecar files present in policies/
    if policies_dir.is_dir():
        for sidecar in sorted(policies_dir.glob("*.sha256")):
            target_path, actual_sha = verify_sidecar_pair(sidecar)
            resolved_target = target_path.resolve()
            if resolved_target not in verified_policies_map:
                verified_policies_map[resolved_target] = VerifiedFile(
                    source_path=target_path,
                    archive_path=f"policies/{target_path.name}",
                    sha256=actual_sha,
                    size_bytes=target_path.stat().st_size,
                )
            resolved_sidecar = sidecar.resolve()
            if resolved_sidecar not in verified_policies_map:
                verified_policies_map[resolved_sidecar] = VerifiedFile(
                    source_path=sidecar,
                    archive_path=f"policies/{sidecar.name}",
                    sha256=compute_file_sha256(sidecar),
                    size_bytes=sidecar.stat().st_size,
                )

    verified_policies = sorted(verified_policies_map.values(), key=lambda f: f.archive_path)
    return resolved_artifacts, verified_policies


def create_sqlite_snapshot(source_db_path: Path, snapshot_path: Path) -> None:
    """Create a consistent point-in-time SQLite snapshot using sqlite3.Connection.backup."""
    if not source_db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {source_db_path}")

    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    src_conn = get_connection(source_db_path)
    try:
        dest_conn = sqlite3.connect(str(snapshot_path))
        try:
            src_conn.backup(dest_conn)
            dest_conn.commit()
        finally:
            dest_conn.close()
    finally:
        src_conn.close()


def export_audit_bundle(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    report_path: Path = DEFAULT_REPORT_PATH,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    policies_dir: Path = DEFAULT_POLICIES_DIR,
    output_dir: Path = DEFAULT_DIST_DIR,
    timestamp: str | None = None,
    project_root: Path | None = None,
) -> ExportBundleResult:
    """Verify evidence checksums, snapshot SQLite, and build a signed audit zip bundle."""
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    if not report_path.is_file():
        raise FileNotFoundError(f"Compliance report not found: {report_path}")

    ts = timestamp or _utc_now_iso()
    compact_ts = ts.replace("-", "").replace(":", "")

    conn = get_connection(db_path)
    try:
        verified_artifacts, verified_policies = verify_artifacts_and_policies(
            conn,
            artifacts_dir=artifacts_dir,
            policies_dir=policies_dir,
            project_root=project_root,
        )
        total_controls = int(conn.execute("SELECT COUNT(*) FROM controls;").fetchone()[0])
        evidence_count = int(conn.execute("SELECT COUNT(*) FROM evidence_artifacts;").fetchone()[0])
        open_poam_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM poam_items WHERE status IN ('open', 'in_progress');"
            ).fetchone()[0]
        )
    finally:
        conn.close()

    report_file = VerifiedFile(
        source_path=report_path,
        archive_path=f"reports/{report_path.name}",
        sha256=compute_file_sha256(report_path),
        size_bytes=report_path.stat().st_size,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_name = f"wisp_cmmc_audit_bundle_{compact_ts}.zip"
    bundle_path = output_dir / bundle_name
    digest_path = Path(f"{bundle_path}.sha256")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        snapshot_path = tmp_path / "wisp_cmmc.db"
        create_sqlite_snapshot(db_path, snapshot_path)

        snapshot_file = VerifiedFile(
            source_path=snapshot_path,
            archive_path="data/wisp_cmmc.db",
            sha256=compute_file_sha256(snapshot_path),
            size_bytes=snapshot_path.stat().st_size,
        )

        bundled_files = tuple(
            sorted(
                [report_file, snapshot_file, *verified_artifacts, *verified_policies],
                key=lambda item: item.archive_path,
            )
        )

        manifest: dict[str, Any] = {
            "schema_version": "1.0",
            "bundle_name": bundle_name,
            "generated_at": ts,
            "total_controls": total_controls,
            "evidence_count": evidence_count,
            "open_poam_count": open_poam_count,
            "bundled_file_count": len(bundled_files),
            "files": [
                {
                    "path": item.archive_path,
                    "sha256": item.sha256,
                    "size_bytes": item.size_bytes,
                }
                for item in bundled_files
            ],
        }
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )

        with zipfile.ZipFile(bundle_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in bundled_files:
                zf.write(item.source_path, arcname=item.archive_path)
            zf.write(manifest_path, arcname="manifest.json")

    bundle_sha256 = compute_file_sha256(bundle_path)
    digest_path.write_text(
        f"{bundle_sha256}  {bundle_path.name}\n",
        encoding="utf-8",
    )

    return ExportBundleResult(
        bundle_path=bundle_path,
        digest_path=digest_path,
        bundle_sha256=bundle_sha256,
        timestamp=ts,
        total_controls=total_controls,
        evidence_count=evidence_count,
        bundled_files=bundled_files,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the audit-bundle exporter."""
    parser = argparse.ArgumentParser(
        description="Verify evidence checksums, snapshot SQLite, and export an audit zip bundle."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=f"Path to WISP/SSP report Markdown file (default: {DEFAULT_REPORT_PATH})",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=DEFAULT_ARTIFACTS_DIR,
        help=f"Directory containing collector artifacts and .sha256 sidecars (default: {DEFAULT_ARTIFACTS_DIR})",
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default=DEFAULT_POLICIES_DIR,
        help=f"Directory containing linked policy files and .sha256 sidecars (default: {DEFAULT_POLICIES_DIR})",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_DIST_DIR,
        help=f"Directory where the zip bundle and .sha256 sidecar are written (default: {DEFAULT_DIST_DIR})",
    )
    parser.add_argument(
        "--timestamp",
        type=str,
        default=None,
        help="Optional ISO-8601 UTC timestamp override (e.g., 2026-12-18T01:40:00Z).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for exporting a verified compliance audit bundle."""
    args = parse_args(argv)
    try:
        result = export_audit_bundle(
            db_path=args.db,
            report_path=args.report,
            artifacts_dir=args.artifacts_dir,
            policies_dir=args.policies_dir,
            output_dir=args.output_dir,
            timestamp=args.timestamp,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1

    print(f"Audit bundle saved: {result.bundle_path}")
    print(f"Digest saved:       {result.digest_path}")
    print(f"Bundle SHA-256:     {result.bundle_sha256}")
    print(f"Controls / Evd:     {result.total_controls} controls, {result.evidence_count} evidence rows")
    print(f"Bundled files:      {len(result.bundled_files)} + manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
