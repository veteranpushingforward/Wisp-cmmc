"""Tests for verified audit-bundle export and checksum enforcement."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from collectors.access_and_audit import collect_and_register
from wisp_cmmc.db import get_connection
from wisp_cmmc.export import (
    compute_file_sha256,
    export_audit_bundle,
    main as export_main,
)
from wisp_cmmc.manage import link_manual_evidence
from wisp_cmmc.report import generate_wisp_ssp_report
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import seed_scope_database


class AuditBundleExportTests(unittest.TestCase):
    """Verify pre-export checksum validation, SQLite backup, manifest, and zip output."""

    def _setup_workspace(self, root: Path) -> dict[str, Path]:
        db_path = root / "data" / "wisp_cmmc.db"
        artifacts_dir = root / "artifacts"
        policies_dir = root / "policies"
        report_path = root / "reports" / "wisp_ssp_draft.md"
        dist_dir = root / "dist"
        policies_dir.mkdir(parents=True, exist_ok=True)

        seed_database(db_path=db_path)
        seed_scope_database(db_path=db_path)
        collect_and_register(db_path=db_path, output_dir=artifacts_dir)

        policy_file = policies_dir / "wisp_01_governance.md"
        policy_file.write_text("# WISP-01 Governance\nEffective 2026-12-17.\n", encoding="utf-8")
        conn = get_connection(db_path)
        try:
            link_manual_evidence(
                conn,
                file_path=policy_file,
                control_ids=("WISP-01",),
                artifact_type="policy",
                asset_id="AST-LOCAL-HOST",
                write_sidecar=True,
            )
        finally:
            conn.close()

        generate_wisp_ssp_report(db_path=db_path, output_path=report_path)
        return {
            "root": root,
            "db": db_path,
            "artifacts": artifacts_dir,
            "policies": policies_dir,
            "report": report_path,
            "dist": dist_dir,
            "policy_file": policy_file,
        }

    def test_export_audit_bundle_creates_verified_zip_manifest_and_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = self._setup_workspace(Path(tmpdir))

            result = export_audit_bundle(
                db_path=paths["db"],
                report_path=paths["report"],
                artifacts_dir=paths["artifacts"],
                policies_dir=paths["policies"],
                output_dir=paths["dist"],
                timestamp="2026-12-18T01:40:00Z",
                project_root=paths["root"],
            )

            self.assertEqual(
                result.bundle_path.name,
                "wisp_cmmc_audit_bundle_20261218T014000Z.zip",
            )
            self.assertTrue(result.bundle_path.is_file())
            self.assertTrue(result.digest_path.is_file())
            self.assertEqual(
                result.digest_path.read_text(encoding="utf-8"),
                f"{result.bundle_sha256}  {result.bundle_path.name}\n",
            )
            self.assertEqual(
                result.bundle_sha256,
                compute_file_sha256(result.bundle_path),
            )

            with zipfile.ZipFile(result.bundle_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("manifest.json", names)
                self.assertIn("reports/wisp_ssp_draft.md", names)
                self.assertIn("data/wisp_cmmc.db", names)
                self.assertIn("policies/wisp_01_governance.md", names)
                self.assertIn("policies/wisp_01_governance.md.sha256", names)

                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["generated_at"], "2026-12-18T01:40:00Z")
                self.assertEqual(manifest["total_controls"], result.total_controls)
                self.assertEqual(manifest["evidence_count"], result.evidence_count)
                self.assertEqual(len(manifest["files"]), len(result.bundled_files))

                for entry in manifest["files"]:
                    arc_bytes = zf.read(entry["path"])
                    self.assertEqual(
                        hashlib.sha256(arc_bytes).hexdigest(),
                        entry["sha256"],
                    )

                # Confirm bundled SQLite snapshot is readable and intact
                extract_db = Path(tmpdir) / "extracted.db"
                extract_db.write_bytes(zf.read("data/wisp_cmmc.db"))
                snap_conn = sqlite3.connect(extract_db)
                try:
                    c_count = snap_conn.execute("SELECT COUNT(*) FROM controls;").fetchone()[0]
                    e_count = snap_conn.execute("SELECT COUNT(*) FROM evidence_artifacts;").fetchone()[0]
                    self.assertEqual(c_count, result.total_controls)
                    self.assertEqual(e_count, result.evidence_count)
                finally:
                    snap_conn.close()

    def test_tampered_artifact_or_policy_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = self._setup_workspace(Path(tmpdir))
            artifact_json = next(paths["artifacts"].glob("access_and_audit_*.json"))
            artifact_json.write_text('{"tampered": true}\n', encoding="utf-8")

            with self.assertRaises(ValueError):
                export_audit_bundle(
                    db_path=paths["db"],
                    report_path=paths["report"],
                    artifacts_dir=paths["artifacts"],
                    policies_dir=paths["policies"],
                    output_dir=paths["dist"],
                    project_root=paths["root"],
                )

            rc = export_main(
                [
                    "--db",
                    str(paths["db"]),
                    "--report",
                    str(paths["report"]),
                    "--artifacts-dir",
                    str(paths["artifacts"]),
                    "--policies-dir",
                    str(paths["policies"]),
                    "--output-dir",
                    str(paths["dist"]),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(list(paths["dist"].glob("*.zip")), [])

        # Missing sidecar in artifacts/ fails loudly
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = self._setup_workspace(Path(tmpdir))
            sidecar = next(paths["artifacts"].glob("*.sha256"))
            sidecar.unlink()
            with self.assertRaises(FileNotFoundError):
                export_audit_bundle(
                    db_path=paths["db"],
                    report_path=paths["report"],
                    artifacts_dir=paths["artifacts"],
                    policies_dir=paths["policies"],
                    output_dir=paths["dist"],
                    project_root=paths["root"],
                )

        # Tampered linked policy file fails loudly
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = self._setup_workspace(Path(tmpdir))
            paths["policy_file"].write_text("# Tampered policy\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                export_audit_bundle(
                    db_path=paths["db"],
                    report_path=paths["report"],
                    artifacts_dir=paths["artifacts"],
                    policies_dir=paths["policies"],
                    output_dir=paths["dist"],
                    project_root=paths["root"],
                )


if __name__ == "__main__":
    unittest.main()
