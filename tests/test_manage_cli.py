"""Tests for POA&M, control status, and manual evidence management CLI."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from wisp_cmmc.db import get_connection
from wisp_cmmc.evaluator import evaluate_database
from wisp_cmmc.manage import (
    link_manual_evidence,
    main as manage_main,
    update_control_status,
    update_poam_item,
)
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import seed_scope_database


class ManageCliTests(unittest.TestCase):
    """Verify POA&M updates, control status updates, and manual evidence linking."""

    def test_update_poam_fields_and_cli_positions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "manage.db"
            seed_database(db_path=db_path)
            seed_scope_database(db_path=db_path)

            # --db before subcommand
            rc = manage_main(
                [
                    "--db",
                    str(db_path),
                    "update-poam",
                    "--poam-id",
                    "POAM-2026-001",
                    "--owner",
                    "Identity Team",
                    "--milestone",
                    "1. Hardware keys issued; 2. PAM configured",
                    "--target-date",
                    "2027-04-30",
                    "--status",
                    "in_progress",
                ]
            )
            self.assertEqual(rc, 0)

            conn = get_connection(db_path)
            try:
                row = conn.execute(
                    "SELECT * FROM poam_items WHERE poam_id = 'POAM-2026-001';"
                ).fetchone()
                self.assertEqual(row["responsible_party"], "Identity Team")
                self.assertEqual(row["milestones"], "1. Hardware keys issued; 2. PAM configured")
                self.assertEqual(row["scheduled_completion_date"], "2027-04-30")
                self.assertEqual(row["status"], "in_progress")
            finally:
                conn.close()

            # --db after subcommand and closing the POA&M
            rc_close = manage_main(
                [
                    "update-poam",
                    "--db",
                    str(db_path),
                    "--poam-id",
                    "POAM-2026-001",
                    "--status",
                    "closed",
                ]
            )
            self.assertEqual(rc_close, 0)

            report = evaluate_database(db_path=db_path)
            by_id = {c.control_id: c for c in report.controls}
            self.assertFalse(by_id["IA.L2-3.5.3"].has_open_poam)

    def test_update_poam_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "errors.db"
            seed_database(db_path=db_path)
            seed_scope_database(db_path=db_path)

            conn = get_connection(db_path)
            try:
                with self.assertRaises(ValueError):
                    update_poam_item(conn, "POAM-MISSING", status="closed")
                with self.assertRaises(ValueError):
                    update_poam_item(conn, "POAM-2026-001", target_date="04/30/2027")
                with self.assertRaises(ValueError):
                    update_poam_item(conn, "POAM-2026-001")
                with self.assertRaises(ValueError):
                    update_poam_item(conn, "POAM-2026-001", status="invalid_status")
            finally:
                conn.close()

            self.assertEqual(
                manage_main(["update-poam", "--db", str(db_path), "--poam-id", "POAM-NOPE", "--status", "closed"]),
                1,
            )

    def test_update_control_status_and_owner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ctrl.db"
            seed_database(db_path=db_path)

            rc = manage_main(
                [
                    "update-control",
                    "--db",
                    str(db_path),
                    "--control-id",
                    "WISP-01",
                    "--status",
                    "implemented",
                    "--owner",
                    "Chief Information Security Officer",
                ]
            )
            self.assertEqual(rc, 0)

            conn = get_connection(db_path)
            try:
                row = conn.execute(
                    "SELECT status, owner FROM controls WHERE control_id = 'WISP-01';"
                ).fetchone()
                self.assertEqual(row["status"], "implemented")
                self.assertEqual(row["owner"], "Chief Information Security Officer")

                with self.assertRaises(ValueError):
                    update_control_status(conn, "WISP-999", status="implemented")
                with self.assertRaises(ValueError):
                    update_control_status(conn, "WISP-01")
                with self.assertRaises(ValueError):
                    update_control_status(conn, "WISP-01", status="bogus")
            finally:
                conn.close()

    def test_link_manual_evidence_computes_sha256_and_clears_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "evidence.db"
            policy_file = tmp / "wisp_policy_2026.md"
            policy_file.write_text("# Signed WISP Policy\nApproved 2026.\n", encoding="utf-8")
            expected_sha = hashlib.sha256(policy_file.read_bytes()).hexdigest()

            seed_database(db_path=db_path)
            seed_scope_database(db_path=db_path)

            rc = manage_main(
                [
                    "link-evidence",
                    "--db",
                    str(db_path),
                    "--controls",
                    "WISP-01,WISP-02",
                    "--file",
                    str(policy_file),
                    "--artifact-type",
                    "policy",
                    "--asset-id",
                    "AST-LOCAL-HOST",
                    "--sha256",
                    expected_sha,
                    "--write-sidecar",
                ]
            )
            self.assertEqual(rc, 0)

            sidecar = Path(f"{policy_file}.sha256")
            self.assertTrue(sidecar.is_file())
            self.assertEqual(
                sidecar.read_text(encoding="utf-8"),
                f"{expected_sha}  {policy_file.name}\n",
            )

            conn = get_connection(db_path)
            try:
                rows = conn.execute(
                    """
                    SELECT e.artifact_type, e.collector_name, e.sha256, e.file_path, c.control_id
                    FROM evidence_artifacts AS e
                    JOIN controls AS c ON c.id = e.control_id
                    ORDER BY c.control_id;
                    """
                ).fetchall()
                self.assertEqual(len(rows), 2)
                self.assertEqual([r["control_id"] for r in rows], ["WISP-01", "WISP-02"])
                for row in rows:
                    self.assertEqual(row["sha256"], expected_sha)
                    self.assertEqual(row["artifact_type"], "policy")
                    self.assertEqual(row["collector_name"], "manual_attestation")
                    self.assertEqual(row["file_path"], str(policy_file))

                # Re-linking the same file is idempotent (ON CONFLICT upsert)
                second = link_manual_evidence(
                    conn,
                    file_path=policy_file,
                    control_ids=("WISP-01", "WISP-02"),
                    artifact_type="attestation",
                )
                self.assertEqual(second.records_written, 2)
                total = conn.execute("SELECT COUNT(*) FROM evidence_artifacts;").fetchone()[0]
                self.assertEqual(total, 2)

                # Validation error cases
                with self.assertRaises(FileNotFoundError):
                    link_manual_evidence(conn, tmp / "missing.pdf", ("WISP-01",))
                with self.assertRaises(ValueError):
                    link_manual_evidence(conn, policy_file, ("WISP-UNKNOWN",))
                with self.assertRaises(ValueError):
                    link_manual_evidence(
                        conn,
                        policy_file,
                        ("WISP-01",),
                        expected_sha256="0" * 64,
                    )
                with self.assertRaises(ValueError):
                    link_manual_evidence(
                        conn,
                        policy_file,
                        ("WISP-01",),
                        asset_id="AST-DOES-NOT-EXIST",
                    )
            finally:
                conn.close()

            report = evaluate_database(db_path=db_path)
            by_id = {c.control_id: c for c in report.controls}
            self.assertFalse(by_id["WISP-01"].missing_evidence)
            self.assertFalse(by_id["WISP-02"].missing_evidence)


if __name__ == "__main__":
    unittest.main()
