"""Tests for evidence ingestion and gap evaluation."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from collectors.local_posture import compute_file_sha256, verify_artifact_checksum
from wisp_cmmc.controls_catalog import CORE_CONTROLS
from wisp_cmmc.db import get_connection
from wisp_cmmc.evaluator import (
    evaluate_database,
    main as evaluator_main,
    render_markdown_summary,
)
from wisp_cmmc.ingest import ingest_local_posture, main as ingest_main
from wisp_cmmc.seed import seed_database


class IngestAndEvaluatorTests(unittest.TestCase):
    """Verify end-to-end evidence ingestion and gap evaluation."""

    def test_ingest_saves_artifact_sha256_and_links_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "compliance.db"
            out_dir = tmp / "artifacts"
            seed_database(db_path=db_path)

            result = ingest_local_posture(db_path=db_path, output_dir=out_dir)

            self.assertTrue(result.artifact_path.is_file())
            self.assertTrue(result.digest_path.is_file())
            self.assertEqual(
                result.file_sha256,
                compute_file_sha256(result.artifact_path),
            )
            self.assertEqual(
                result.digest_path.read_text(encoding="utf-8"),
                f"{result.file_sha256}  {result.artifact_path.name}\n",
            )

            loaded = json.loads(result.artifact_path.read_text(encoding="utf-8"))
            self.assertTrue(verify_artifact_checksum(loaded))
            self.assertEqual(
                result.linked_controls,
                ("AC.L2-3.1.12", "AU.L2-3.3.1", "CM.L2-3.4.1", "CM.L2-3.4.6", "SC.L1-3.13.1"),
            )
            self.assertEqual(result.records_written, 5)

            conn = get_connection(db_path)
            try:
                rows = conn.execute(
                    """
                    SELECT e.artifact_id, e.sha256, e.timestamp, e.file_path, c.control_id
                    FROM evidence_artifacts AS e
                    JOIN controls AS c ON c.id = e.control_id
                    ORDER BY c.control_id;
                    """
                ).fetchall()
                self.assertEqual(len(rows), 5)
                for row in rows:
                    self.assertEqual(row["sha256"], result.file_sha256)
                    self.assertEqual(row["timestamp"], result.timestamp)
                    self.assertEqual(row["file_path"], str(result.artifact_path))
            finally:
                conn.close()

    def test_ingest_cli_and_missing_asset_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "cli.db"
            out_dir = tmp / "artifacts"
            seed_database(db_path=db_path)

            exit_code = ingest_main(
                [
                    "--db",
                    str(db_path),
                    "--output-dir",
                    str(out_dir),
                    "--controls",
                    "CM.L2-3.4.1,SI.L1-3.14.1",
                ]
            )
            self.assertEqual(exit_code, 0)

            conn = sqlite3.connect(db_path)
            try:
                count = conn.execute("SELECT COUNT(*) FROM evidence_artifacts;").fetchone()[0]
                self.assertEqual(count, 2)
            finally:
                conn.close()

            with self.assertRaises(ValueError):
                ingest_local_posture(
                    db_path=db_path,
                    output_dir=out_dir,
                    asset_id="NONEXISTENT-ASSET",
                )

    def test_evaluator_flags_missing_evidence_and_open_poams(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "eval.db"
            out_dir = tmp / "artifacts"
            seed_database(db_path=db_path)
            ingest_local_posture(db_path=db_path, output_dir=out_dir)

            # Attach an open POA&M to a control that HAS evidence (CM.L2-3.4.1)
            # and a closed POA&M to a control missing evidence (AC.L1-3.1.1)
            conn = get_connection(db_path)
            try:
                cm_pk = conn.execute(
                    "SELECT id FROM controls WHERE control_id = 'CM.L2-3.4.1';"
                ).fetchone()["id"]
                ac_pk = conn.execute(
                    "SELECT id FROM controls WHERE control_id = 'AC.L1-3.1.1';"
                ).fetchone()["id"]
                conn.execute(
                    """
                    INSERT INTO poam_items (
                        poam_id, control_id, weakness_title,
                        weakness_description, risk_level, remediation_plan, status
                    ) VALUES (
                        'POAM-001', ?, 'Baseline drift',
                        'Formalize CIS baseline approval', 'medium',
                        'Document and approve baseline.', 'open'
                    );
                    """,
                    (cm_pk,),
                )
                conn.execute(
                    """
                    INSERT INTO poam_items (
                        poam_id, control_id, weakness_title,
                        weakness_description, risk_level, remediation_plan, status
                    ) VALUES (
                        'POAM-CLOSED', ?, 'Legacy account cleanup',
                        'Completed prior cleanup', 'low',
                        'Already completed.', 'closed'
                    );
                    """,
                    (ac_pk,),
                )
                conn.commit()
            finally:
                conn.close()

            report = evaluate_database(db_path=db_path)
            self.assertEqual(report.total_controls, len(CORE_CONTROLS))
            self.assertEqual(report.controls_with_evidence, 5)
            self.assertEqual(report.controls_missing_evidence, len(CORE_CONTROLS) - 5)
            self.assertEqual(report.controls_with_open_poams, 1)
            self.assertEqual(report.open_poam_total, 1)
            # Evidence presence alone no longer clears a flag: collected evidence is
            # assessed for pass/fail, so only controls whose evidence passes (and that
            # have no open POA&M) are unflagged.
            unflagged = [c for c in report.controls if not c.flagged]
            self.assertEqual(report.flagged_controls_count, len(CORE_CONTROLS) - len(unflagged))
            for c in unflagged:
                self.assertEqual(c.assessment_result, "pass")
                self.assertFalse(c.missing_evidence)

            by_id = {c.control_id: c for c in report.controls}
            self.assertFalse(by_id["CM.L2-3.4.1"].missing_evidence)
            self.assertTrue(by_id["CM.L2-3.4.1"].has_open_poam)
            self.assertTrue(by_id["CM.L2-3.4.1"].flagged)
            self.assertIn("Open POA&M (POAM-001)", by_id["CM.L2-3.4.1"].gap_reasons)

            self.assertFalse(by_id["AU.L2-3.3.1"].missing_evidence)
            if by_id["AU.L2-3.3.1"].evidence_result != "pass":
                self.assertTrue(by_id["AU.L2-3.3.1"].flagged)
            self.assertTrue(by_id["AC.L1-3.1.1"].missing_evidence)
            self.assertFalse(by_id["AC.L1-3.1.1"].has_open_poam)

            md = render_markdown_summary(report)
            self.assertIn("# WISP & CMMC / SSP Starter Status Summary", md)
            self.assertIn("POAM-001", md)
            self.assertIn("AU.L2-3.3.1", md)
            self.assertNotIn("POAM-CLOSED", md)

    def test_evaluator_cli_writes_markdown_and_fail_on_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "cli_eval.db"
            md_path = tmp / "reports" / "ssp_status.md"
            seed_database(db_path=db_path)

            exit_ok = evaluator_main(["--db", str(db_path), "--output", str(md_path)])
            self.assertEqual(exit_ok, 0)
            self.assertTrue(md_path.is_file())
            self.assertIn("Missing evidence", md_path.read_text(encoding="utf-8"))

            exit_fail = evaluator_main(["--db", str(db_path), "--fail-on-gaps"])
            self.assertEqual(exit_fail, 1)


if __name__ == "__main__":
    unittest.main()
