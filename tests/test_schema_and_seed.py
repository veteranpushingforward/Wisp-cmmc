"""Tests for SQLite schema initialization and WISP/CMMC control seeding."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from wisp_cmmc.controls_catalog import CORE_CONTROLS
from wisp_cmmc.db import init_db
from wisp_cmmc.seed import main as seed_main
from wisp_cmmc.seed import seed_database


class SchemaAndSeedTests(unittest.TestCase):
    """Verify SQLite schema integrity and idempotent control seeding."""

    def test_schema_creates_required_tables_and_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            conn = init_db(db_path=db_path)
            try:
                tables = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table';"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "controls",
                        "assets",
                        "cui_boundaries",
                        "evidence_artifacts",
                        "poam_items",
                    }.issubset(tables)
                )

                evidence_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(evidence_artifacts);").fetchall()
                }
                self.assertIn("timestamp", evidence_cols)
                self.assertIn("sha256", evidence_cols)
            finally:
                conn.close()

    def test_seed_is_idempotent_and_maps_wisp_and_cmmc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "compliance.db"
            first_count = seed_database(db_path=db_path)
            second_count = seed_database(db_path=db_path)

            self.assertEqual(first_count, len(CORE_CONTROLS))
            self.assertEqual(second_count, len(CORE_CONTROLS))

            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            try:
                total = conn.execute("SELECT COUNT(*) AS c FROM controls;").fetchone()["c"]
                self.assertEqual(total, len(CORE_CONTROLS))

                frameworks = {
                    row["framework"]
                    for row in conn.execute("SELECT DISTINCT framework FROM controls;").fetchall()
                }
                self.assertIn("WISP", frameworks)
                self.assertIn("CMMC Level 1", frameworks)
                self.assertIn("CMMC Level 2", frameworks)
                self.assertNotIn("CMMC / NIST SP 800-171", frameworks)

                mapped = conn.execute(
                    "SELECT * FROM controls WHERE control_id = 'AC.L1-3.1.1';"
                ).fetchone()
                self.assertIsNotNone(mapped)
                self.assertEqual(mapped["nist_800_171_ref"], "3.1.1")
                self.assertIsNotNone(mapped["wisp_section"])
            finally:
                conn.close()

    def test_foreign_keys_and_sha256_check_constraint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "fk_test.db"
            seed_database(db_path=db_path)
            conn = init_db(db_path=db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO cui_boundaries (boundary_id, name, environment_type)
                    VALUES ('BND-01', 'CUI Enclave', 'enclave');
                    """
                )
                boundary_pk = conn.execute(
                    "SELECT id FROM cui_boundaries WHERE boundary_id = 'BND-01';"
                ).fetchone()["id"]

                conn.execute(
                    """
                    INSERT INTO assets (asset_id, hostname, asset_type, boundary_id)
                    VALUES ('AST-01', 'cui-host-01', 'server', ?);
                    """,
                    (boundary_pk,),
                )
                asset_pk = conn.execute(
                    "SELECT id FROM assets WHERE asset_id = 'AST-01';"
                ).fetchone()["id"]
                control_pk = conn.execute(
                    "SELECT id FROM controls WHERE control_id = 'CM.L2-3.4.1';"
                ).fetchone()["id"]

                # Invalid sha256 length must fail CHECK constraint
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO evidence_artifacts (
                            artifact_id, control_id, asset_id, collector_name,
                            artifact_type, file_path, timestamp, sha256
                        ) VALUES (
                            'EVD-BAD', ?, ?, 'local_posture',
                            'json', 'artifacts/bad.json', '2026-12-18T00:00:00Z', 'short'
                        );
                        """,
                        (control_pk, asset_pk),
                    )

                valid_sha = "a" * 64
                conn.execute(
                    """
                    INSERT INTO evidence_artifacts (
                        artifact_id, control_id, asset_id, collector_name,
                        artifact_type, file_path, timestamp, sha256
                    ) VALUES (
                        'EVD-01', ?, ?, 'local_posture',
                        'json', 'artifacts/ok.json', '2026-12-18T00:00:00Z', ?
                    );
                    """,
                    (control_pk, asset_pk, valid_sha),
                )

                conn.execute(
                    """
                    INSERT INTO poam_items (
                        poam_id, control_id, asset_id, weakness_title,
                        weakness_description, risk_level, remediation_plan
                    ) VALUES (
                        'POAM-01', ?, ?, 'Enable FIPS mode',
                        'FIPS kernel mode not enabled on host', 'high',
                        'Enable FIPS crypto policy and verify.'
                    );
                    """,
                    (control_pk, asset_pk),
                )
                conn.commit()
            finally:
                conn.close()

    def test_seed_cli_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli.db"
            exit_code = seed_main(["--db", str(db_path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(db_path.is_file())


if __name__ == "__main__":
    unittest.main()
