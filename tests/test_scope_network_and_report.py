"""Tests for scope seeding, network/services collector, and WISP/SSP report."""

from __future__ import annotations

import json
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path

from collectors.common import compute_file_sha256, verify_artifact_checksum
from collectors.network_and_services import (
    collect_and_register,
    collect_network_and_services,
    main as net_collector_main,
)
from wisp_cmmc.db import get_connection
from wisp_cmmc.report import generate_wisp_ssp_report, main as report_main
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import main as seed_scope_main
from wisp_cmmc.seed_scope import seed_scope_database


class ScopeNetworkAndReportTests(unittest.TestCase):
    """Verify scope seeding, network/services collection, and WISP/SSP drafting."""

    def test_seed_scope_is_idempotent_and_includes_local_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "scope.db"
            seed_database(db_path=db_path)

            first = seed_scope_database(db_path=db_path)
            second = seed_scope_database(db_path=db_path)

            self.assertEqual(first.boundaries_count, 2)
            self.assertEqual(second.boundaries_count, 2)
            self.assertEqual(first.assets_count, 3)
            self.assertEqual(first.poam_items_count, 2)
            self.assertEqual(first.local_hostname, socket.gethostname())

            conn = get_connection(db_path)
            try:
                b_count = conn.execute("SELECT COUNT(*) FROM cui_boundaries;").fetchone()[0]
                a_count = conn.execute("SELECT COUNT(*) FROM assets;").fetchone()[0]
                p_count = conn.execute("SELECT COUNT(*) FROM poam_items;").fetchone()[0]
                self.assertEqual(b_count, 2)
                self.assertEqual(a_count, 3)
                self.assertEqual(p_count, 2)

                local_asset = conn.execute(
                    "SELECT * FROM assets WHERE asset_id = 'AST-LOCAL-HOST';"
                ).fetchone()
                self.assertIsNotNone(local_asset)
                self.assertEqual(local_asset["hostname"], socket.gethostname())
                self.assertEqual(local_asset["in_scope"], 1)

                # Confirm CLI entrypoint also succeeds idempotently
                self.assertEqual(seed_scope_main(["--db", str(db_path)]), 0)
            finally:
                conn.close()

    def test_network_and_services_collector_and_registration(self) -> None:
        artifact = collect_network_and_services(timestamp="2026-12-18T00:40:00Z")
        self.assertTrue(artifact["read_only"])
        self.assertEqual(artifact["collector"], "network_and_services")
        self.assertTrue(verify_artifact_checksum(artifact))
        self.assertIn("listening_sockets", artifact["payload"])
        self.assertIn("active_services", artifact["payload"])
        self.assertIn("interface_state", artifact["payload"])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "net.db"
            out_dir = tmp / "artifacts"
            seed_database(db_path=db_path)
            seed_scope_database(db_path=db_path)

            reg = collect_and_register(db_path=db_path, output_dir=out_dir)
            self.assertTrue(reg.collection.artifact_path.is_file())
            self.assertTrue(reg.digest_path.is_file())
            self.assertEqual(
                reg.collection.file_sha256,
                compute_file_sha256(reg.collection.artifact_path),
            )
            self.assertEqual(
                reg.digest_path.read_text(encoding="utf-8"),
                f"{reg.collection.file_sha256}  {reg.collection.artifact_path.name}\n",
            )
            self.assertEqual(
                reg.linked_controls,
                ("AC.L2-3.1.12", "CM.L2-3.4.1", "CM.L2-3.4.6", "SC.L1-3.13.1"),
            )
            self.assertEqual(reg.records_written, 4)

            conn = get_connection(db_path)
            try:
                rows = conn.execute(
                    """
                    SELECT e.collector_name, e.sha256, a.asset_id AS asset_code, c.control_id
                    FROM evidence_artifacts AS e
                    JOIN controls AS c ON c.id = e.control_id
                    LEFT JOIN assets AS a ON a.id = e.asset_id
                    ORDER BY c.control_id;
                    """
                ).fetchall()
                self.assertEqual(len(rows), 4)
                for row in rows:
                    self.assertEqual(row["collector_name"], "network_and_services")
                    self.assertEqual(row["sha256"], reg.collection.file_sha256)
                    self.assertEqual(row["asset_code"], "AST-LOCAL-HOST")
            finally:
                conn.close()

    def test_network_collector_cli_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            out_dir = tmp / "artifacts"
            self.assertEqual(net_collector_main(["--stdout-only"]), 0)
            self.assertEqual(
                net_collector_main(["--no-db", "--output-dir", str(out_dir)]),
                0,
            )
            files = list(out_dir.glob("network_and_services_*.json"))
            self.assertEqual(len(files), 1)
            self.assertTrue((Path(f"{files[0]}.sha256")).is_file())
            loaded = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertTrue(verify_artifact_checksum(loaded))

    def test_report_generator_combines_all_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "full.db"
            out_dir = tmp / "artifacts"
            report_path = tmp / "reports" / "wisp_ssp_draft.md"

            seed_database(db_path=db_path)
            seed_scope_database(db_path=db_path)
            collect_and_register(db_path=db_path, output_dir=out_dir)

            markdown, written = generate_wisp_ssp_report(
                db_path=db_path,
                output_path=report_path,
            )
            self.assertEqual(written, report_path)
            self.assertTrue(report_path.is_file())

            # Verify all core sections and table data appear
            self.assertIn("## 1. Executive Summary & Readiness Metrics", markdown)
            self.assertIn("## 2. CUI System Boundaries & Data Flows", markdown)
            self.assertIn("BND-CUI-ENCLAVE", markdown)
            self.assertIn("## 3. In-Scope Asset Inventory", markdown)
            self.assertIn("AST-LOCAL-HOST", markdown)
            self.assertIn(socket.gethostname(), markdown)
            self.assertIn("## 4. Collected Evidence Artifacts", markdown)
            self.assertIn("network_and_services", markdown)
            self.assertIn("## 5. Flagged Control Gaps (Missing Evidence or Open POA&Ms)", markdown)
            self.assertIn("Missing evidence; Open POA&M (POAM-2026-001)", markdown)
            self.assertIn("## 6. Plan of Action & Milestones (POA&M)", markdown)
            self.assertIn("POAM-2026-002", markdown)
            self.assertIn("## 7. Control Implementation Matrix", markdown)

            # Verify CLI entrypoint writes file cleanly
            cli_out = tmp / "reports" / "cli_draft.md"
            self.assertEqual(
                report_main(["--db", str(db_path), "--output", str(cli_out)]),
                0,
            )
            self.assertTrue(cli_out.is_file())


if __name__ == "__main__":
    unittest.main()
