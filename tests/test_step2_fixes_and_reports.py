"""Step 2 tests: evidence pass/fail evaluation, status handling, idempotent scope seed,
strict control ID validation, collector fixes, catalog completeness, and client PDFs."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from collectors.common import normalize_service_status, write_collector_artifact
from wisp_cmmc.controls_catalog import (
    CMMC_L1_CONTROLS,
    CMMC_L1_DOMAINS,
    CMMC_L1_NIST_REFS,
    CORE_CONTROLS,
    WISP_CONTROLS,
)
from wisp_cmmc.db import get_connection
from wisp_cmmc.evaluator import evaluate_database
from wisp_cmmc.evidence_assessment import (
    FAIL,
    NOT_ASSESSED,
    PARTIAL,
    PASS,
    RULES,
    find_placeholders,
)
from wisp_cmmc.ingest import UnknownControlError, main as ingest_main, record_evidence_artifact
from wisp_cmmc.manage import link_manual_evidence, main as manage_main, update_control_status, update_poam_item
from wisp_cmmc.pdf_report import DISCLAIMER, find_browser, main as pdf_main
from wisp_cmmc.report import generate_wisp_ssp_report
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import seed_scope_database

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _write_collector_json(path: Path, collector: str, payload: dict) -> str:
    artifact = {"schema_version": "1.0", "collector": collector, "read_only": True,
                "timestamp": "2026-12-15T17:00:00Z", "payload": payload}
    path.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _insert_evidence(conn, artifact_id: str, control: str, path: Path, digest: str, collector: str, kind: str = "json"):
    pk = conn.execute("SELECT id FROM controls WHERE control_id = ?", (control,)).fetchone()["id"]
    conn.execute(
        """INSERT INTO evidence_artifacts (artifact_id, control_id, collector_name, artifact_type, file_path,
           timestamp, sha256) VALUES (?, ?, ?, ?, ?, '2026-12-15T17:00:00Z', ?)""",
        (artifact_id, pk, collector, kind, str(path), digest),
    )
    conn.commit()


class CatalogCompletenessTests(unittest.TestCase):
    def test_all_17_cmmc_level_1_requirements_present(self) -> None:
        expected = {"3.1.1", "3.1.2", "3.1.20", "3.1.22", "3.5.1", "3.5.2", "3.8.3", "3.10.1", "3.10.3",
                    "3.10.4", "3.10.5", "3.13.1", "3.13.5", "3.14.1", "3.14.2", "3.14.4", "3.14.5"}
        self.assertEqual(set(CMMC_L1_NIST_REFS), expected)
        refs = {c.nist_800_171_ref for c in CMMC_L1_CONTROLS}
        self.assertEqual(refs, expected)
        self.assertEqual(len(CMMC_L1_CONTROLS), 17)
        self.assertEqual({c.domain for c in CMMC_L1_CONTROLS}, set(CMMC_L1_DOMAINS))
        self.assertEqual(len(CMMC_L1_DOMAINS), 6)
        for c in CMMC_L1_CONTROLS:
            self.assertEqual(c.framework, "CMMC Level 1")
            self.assertEqual(c.cmmc_level, 1)
            self.assertIn(".L1-", c.control_id)

    def test_level_2_controls_tagged_level_2(self) -> None:
        l2 = [c for c in CORE_CONTROLS if c.framework == "CMMC Level 2"]
        self.assertGreaterEqual(len(l2), 9)
        for c in l2:
            self.assertEqual(c.cmmc_level, 2)
            self.assertIn(".L2-", c.control_id)
        self.assertNotIn("CMMC / NIST SP 800-171", {c.framework for c in CORE_CONTROLS})

    def test_wisp_controls_are_separate_and_cover_safeguards_elements(self) -> None:
        self.assertGreaterEqual(len(WISP_CONTROLS), 12)
        for c in WISP_CONTROLS:
            self.assertEqual(c.framework, "WISP")
            self.assertIsNone(c.cmmc_level)
            self.assertIsNone(c.cmmc_practice_id)
            self.assertNotIn("CUI", c.title)
        text = " ".join(f"{c.domain} {c.title} {c.description}" for c in WISP_CONTROLS).lower()
        for phrase in ("qualified individual", "risk assessment", "training", "employee", "multi-factor",
                       "encrypt", "patch", "backup", "access", "incident response", "service provider",
                       "monitoring and testing", "evaluate and adjust"):
            self.assertIn(phrase, text, phrase)

    def test_control_ids_unique(self) -> None:
        ids = [c.control_id for c in CORE_CONTROLS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_reseed_migrates_legacy_framework_labels_without_resetting_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "legacy.db"
            seed_database(db_path=db)
            conn = get_connection(db)
            conn.execute("UPDATE controls SET framework = 'CMMC / NIST SP 800-171'")
            conn.execute("UPDATE controls SET status = 'implemented' WHERE control_id = 'WISP-01'")
            conn.commit()
            conn.close()
            seed_database(db_path=db)
            conn = get_connection(db)
            frameworks = {r[0] for r in conn.execute("SELECT DISTINCT framework FROM controls")}
            status = conn.execute("SELECT status FROM controls WHERE control_id = 'WISP-01'").fetchone()[0]
            conn.close()
            self.assertEqual(frameworks, {"WISP", "CMMC Level 1", "CMMC Level 2"})
            self.assertEqual(status, "implemented")


class EvidenceEvaluationTests(unittest.TestCase):
    def test_failed_technical_evidence_is_not_reported_as_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "e.db"
            seed_database(db_path=db)
            snap = Path(tmp) / "remaining.json"
            digest = _write_collector_json(snap, "remaining_controls", {
                "mfa_posture": {"mfa_configured_in_pam": False},
                "patch_management": {"simulated_pending_upgrades_count": 4, "unattended_upgrades_service_status": "inactive"},
                "malware_and_lsm_protection": {"clamav_or_av_active": False, "malware_and_security_tools": {}},
            })
            conn = get_connection(db)
            for code in ("IA.L2-3.5.3", "SI.L1-3.14.1", "SI.L1-3.14.2", "WISP-06"):
                _insert_evidence(conn, f"a:{code}", code, snap, digest, "remaining_controls")
            conn.close()
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            for code in ("IA.L2-3.5.3", "SI.L1-3.14.1", "SI.L1-3.14.2", "WISP-06"):
                self.assertFalse(by_id[code].missing_evidence)
                self.assertEqual(by_id[code].evidence_result, FAIL, code)
                self.assertEqual(by_id[code].assessment_result, "gap", code)
                self.assertTrue(by_id[code].flagged, code)

    def test_passing_evidence_passes_and_unreadable_is_not_assessed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "e.db"
            seed_database(db_path=db)
            good = Path(tmp) / "access.json"
            digest = _write_collector_json(good, "access_and_audit", {
                "disk_and_encryption": {"encryption_indicator_detected": True, "block_devices": [{"name": "sda"}]},
                "sudoers_and_groups": {"passwd_readable": True, "uid_zero_accounts": ["root"],
                                       "interactive_account_count": 2, "sudoers": {"readable_files": []}},
            })
            conn = get_connection(db)
            _insert_evidence(conn, "g:enc", "SC.L2-3.13.11", good, digest, "access_and_audit")
            _insert_evidence(conn, "g:lp", "AC.L1-3.1.2", good, digest, "access_and_audit")
            conn.close()
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            self.assertEqual(by_id["SC.L2-3.13.11"].assessment_result, "pass")
            self.assertFalse(by_id["SC.L2-3.13.11"].flagged)
            # sudoers unreadable: evidence exists but must not count as pass
            self.assertEqual(by_id["AC.L1-3.1.2"].evidence_result, NOT_ASSESSED)
            self.assertEqual(by_id["AC.L1-3.1.2"].assessment_result, "not_assessed")
            self.assertTrue(by_id["AC.L1-3.1.2"].flagged)

    def test_tampered_or_missing_evidence_never_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "e.db"
            seed_database(db_path=db)
            snap = Path(tmp) / "access.json"
            digest = _write_collector_json(snap, "access_and_audit", {
                "disk_and_encryption": {"encryption_indicator_detected": True, "block_devices": [{}]}})
            conn = get_connection(db)
            _insert_evidence(conn, "t:enc", "SC.L2-3.13.11", snap, digest, "access_and_audit")
            conn.close()
            snap.write_text('{"collector": "access_and_audit", "payload": {}}', encoding="utf-8")
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            self.assertNotEqual(by_id["SC.L2-3.13.11"].assessment_result, "pass")
            snap.unlink()
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            self.assertNotEqual(by_id["SC.L2-3.13.11"].assessment_result, "pass")

    def test_implemented_status_does_not_override_failing_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "e.db"
            seed_database(db_path=db)
            snap = Path(tmp) / "remaining.json"
            digest = _write_collector_json(snap, "remaining_controls", {"mfa_posture": {"mfa_configured_in_pam": False}})
            conn = get_connection(db)
            _insert_evidence(conn, "m", "IA.L2-3.5.3", snap, digest, "remaining_controls")
            update_control_status(conn, "IA.L2-3.5.3", status="implemented")
            conn.close()
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            self.assertEqual(by_id["IA.L2-3.5.3"].assessment_result, "gap")


class StatusHandlingTests(unittest.TestCase):
    def test_not_applicable_controls_are_not_flagged_for_missing_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "s.db"
            seed_database(db_path=db)
            conn = get_connection(db)
            update_control_status(conn, "PE.L1-3.10.3", status="not_applicable")
            conn.close()
            report = evaluate_database(db)
            item = {c.control_id: c for c in report.controls}["PE.L1-3.10.3"]
            self.assertFalse(item.flagged)
            self.assertEqual(item.assessment_result, "not_applicable")
            self.assertEqual(report.flagged_controls_count, len(CORE_CONTROLS) - 1)

    def test_policy_placeholders_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "s.db"
            seed_database(db_path=db)
            pending = Path(tmp) / "risk.md"
            pending.write_text("# Risk Assessment\n\nStatus: Pending Sign-Off\n", encoding="utf-8")
            clean = Path(tmp) / "training.md"
            clean.write_text("# Training roster\n\nAll staff trained.\n", encoding="utf-8")
            conn = get_connection(db)
            link_manual_evidence(conn, pending, ("WISP-02",))
            link_manual_evidence(conn, clean, ("WISP-03",))
            update_control_status(conn, "WISP-02", status="implemented")
            conn.close()
            by_id = {c.control_id: c for c in evaluate_database(db).controls}
            self.assertTrue(by_id["WISP-02"].has_placeholders)
            self.assertEqual(by_id["WISP-02"].evidence_result, PARTIAL)
            self.assertEqual(by_id["WISP-02"].assessment_result, "partial")
            self.assertTrue(by_id["WISP-02"].flagged)
            # Clean manual document is collected but needs assessor review, not an automatic pass.
            self.assertEqual(by_id["WISP-03"].evidence_result, NOT_ASSESSED)
            self.assertNotEqual(by_id["WISP-03"].assessment_result, "pass")

    def test_placeholder_detection(self) -> None:
        self.assertEqual(find_placeholders("nothing here"), ())
        self.assertIn("pending sign-off", find_placeholders("- **Pending Sign-Off Artifact:** x"))

    def test_rules_cover_technical_controls(self) -> None:
        for code in ("IA.L2-3.5.3", "SC.L2-3.13.11", "SI.L1-3.14.2", "SC.L1-3.13.1", "WISP-06", "WISP-07"):
            self.assertIn(code, RULES)


class SeedScopeIdempotencyTests(unittest.TestCase):
    def test_reseed_preserves_updated_poam_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "scope.db"
            seed_database(db_path=db)
            seed_scope_database(db_path=db)
            conn = get_connection(db)
            update_poam_item(conn, "POAM-2026-001", status="completed")
            update_poam_item(conn, "POAM-2026-002", status="closed")
            conn.close()
            seed_scope_database(db_path=db)
            conn = get_connection(db)
            statuses = dict(conn.execute("SELECT poam_id, status FROM poam_items").fetchall())
            count = conn.execute("SELECT COUNT(*) FROM poam_items").fetchone()[0]
            conn.close()
            self.assertEqual(statuses["POAM-2026-001"], "completed")
            self.assertEqual(statuses["POAM-2026-002"], "closed")
            self.assertEqual(count, 2)


class StrictControlValidationTests(unittest.TestCase):
    def test_ingest_cli_rejects_unknown_control_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "i.db"
            out = Path(tmp) / "artifacts"
            seed_database(db_path=db)
            rc = ingest_main(["--db", str(db), "--output-dir", str(out), "--controls", "AC.L1-3.1.1,AC.L1-3.l.1"])
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())
            conn = get_connection(db)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM evidence_artifacts").fetchone()[0], 0)
            conn.close()

    def test_record_evidence_raises_on_unknown_control(self) -> None:
        from collectors.local_posture import collect_local_posture, write_posture_artifact
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "i.db"
            seed_database(db_path=db)
            collection = write_posture_artifact(Path(tmp) / "a", collect_local_posture())
            conn = get_connection(db)
            with self.assertRaises(UnknownControlError):
                record_evidence_artifact(conn, collection, Path("x"), control_ids=["NOPE-1"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM evidence_artifacts").fetchone()[0], 0)
            conn.close()

    def test_collector_clis_reject_unknown_controls_before_writing(self) -> None:
        import sys
        for module in ("collectors.access_and_audit", "collectors.network_and_services", "collectors.remaining_controls"):
            with tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "c.db"
                out = Path(tmp) / "artifacts"
                seed_database(db_path=db)
                proc = subprocess.run(
                    [sys.executable, "-m", module, "--db", str(db), "--output-dir", str(out), "--controls", "BOGUS"],
                    cwd=PROJECT_ROOT, capture_output=True, text=True,
                    env={"PYTHONPATH": f"{PROJECT_ROOT / 'src'}:{PROJECT_ROOT}", "PATH": "/usr/bin:/bin"},
                )
                self.assertEqual(proc.returncode, 2, module + proc.stderr)
                self.assertIn("Unknown control ID", proc.stdout)
                self.assertFalse(out.exists(), module)

    def test_link_evidence_rejects_unknown_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "m.db"
            seed_database(db_path=db)
            doc = Path(tmp) / "p.md"
            doc.write_text("policy", encoding="utf-8")
            rc = manage_main(["--db", str(db), "link-evidence", "--controls", "WISP-01,WISP-99", "--file", str(doc)])
            self.assertEqual(rc, 1)
            conn = get_connection(db)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM evidence_artifacts").fetchone()[0], 0)
            conn.close()


class CollectorAndSidecarTests(unittest.TestCase):
    def test_same_second_artifacts_do_not_collide(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            a1 = {"collector": "local_posture", "timestamp": "2026-12-18T00:31:27Z", "sha256": "x", "payload": {"n": 1}}
            a2 = {"collector": "local_posture", "timestamp": "2026-12-18T00:31:27Z", "sha256": "y", "payload": {"n": 2}}
            r1 = write_collector_artifact(a1, out, "local_posture")
            r2 = write_collector_artifact(a2, out, "local_posture")
            self.assertNotEqual(r1.artifact_path, r2.artifact_path)
            self.assertEqual(json.loads(r1.artifact_path.read_text())["payload"], {"n": 1})
            self.assertEqual(len(list(out.glob("local_posture_*.json"))), 2)

    def test_systemd_unavailable_records_unknown(self) -> None:
        self.assertEqual(normalize_service_status({"available": True, "returncode": 1, "stdout": "",
                                                   "stderr": "System has not been booted with systemd as init system (PID 1)."}), "unknown")
        self.assertEqual(normalize_service_status({"available": False, "reason": "command_not_found"}), "unknown")
        self.assertEqual(normalize_service_status({"available": True, "returncode": 0, "stdout": "active", "stderr": ""}), "active")
        self.assertEqual(normalize_service_status({"available": True, "returncode": 3, "stdout": "inactive", "stderr": ""}), "inactive")

    def test_link_evidence_writes_sidecar_by_default_and_export_regenerates_missing(self) -> None:
        from wisp_cmmc.export import export_audit_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "data" / "db.sqlite"
            policies = root / "policies"
            policies.mkdir()
            seed_database(db_path=db)
            doc = policies / "policy.md"
            doc.write_text("# Policy\n", encoding="utf-8")
            conn = get_connection(db)
            res = link_manual_evidence(conn, doc, ("WISP-01",))
            conn.close()
            self.assertIsNotNone(res.digest_path)
            self.assertTrue(Path(f"{doc}.sha256").is_file())
            Path(f"{doc}.sha256").unlink()
            report = root / "reports" / "r.md"
            generate_wisp_ssp_report(db_path=db, output_path=report)
            export_audit_bundle(db_path=db, report_path=report, artifacts_dir=root / "artifacts",
                                policies_dir=policies, output_dir=root / "dist", project_root=root)
            self.assertTrue(Path(f"{doc}.sha256").is_file())


class ClientReportTests(unittest.TestCase):
    def _sample_db(self, tmp: Path, kind: str) -> Path:
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_sample_data", PROJECT_ROOT / "samples" / "build_sample_data.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        db = tmp / f"{kind}.db"
        (module.build_wisp if kind == "wisp" else module.build_cmmc)(db, tmp / "evidence")
        return db

    def test_markdown_report_client_safe_hides_internal_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "r.db"
            seed_database(db_path=db)
            seed_scope_database(db_path=db)
            md, _ = generate_wisp_ssp_report(db_path=db, output_path=None, client_name="Acme Tax LLC")
            self.assertIn("Prepared For:** Acme Tax LLC", md)
            self.assertNotIn(str(db), md)
            self.assertNotIn("Evidence Linked", md)
            self.assertNotIn("\u2014", md)

    def test_pdf_cli_requires_client_name_unless_sample(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = self._sample_db(Path(tmp), "wisp")
            rc = pdf_main(["wisp", "--db", str(db), "--html-output", str(Path(tmp) / "x.html")])
            self.assertEqual(rc, 2)

    def _check_html(self, html_text: str, client: str) -> None:
        for needle in (client, "Veteran Pushing Forward LLC", "Phoenix, Arizona", "SBA-certified VOSB and SDVOSB",
                       "(602) 456-0961", "david.ingles@veteranpushingforward.com", "veteranpushingforward.com",
                       DISCLAIMER, "#081a33", "#d4a72c"):
            self.assertIn(needle, html_text)
        for banned in ("\u2014", "dvd-muss-puss", "data/wisp_cmmc.db", "/workspace", "/home/", "HIPAA",
                       "Registered Practitioner", "CMMC certified", " RPO", " CCP"):
            self.assertNotIn(banned, html_text, banned)

    def test_wisp_report_html_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = self._sample_db(Path(tmp), "wisp")
            out = Path(tmp) / "wisp.html"
            rc = pdf_main(["wisp", "--db", str(db), "--client-name", "Desert Rose Tax LLC",
                           "--client-location", "Glendale, Arizona", "--assessment-date", "2026-12-18",
                           "--html-output", str(out)])
            self.assertEqual(rc, 0)
            text = out.read_text(encoding="utf-8")
            self._check_html(text, "Desert Rose Tax LLC")
            self.assertIn("Glendale, Arizona", text)
            self.assertIn("December 18, 2026", text)
            self.assertIn("IRS Publication 4557", text)
            self.assertIn("Client Sign-Off", text)
            for c in WISP_CONTROLS:
                self.assertIn(c.control_id, text)
            self.assertNotIn("CMMC Level 2", text)

    def test_cmmc_report_html_lists_all_17_practices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = self._sample_db(Path(tmp), "cmmc-l1")
            out = Path(tmp) / "cmmc.html"
            rc = pdf_main(["cmmc-l1", "--db", str(db), "--sample", "--html-output", str(out)])
            self.assertEqual(rc, 0)
            text = out.read_text(encoding="utf-8")
            self._check_html(text, "Sample Precision Manufacturing (Fictional)")
            for c in CMMC_L1_CONTROLS:
                self.assertIn(c.control_id, text)
            for d in CMMC_L1_DOMAINS:
                self.assertIn(d.replace("&", "&amp;"), text)
            self.assertIn("Readiness score", text)
            self.assertIn("Next Steps", text)

    @unittest.skipIf(find_browser() is None, "Chrome/Chromium not installed")
    def test_pdf_outputs_are_valid_pdfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for kind in ("wisp", "cmmc-l1"):
                db = self._sample_db(Path(tmp), kind)
                pdf = Path(tmp) / f"{kind}.pdf"
                rc = pdf_main([kind, "--db", str(db), "--sample", "--output", str(pdf)])
                self.assertEqual(rc, 0)
                self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))
                if shutil.which("pdftotext"):
                    text = subprocess.run(["pdftotext", str(pdf), "-"], capture_output=True, text=True).stdout
                    self.assertIn("Veteran Pushing Forward LLC", text)
                    self.assertIn("not a formal CMMC certification", " ".join(text.split()))
                    self.assertNotIn("\u2014", text)


class PolicyTemplateTests(unittest.TestCase):
    def test_client_policy_templates_have_no_internal_references(self) -> None:
        templates = sorted((PROJECT_ROOT / "policy_templates").glob("*.md"))
        self.assertEqual(len(templates), 7)
        for path in templates:
            text = path.read_text(encoding="utf-8")
            for banned in ("dvd-muss-puss", "data/wisp_cmmc.db", "Veteran Pushing Forward", "David Ingles",
                           "Pending Sign-Off", "BND-", "AST-", "\u2014"):
                self.assertNotIn(banned, text, f"{path.name}: {banned}")
            self.assertIn("[Client Organization]", text)


if __name__ == "__main__":
    unittest.main()
