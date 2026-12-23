"""Build fictional sample client databases for the branded PDF reports.

Usage:
    PYTHONPATH=src:. python3 samples/build_sample_data.py --kind wisp --db /tmp/sample_wisp.db
    PYTHONPATH=src:. python3 samples/build_sample_data.py --kind cmmc-l1 --db /tmp/sample_cmmc.db

All client names, hosts, and evidence are fictional and contain no internal paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from wisp_cmmc.db import get_connection, init_db
from wisp_cmmc.manage import link_manual_evidence, update_control_status
from wisp_cmmc.seed import seed_controls

TS = "2026-12-15T17:00:00Z"


def _workstation_snapshot(host: str, **overrides):
    payload = {
        "sudoers_and_groups": {
            "passwd_readable": True,
            "uid_zero_accounts": ["root"],
            "interactive_account_count": 6,
            "interactive_accounts": [{"username": n} for n in ("root", "frontdesk", "preparer1", "preparer2", "manager", "itsupport")],
            "sudoers": {"readable_files": ["/etc/sudoers"], "nopasswd_rule_count": 0},
        },
        "account_aging_and_lockout": {
            "login_defs": {"readable": True, "settings": {"ENCRYPT_METHOD": "YESCRYPT"}},
            "pam": {"modules_detected": {"pam_unix": True}},
        },
        "disk_and_encryption": {"encryption_indicator_detected": True, "block_devices": [{"name": "nvme0n1"}]},
        "audit_and_log_retention": {
            "service_status": {"systemd-journald": "active", "auditd": "inactive"},
            "log_paths_present": {"/var/log/journal": True},
        },
        "mfa_posture": {"mfa_configured_in_pam": False},
        "patch_management": {"simulated_pending_upgrades_count": 0, "unattended_upgrades_service_status": "active"},
        "malware_and_lsm_protection": {
            "clamav_or_av_active": True,
            "malware_and_security_tools": {"clamscan": True, "freshclam": True},
            "service_status": {"clamav-daemon": "active", "clamav-freshclam": "active"},
        },
        "firewall_and_logging": {"ufw_enabled_config": "yes", "proc_ip_tables_names": ["filter"]},
    }
    for key, value in overrides.items():
        payload[key] = value
    return {"schema_version": "1.0", "collector": "sample_workstation", "read_only": True,
            "timestamp": TS, "payload": payload, "sample_host": host}


def _link_json(conn, evidence_dir: Path, name: str, artifact: dict, controls: list[str]) -> None:
    path = evidence_dir / name
    path.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    Path(f"{path}.sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    pks = {r["control_id"]: r["id"] for r in conn.execute("SELECT id, control_id FROM controls")}
    for code in controls:
        conn.execute(
            """INSERT OR REPLACE INTO evidence_artifacts (artifact_id, control_id, collector_name, artifact_type,
               file_path, timestamp, sha256, summary) VALUES (?, ?, ?, 'json', ?, ?, ?, ?)""",
            (f"sample:{name}:{code}", pks[code], artifact["collector"], f"samples/evidence/{name}", TS, digest,
             f"Sample read-only snapshot for {code}"),
        )
    conn.commit()


def _link_doc(conn, evidence_dir: Path, name: str, text: str, controls: list[str]) -> None:
    path = evidence_dir / name
    path.write_text(text, encoding="utf-8")
    link_manual_evidence(conn, path, controls, artifact_type="policy", timestamp=TS)


def _poam(conn, poam_id, control, title, risk, plan, owner, due, status="open"):
    pk = conn.execute("SELECT id FROM controls WHERE control_id = ?", (control,)).fetchone()["id"]
    conn.execute(
        """INSERT OR REPLACE INTO poam_items (poam_id, control_id, weakness_title, weakness_description, risk_level,
           remediation_plan, responsible_party, scheduled_completion_date, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (poam_id, pk, title, title, risk, plan, owner, due, status),
    )
    conn.commit()


def build_wisp(db: Path, evidence_dir: Path) -> None:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if db.exists():
        db.unlink()
    conn = init_db(db)
    seed_controls(conn)
    snap = _workstation_snapshot(
        "TAX-WS-01",
        disk_and_encryption={"encryption_indicator_detected": False, "block_devices": [{"name": "nvme0n1"}]},
        patch_management={"simulated_pending_upgrades_count": 7, "unattended_upgrades_service_status": "inactive"},
    )
    _link_json(conn, evidence_dir, "tax_ws01_snapshot.json", snap,
               ["WISP-05", "WISP-06", "WISP-07", "WISP-08", "WISP-09", "WISP-10", "WISP-16"])
    _link_doc(conn, evidence_dir, "wisp_governance_policy.md", "# WISP Governance\n\nQualified Individual: Firm Owner.\nApproved by managing partner on 2026-11-20.\n", ["WISP-01"])
    _link_doc(conn, evidence_dir, "risk_assessment_2026.md", "# Annual Risk Assessment 2026\n\nStatus: Pending Sign-Off by managing partner.\n", ["WISP-02"])
    _link_doc(conn, evidence_dir, "training_roster_2026.md", "# Security Awareness Training Roster\n\nAll 9 staff completed training in October 2026; signed acknowledgments on file.\n", ["WISP-03"])
    _link_doc(conn, evidence_dir, "incident_response_plan_draft.md", "# Incident Response Plan (Draft)\n\nNotification contacts: Pending Sign-Off.\n", ["WISP-14"])
    _link_doc(conn, evidence_dir, "backup_report_nov_2026.md", "# Backup Report\n\nNightly encrypted cloud backups verified for November 2026. Restore test completed 2026-11-28.\n", ["WISP-11"])
    for code in ("WISP-01", "WISP-03", "WISP-11"):
        update_control_status(conn, code, status="implemented")
    update_control_status(conn, "WISP-04", status="partially_implemented")
    _poam(conn, "POAM-W-001", "WISP-06", "MFA not enforced", "high",
          "Enforce MFA for Microsoft 365, tax software, and the client portal before January filing season.",
          "Firm Owner", "2027-01-15")
    _poam(conn, "POAM-W-002", "WISP-07", "Workstation disk encryption missing", "high",
          "Enable BitLocker on all Windows workstations and laptops and escrow recovery keys securely.",
          "IT Provider", "2027-01-31")
    conn.close()


def build_cmmc(db: Path, evidence_dir: Path) -> None:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if db.exists():
        db.unlink()
    conn = init_db(db)
    seed_controls(conn)
    snap = _workstation_snapshot(
        "MFG-ENG-02",
        malware_and_lsm_protection={
            "clamav_or_av_active": False,
            "malware_and_security_tools": {"clamscan": False, "freshclam": False},
            "service_status": {"clamav-daemon": "inactive", "clamav-freshclam": "inactive"},
        },
        patch_management={"simulated_pending_upgrades_count": 0, "unattended_upgrades_service_status": "unknown"},
    )
    _link_json(conn, evidence_dir, "mfg_eng02_snapshot.json", snap,
               ["AC.L1-3.1.1", "AC.L1-3.1.2", "IA.L1-3.5.1", "IA.L1-3.5.2", "SC.L1-3.13.1",
                "SI.L1-3.14.1", "SI.L1-3.14.2", "SI.L1-3.14.4", "SI.L1-3.14.5"])
    _link_doc(conn, evidence_dir, "media_disposal_procedure.md", "# Media Disposal Procedure\n\nDrives are wiped with NIST SP 800-88 clear procedures; disposal log maintained.\n", ["MP.L1-3.8.3"])
    _link_doc(conn, evidence_dir, "visitor_log_procedure.md", "# Visitor Procedure\n\nStatus: Pending Sign-Off by facility manager.\n", ["PE.L1-3.10.3"])
    _link_doc(conn, evidence_dir, "physical_access_policy.md", "# Physical Access Policy\n\nBadge access to the production and engineering areas is limited to authorized employees.\n", ["PE.L1-3.10.1"])
    for code in ("MP.L1-3.8.3", "PE.L1-3.10.1"):
        update_control_status(conn, code, status="implemented")
    update_control_status(conn, "PE.L1-3.10.5", status="implemented")
    _poam(conn, "POAM-C-001", "SI.L1-3.14.2", "Endpoint anti-malware missing", "high",
          "Deploy managed endpoint protection to all in-scope engineering workstations and verify real-time scanning.",
          "IT Manager", "2027-01-29")
    _poam(conn, "POAM-C-002", "AC.L1-3.1.2", "Shared admin account", "medium",
          "Replace the shared administrator login with named admin accounts and document role permissions.",
          "IT Manager", "2027-02-12", status="in_progress")
    conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("wisp", "cmmc-l1"), required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, default=Path(__file__).resolve().parent / "evidence")
    args = parser.parse_args()
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    args.db.parent.mkdir(parents=True, exist_ok=True)
    (build_wisp if args.kind == "wisp" else build_cmmc)(args.db, args.evidence_dir)
    print(f"Sample {args.kind} database written to {args.db}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
