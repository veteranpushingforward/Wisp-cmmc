"""Tests for the read-only access, auth, audit, and encryption collector."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from collectors.access_and_audit import (
    CONTROL_MAPPINGS,
    collect_access_and_audit,
    collect_account_aging_and_lockout,
    collect_and_register,
    collect_audit_and_log_retention,
    collect_disk_and_encryption_indicators,
    collect_sudoers_and_groups,
    main as access_collector_main,
)
from collectors.common import compute_file_sha256, verify_artifact_checksum
from wisp_cmmc.db import get_connection
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import seed_scope_database


class AccessAndAuditCollectorTests(unittest.TestCase):
    """Verify read-only access/audit posture inspection and evidence registration."""

    def test_collect_access_and_audit_structure_and_checksum(self) -> None:
        artifact = collect_access_and_audit(timestamp="2026-12-18T00:45:00Z")
        self.assertTrue(artifact["read_only"])
        self.assertEqual(artifact["collector"], "access_and_audit")
        self.assertEqual(artifact["timestamp"], "2026-12-18T00:45:00Z")
        self.assertEqual(tuple(artifact["control_mappings"]), CONTROL_MAPPINGS)
        self.assertTrue(verify_artifact_checksum(artifact))

        payload = artifact["payload"]
        self.assertIn("sudoers_and_groups", payload)
        self.assertIn("account_aging_and_lockout", payload)
        self.assertIn("audit_and_log_retention", payload)
        self.assertIn("disk_and_encryption", payload)

        # Tampering invalidates SHA-256 checksum
        payload["disk_and_encryption"]["fips_enabled"] = True
        self.assertFalse(verify_artifact_checksum(artifact))

    def test_synthetic_sudoers_groups_and_lockout_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            passwd_file = tmp / "passwd"
            passwd_file.write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
                encoding="utf-8",
            )
            group_file = tmp / "group"
            group_file.write_text(
                "root:x:0:\n"
                "sudo:x:27:alice\n"
                "docker:x:999:alice,bob\n"
                "users:x:100:\n",
                encoding="utf-8",
            )
            sudoers_file = tmp / "sudoers"
            sudoers_file.write_text(
                "Defaults env_reset\n"
                "%sudo ALL=(ALL:ALL) ALL\n",
                encoding="utf-8",
            )
            sudoers_d = tmp / "sudoers.d"
            sudoers_d.mkdir()
            (sudoers_d / "README").write_text("ignored\n", encoding="utf-8")
            (sudoers_d / "10-ci").write_text(
                "ci ALL=(ALL) NOPASSWD: /usr/bin/systemctl status *\n",
                encoding="utf-8",
            )

            sg = collect_sudoers_and_groups(
                passwd_path=passwd_file,
                group_path=group_file,
                sudoers_path=sudoers_file,
                sudoers_dir=sudoers_d,
            )
            self.assertTrue(sg["passwd_readable"])
            self.assertEqual(sg["total_accounts"], 3)
            self.assertEqual(sg["uid_zero_accounts"], ["root"])
            self.assertEqual(sg["interactive_account_count"], 2)
            self.assertEqual(sg["privileged_group_memberships"]["sudo"], ["alice"])
            self.assertEqual(sg["privileged_group_memberships"]["docker"], ["alice", "bob"])
            self.assertEqual(sg["sudoers"]["rule_count"], 2)
            self.assertEqual(sg["sudoers"]["nopasswd_rule_count"], 1)
            self.assertEqual(sg["sudoers"]["defaults_directives"], ["Defaults env_reset"])

            login_defs = tmp / "login.defs"
            login_defs.write_text(
                "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nUMASK 027\nENCRYPT_METHOD SHA512\n",
                encoding="utf-8",
            )
            faillock = tmp / "faillock.conf"
            faillock.write_text("deny = 5\nunlock_time = 900\neven_deny_root\n", encoding="utf-8")
            pwquality = tmp / "pwquality.conf"
            pwquality.write_text("minlen = 14\ndcredit = -1\nenforce_for_root\n", encoding="utf-8")
            pam_auth = tmp / "common-auth"
            pam_auth.write_text(
                "auth required pam_faillock.so preauth\n"
                "auth required pam_unix.so\n",
                encoding="utf-8",
            )

            aging = collect_account_aging_and_lockout(
                login_defs_path=login_defs,
                faillock_path=faillock,
                pwquality_path=pwquality,
                pam_auth_paths=(pam_auth,),
                pam_password_paths=(),
            )
            self.assertEqual(aging["login_defs"]["settings"]["PASS_MAX_DAYS"], "90")
            self.assertEqual(aging["faillock"]["settings"]["deny"], "5")
            self.assertTrue(aging["faillock"]["settings"]["even_deny_root"])
            self.assertEqual(aging["pwquality"]["settings"]["minlen"], "14")
            self.assertTrue(aging["pwquality"]["settings"]["enforce_for_root"])
            self.assertTrue(aging["pam"]["modules_detected"]["pam_faillock"])
            self.assertFalse(aging["pam"]["modules_detected"]["pam_u2f"])

    def test_synthetic_audit_retention_and_encryption_indicators(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            journald_conf = tmp / "journald.conf"
            journald_conf.write_text(
                "[Journal]\nStorage=persistent\nCompress=yes\nSystemMaxUse=500M\nMaxRetentionSec=1year\n",
                encoding="utf-8",
            )
            journald_d = tmp / "journald.conf.d"
            journald_d.mkdir()
            (journald_d / "99-override.conf").write_text("MaxRetentionSec=2year\n", encoding="utf-8")

            auditd_conf = tmp / "auditd.conf"
            auditd_conf.write_text(
                "log_file = /var/log/audit/audit.log\nmax_log_file = 50\nnum_logs = 10\ndisk_full_action = SYSLOG\n",
                encoding="utf-8",
            )
            rules_d = tmp / "rules.d"
            rules_d.mkdir()
            (rules_d / "10-cmmc.rules").write_text("-w /etc/passwd -p wa -k identity\n", encoding="utf-8")

            rsyslog_conf = tmp / "rsyslog.conf"
            rsyslog_conf.write_text("*.* @@siem.internal:6514\n", encoding="utf-8")
            rsyslog_d = tmp / "rsyslog.d"
            rsyslog_d.mkdir()

            logrotate_conf = tmp / "logrotate.conf"
            logrotate_conf.write_text("weekly\nrotate 12\ncompress\n", encoding="utf-8")

            audit_data = collect_audit_and_log_retention(
                journald_conf_path=journald_conf,
                journald_dropin_dir=journald_d,
                auditd_conf_path=auditd_conf,
                audit_rules_dir=rules_d,
                rsyslog_conf_path=rsyslog_conf,
                rsyslog_dropin_dir=rsyslog_d,
                logrotate_conf_path=logrotate_conf,
                log_paths=(str(auditd_conf), str(tmp / "missing.log")),
                check_services=False,
            )
            self.assertEqual(audit_data["journald"]["settings"]["Storage"], "persistent")
            self.assertEqual(audit_data["journald"]["settings"]["MaxRetentionSec"], "2year")
            self.assertTrue(audit_data["auditd"]["config_readable"])
            self.assertEqual(audit_data["auditd"]["settings"]["num_logs"], "10")
            self.assertEqual(audit_data["auditd"]["rules_d_files"], ["10-cmmc.rules"])
            self.assertTrue(audit_data["rsyslog"]["remote_forwarding_configured"])
            self.assertEqual(audit_data["logrotate"]["settings"]["rotate"], "12")
            self.assertTrue(audit_data["log_paths_present"][str(auditd_conf)])
            self.assertFalse(audit_data["log_paths_present"][str(tmp / "missing.log")])

            crypttab = tmp / "crypttab"
            crypttab.write_text("cryptroot UUID=1234-5678 none luks,discard\n", encoding="utf-8")
            mapper_dir = tmp / "mapper"
            mapper_dir.mkdir()
            (mapper_dir / "control").touch()
            (mapper_dir / "cryptroot").touch()
            mounts = tmp / "mounts"
            mounts.write_text("/dev/mapper/cryptroot / ext4 rw,relatime 0 0\n", encoding="utf-8")
            fips = tmp / "fips_enabled"
            fips.write_text("1\n", encoding="utf-8")
            crypto_pol = tmp / "crypto_policy"
            crypto_pol.write_text("FIPS\n", encoding="utf-8")

            lsblk_payload = json.dumps(
                {
                    "blockdevices": [
                        {"name": "loop0", "type": "loop", "fstype": "squashfs", "mountpoint": "/snap/x", "size": "10M"},
                        {
                            "name": "nvme0n1p2",
                            "type": "part",
                            "fstype": "crypto_LUKS",
                            "mountpoint": None,
                            "size": "500G",
                            "children": [
                                {"name": "cryptroot", "type": "crypt", "fstype": "ext4", "mountpoint": "/", "size": "500G"}
                            ],
                        },
                    ]
                }
            )
            with patch(
                "collectors.access_and_audit.run_readonly_cmd",
                return_value={"available": True, "returncode": 0, "stdout": lsblk_payload, "stderr": ""},
            ):
                enc = collect_disk_and_encryption_indicators(
                    crypttab_path=crypttab,
                    dev_mapper_dir=mapper_dir,
                    mounts_path=mounts,
                    fips_enabled_path=fips,
                    crypto_policy_path=crypto_pol,
                    probe_lsblk=True,
                )

            self.assertTrue(enc["encryption_indicator_detected"])
            self.assertEqual(enc["loop_device_count"], 1)
            self.assertEqual(len(enc["encrypted_block_devices"]), 2)
            self.assertEqual(enc["crypttab"]["entry_count"], 1)
            self.assertEqual(enc["dev_mapper_entries"], ["cryptroot"])
            self.assertEqual(len(enc["encrypted_mount_indicators"]), 1)
            self.assertTrue(enc["fips_enabled"])
            self.assertEqual(enc["crypto_policy"], "FIPS")

    def test_collect_and_register_and_cli_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "access.db"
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
            self.assertEqual(tuple(sorted(reg.linked_controls)), tuple(sorted(CONTROL_MAPPINGS)))
            self.assertEqual(reg.records_written, len(CONTROL_MAPPINGS))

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
                self.assertEqual(len(rows), len(CONTROL_MAPPINGS))
                for row in rows:
                    self.assertEqual(row["collector_name"], "access_and_audit")
                    self.assertEqual(row["sha256"], reg.collection.file_sha256)
                    self.assertEqual(row["asset_code"], "AST-LOCAL-HOST")
            finally:
                conn.close()

            # CLI --stdout-only and --no-db modes
            no_db_dir = tmp / "nodb"
            self.assertEqual(access_collector_main(["--stdout-only"]), 0)
            self.assertEqual(
                access_collector_main(["--no-db", "--output-dir", str(no_db_dir)]),
                0,
            )
            files = list(no_db_dir.glob("access_and_audit_*.json"))
            self.assertEqual(len(files), 1)
            self.assertTrue(Path(f"{files[0]}.sha256").is_file())
            loaded = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertTrue(verify_artifact_checksum(loaded))

            # Verify CLI DB mode as well
            self.assertEqual(
                access_collector_main(
                    [
                        "--db",
                        str(db_path),
                        "--output-dir",
                        str(out_dir),
                        "--controls",
                        "AU.L2-3.3.1",
                    ]
                ),
                0,
            )


if __name__ == "__main__":
    unittest.main()
