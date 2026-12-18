"""Tests for the read-only remaining controls collector."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from collectors.common import compute_file_sha256, verify_artifact_checksum
from collectors.remaining_controls import (
    CONTROL_MAPPINGS,
    collect_and_register,
    collect_malware_and_lsm_posture,
    collect_mfa_posture,
    collect_patch_management_posture,
    collect_remaining_controls,
    collect_tls_and_ssh_crypto_posture,
    main as remaining_collector_main,
)
from wisp_cmmc.db import get_connection
from wisp_cmmc.seed import seed_database
from wisp_cmmc.seed_scope import seed_scope_database


class RemainingControlsCollectorTests(unittest.TestCase):
    """Verify read-only MFA, TLS/SSH, patching, and malware/LSM collection."""

    def test_collect_remaining_controls_structure_and_checksum(self) -> None:
        artifact = collect_remaining_controls(timestamp="2026-12-18T01:45:00Z")
        self.assertTrue(artifact["read_only"])
        self.assertEqual(artifact["collector"], "remaining_controls")
        self.assertEqual(tuple(artifact["control_mappings"]), CONTROL_MAPPINGS)
        self.assertTrue(verify_artifact_checksum(artifact))

        payload = artifact["payload"]
        self.assertIn("mfa_posture", payload)
        self.assertIn("tls_and_ssh_crypto", payload)
        self.assertIn("patch_management", payload)
        self.assertIn("malware_and_lsm_protection", payload)

        payload["mfa_posture"]["mfa_configured_in_pam"] = not payload["mfa_posture"][
            "mfa_configured_in_pam"
        ]
        self.assertFalse(verify_artifact_checksum(artifact))

    def test_synthetic_configs_for_all_four_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pam_dir = tmp / "pam.d"
            pam_dir.mkdir()
            (pam_dir / "sudo").write_text("auth required pam_u2f.so\n", encoding="utf-8")
            sec_dir = tmp / "security"
            sec_dir.mkdir()
            (sec_dir / "pam_u2f.so").write_bytes(b"")

            mfa = collect_mfa_posture(pam_dir=pam_dir, pam_security_dirs=(sec_dir,))
            self.assertTrue(mfa["mfa_configured_in_pam"])
            self.assertEqual(mfa["pam_modules_referenced"]["pam_u2f"], ["sudo"])
            self.assertEqual(mfa["installed_mfa_pam_libraries"], [str(sec_dir / "pam_u2f.so")])

            sshd_cfg = tmp / "sshd_config"
            sshd_cfg.write_text(
                "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n"
                "MACs hmac-sha2-512-etm@openssh.com\n",
                encoding="utf-8",
            )
            openssl_cnf = tmp / "openssl.cnf"
            openssl_cnf.write_text(
                "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT:@SECLEVEL=2\n",
                encoding="utf-8",
            )
            tls = collect_tls_and_ssh_crypto_posture(
                sshd_config_path=sshd_cfg,
                sshd_dropin_dir=tmp / "missing_sshd_d",
                ssh_config_path=tmp / "missing_ssh_config",
                ssh_dropin_dir=tmp / "missing_ssh_d",
                openssl_cnf_path=openssl_cnf,
                probe_openssl=False,
            )
            self.assertTrue(tls["sshd_config_present"])
            self.assertIn("aes256-gcm@openssh.com", tls["sshd_crypto_settings"]["Ciphers"])
            self.assertEqual(tls["openssl_tls_settings"]["MinProtocol"], "TLSv1.2")

            apt_d = tmp / "apt.conf.d"
            apt_d.mkdir()
            (apt_d / "20auto-upgrades").write_text(
                'APT::Periodic::Update-Package-Lists "1";\n'
                'APT::Periodic::Unattended-Upgrade "1";\n',
                encoding="utf-8",
            )
            os_rel = tmp / "os-release"
            os_rel.write_text('PRETTY_NAME="Ubuntu 26.10"\n', encoding="utf-8")
            stamp = tmp / "update-success-stamp"
            stamp.touch()

            patch_info = collect_patch_management_posture(
                apt_conf_dir=apt_d,
                apt_update_stamp=stamp,
                os_release_path=os_rel,
                probe_system=False,
            )
            self.assertEqual(
                patch_info["apt_periodic_and_unattended_settings"]["APT::Periodic::Unattended-Upgrade"],
                "1",
            )
            self.assertEqual(patch_info["os_pretty_name"], "Ubuntu 26.10")
            self.assertIsNotNone(patch_info["last_apt_periodic_update_utc"])

            freshclam = tmp / "freshclam.conf"
            freshclam.write_text("Checks 24\nDatabaseMirror database.clamav.net\n", encoding="utf-8")
            lsm = tmp / "lsm"
            lsm.write_text("lockdown,capability,yama,apparmor\n", encoding="utf-8")
            aa = tmp / "aa_enabled"
            aa.write_text("Y\n", encoding="utf-8")

            malware = collect_malware_and_lsm_posture(
                freshclam_conf_path=freshclam,
                lsm_path=lsm,
                apparmor_enabled_path=aa,
                probe_services=False,
            )
            self.assertTrue(malware["freshclam_conf_readable"])
            self.assertEqual(malware["freshclam_settings"]["Checks"], "24")
            self.assertIn("apparmor", malware["kernel_active_lsms"])
            self.assertTrue(malware["apparmor_kernel_enabled"])

    def test_collect_and_register_and_cli_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "remaining.db"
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
                    self.assertEqual(row["collector_name"], "remaining_controls")
                    self.assertEqual(row["sha256"], reg.collection.file_sha256)
                    self.assertEqual(row["asset_code"], "AST-LOCAL-HOST")
            finally:
                conn.close()

            no_db_dir = tmp / "nodb"
            self.assertEqual(remaining_collector_main(["--stdout-only"]), 0)
            self.assertEqual(
                remaining_collector_main(["--no-db", "--output-dir", str(no_db_dir)]),
                0,
            )
            files = list(no_db_dir.glob("remaining_controls_*.json"))
            self.assertEqual(len(files), 1)
            loaded = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertTrue(verify_artifact_checksum(loaded))


if __name__ == "__main__":
    unittest.main()
