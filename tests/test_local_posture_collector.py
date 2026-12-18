"""Tests for the read-only local posture collector."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from collectors.local_posture import (
    collect_local_posture,
    compute_file_sha256,
    main as collector_main,
    verify_artifact_checksum,
    write_posture_artifact,
)


class LocalPostureCollectorTests(unittest.TestCase):
    """Verify read-only posture collection, timestamping, and SHA-256 verification."""

    def test_collect_local_posture_structure_and_checksum(self) -> None:
        artifact = collect_local_posture(timestamp="2026-12-18T00:31:27Z")
        self.assertTrue(artifact["read_only"])
        self.assertEqual(artifact["collector"], "local_posture")
        self.assertEqual(artifact["timestamp"], "2026-12-18T00:31:27Z")
        self.assertEqual(len(artifact["sha256"]), 64)
        self.assertTrue(verify_artifact_checksum(artifact))

        # Tampering with payload invalidates checksum
        artifact["payload"]["system_identity"]["hostname"] = "tampered-host"
        self.assertFalse(verify_artifact_checksum(artifact))

    def test_write_posture_artifact_creates_timestamped_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "evidence"
            artifact = collect_local_posture(timestamp="2026-12-18T00:31:27Z")
            result = write_posture_artifact(output_dir=out_dir, artifact=artifact)

            self.assertTrue(result.artifact_path.is_file())
            self.assertEqual(
                result.artifact_path.name,
                "local_posture_20261218T003127Z.json",
            )
            self.assertEqual(result.file_sha256, compute_file_sha256(result.artifact_path))

            loaded = json.loads(result.artifact_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["sha256"], result.payload_sha256)
            self.assertTrue(verify_artifact_checksum(loaded))

    def test_collector_cli_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "out"
            exit_code = collector_main(["--output-dir", str(out_dir)])
            self.assertEqual(exit_code, 0)
            files = list(out_dir.glob("local_posture_*.json"))
            self.assertEqual(len(files), 1)
            loaded = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertTrue(verify_artifact_checksum(loaded))


if __name__ == "__main__":
    unittest.main()
