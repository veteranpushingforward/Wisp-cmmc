"""Shared read-only collector utilities for hashing, command probing, and artifacts."""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[1] / "artifacts"


@dataclass(frozen=True)
class CollectionResult:
    """Result metadata returned after writing a collector artifact."""

    artifact_path: Path
    timestamp: str
    payload_sha256: str
    file_sha256: str
    artifact: dict[str, Any]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_canonical_sha256(data: Any) -> str:
    """Compute a deterministic SHA-256 hex digest for JSON-serializable data."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_file_sha256(path: Path) -> str:
    """Compute the SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact_checksum(artifact: dict[str, Any]) -> bool:
    """Verify that the artifact's sha256 matches its canonical payload digest."""
    expected = artifact.get("sha256")
    payload = artifact.get("payload")
    if not isinstance(expected, str) or payload is None:
        return False
    return expected == compute_canonical_sha256(payload)


def read_text_safe(path: Path, max_bytes: int = 65536) -> str | None:
    """Read a UTF-8 text file safely without failing on missing or restricted files."""
    try:
        if not path.is_file():
            return None
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read(max_bytes)
    except OSError:
        return None


def run_readonly_cmd(args: list[str], timeout: float = 3.0) -> dict[str, Any]:
    """Run a read-only command safely with shell disabled."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "available": True,
            "returncode": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
        }
    except FileNotFoundError:
        return {"available": False, "reason": "command_not_found"}
    except PermissionError:
        return {"available": False, "reason": "permission_denied"}
    except subprocess.TimeoutExpired:
        return {"available": False, "reason": "timeout"}
    except OSError as exc:
        return {"available": False, "reason": str(exc)}


def write_collector_artifact(
    artifact: dict[str, Any],
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    prefix: str | None = None,
) -> CollectionResult:
    """Write a timestamped JSON artifact and compute its file SHA-256."""
    timestamp = str(artifact["timestamp"])
    compact_ts = timestamp.replace("-", "").replace(":", "")
    name_prefix = prefix or str(artifact.get("collector", "artifact"))
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = output_dir / f"{name_prefix}_{compact_ts}.json"

    serialized = json.dumps(artifact, indent=2, sort_keys=False) + "\n"
    artifact_path.write_text(serialized, encoding="utf-8")
    file_sha256 = compute_file_sha256(artifact_path)

    return CollectionResult(
        artifact_path=artifact_path,
        timestamp=timestamp,
        payload_sha256=str(artifact["sha256"]),
        file_sha256=file_sha256,
        artifact=artifact,
    )
