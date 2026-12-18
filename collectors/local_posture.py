"""Read-only local host posture collector for WISP / CMMC evidence gathering.

This collector strictly reads local system metadata and configuration files
without modifying any system settings or state.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
from pathlib import Path
from typing import Any

from collectors.common import (
    DEFAULT_OUTPUT_DIR,
    CollectionResult,
    compute_canonical_sha256,
    compute_file_sha256,
    read_text_safe,
    run_readonly_cmd,
    utc_now_iso,
    verify_artifact_checksum,
    write_collector_artifact,
)

CONTROL_MAPPINGS = (
    "AC.L2-3.1.12",
    "AU.L2-3.3.1",
    "CM.L2-3.4.1",
    "CM.L2-3.4.6",
    "SC.L1-3.13.1",
)

_read_text_safe = read_text_safe
_run_readonly_cmd = run_readonly_cmd


def _parse_key_value_file(text: str, separator: str = "=") -> dict[str, str]:
    """Parse simple KEY=VALUE config lines, ignoring comments and blanks."""
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or separator not in line:
            continue
        key, value = line.split(separator, 1)
        parsed[key.strip()] = value.strip().strip('"').strip("'")
    return parsed


def collect_system_identity() -> dict[str, Any]:
    """Collect read-only host and OS identification attributes."""
    os_release_text = _read_text_safe(Path("/etc/os-release"))
    os_release = _parse_key_value_file(os_release_text) if os_release_text else {}
    return {
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "os_pretty_name": os_release.get("PRETTY_NAME"),
        "os_id": os_release.get("ID"),
        "os_version_id": os_release.get("VERSION_ID"),
    }


def collect_ssh_posture() -> dict[str, Any]:
    """Inspect SSH daemon configuration in read-only mode if readable."""
    target_keys = {
        "permitrootlogin": "PermitRootLogin",
        "passwordauthentication": "PasswordAuthentication",
        "pubkeyauthentication": "PubkeyAuthentication",
        "x11forwarding": "X11Forwarding",
        "maxauthtries": "MaxAuthTries",
        "loglevel": "LogLevel",
    }
    config_paths = [Path("/etc/ssh/sshd_config")]
    drop_in_dir = Path("/etc/ssh/sshd_config.d")
    if drop_in_dir.is_dir():
        try:
            config_paths.extend(sorted(drop_in_dir.glob("*.conf")))
        except OSError:
            pass

    settings: dict[str, str] = {}
    readable_files: list[str] = []
    for cfg in config_paths:
        content = _read_text_safe(cfg)
        if content is None:
            continue
        readable_files.append(str(cfg))
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            canonical_key = target_keys.get(parts[0].lower())
            if canonical_key and canonical_key not in settings:
                settings[canonical_key] = parts[1].strip()

    return {
        "readable_config_files": readable_files,
        "settings": settings,
    }


def collect_password_and_umask_policy() -> dict[str, Any]:
    """Read password aging and default umask settings from /etc/login.defs."""
    login_defs = _read_text_safe(Path("/etc/login.defs"))
    if login_defs is None:
        return {"readable": False, "settings": {}}

    wanted = {"PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE", "UMASK", "ENCRYPT_METHOD"}
    settings: dict[str, str] = {}
    for raw_line in login_defs.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] in wanted:
            settings[parts[0]] = parts[1].strip()
    return {"readable": True, "settings": settings}


def collect_sysctl_posture() -> dict[str, str | None]:
    """Read selected kernel security parameters directly from /proc/sys."""
    proc_params = {
        "kernel.randomize_va_space": Path("/proc/sys/kernel/randomize_va_space"),
        "net.ipv4.ip_forward": Path("/proc/sys/net/ipv4/ip_forward"),
        "net.ipv4.tcp_syncookies": Path("/proc/sys/net/ipv4/tcp_syncookies"),
        "net.ipv4.conf.all.accept_redirects": Path(
            "/proc/sys/net/ipv4/conf/all/accept_redirects"
        ),
        "net.ipv4.conf.all.send_redirects": Path(
            "/proc/sys/net/ipv4/conf/all/send_redirects"
        ),
    }
    results: dict[str, str | None] = {}
    for key, proc_path in proc_params.items():
        value = _read_text_safe(proc_path, max_bytes=128)
        results[key] = value.strip() if value is not None else None
    return results


def collect_firewall_and_logging_posture() -> dict[str, Any]:
    """Perform non-privileged, read-only checks on firewall and audit logging state."""
    iptables_names = _read_text_safe(Path("/proc/net/ip_tables_names"), max_bytes=4096)
    ufw_conf = _read_text_safe(Path("/etc/ufw/ufw.conf"), max_bytes=4096)
    ufw_parsed = _parse_key_value_file(ufw_conf) if ufw_conf else {}

    log_paths = [
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/audit/audit.log",
        "/var/log/syslog",
    ]
    present_logs = {p: os.path.exists(p) for p in log_paths}

    systemd_journal = _run_readonly_cmd(["systemctl", "is-active", "systemd-journald"])

    return {
        "ufw_enabled_config": ufw_parsed.get("ENABLED"),
        "proc_ip_tables_names": (
            [line.strip() for line in iptables_names.splitlines() if line.strip()]
            if iptables_names is not None
            else None
        ),
        "log_files_present": present_logs,
        "systemd_journald_status": (
            systemd_journal.get("stdout") if systemd_journal.get("available") else None
        ),
    }


def collect_local_posture(timestamp: str | None = None) -> dict[str, Any]:
    """Gather read-only local posture data and wrap it with timestamp and SHA-256."""
    ts = timestamp or utc_now_iso()
    payload = {
        "system_identity": collect_system_identity(),
        "ssh_posture": collect_ssh_posture(),
        "password_and_umask_policy": collect_password_and_umask_policy(),
        "kernel_sysctl": collect_sysctl_posture(),
        "firewall_and_logging": collect_firewall_and_logging_posture(),
    }
    sha256_hex = compute_canonical_sha256(payload)
    return {
        "schema_version": "1.0",
        "collector": "local_posture",
        "read_only": True,
        "timestamp": ts,
        "control_mappings": list(CONTROL_MAPPINGS),
        "sha256": sha256_hex,
        "payload": payload,
    }


def write_posture_artifact(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    artifact: dict[str, Any] | None = None,
) -> CollectionResult:
    """Write a timestamped JSON posture artifact and return its SHA-256 checksums."""
    data = artifact if artifact is not None else collect_local_posture()
    return write_collector_artifact(
        artifact=data,
        output_dir=output_dir,
        prefix="local_posture",
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the local posture collector."""
    parser = argparse.ArgumentParser(
        description="Read-only local posture collector producing a timestamped JSON artifact with SHA-256."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory where the JSON artifact will be written (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--stdout-only",
        action="store_true",
        help="Print the JSON artifact to stdout without writing a file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the read-only local posture collector."""
    args = parse_args(argv)
    artifact = collect_local_posture()
    if args.stdout_only:
        print(json.dumps(artifact, indent=2))
        return 0

    result = write_posture_artifact(output_dir=args.output_dir, artifact=artifact)
    print(f"Artifact written: {result.artifact_path}")
    print(f"Timestamp:        {result.timestamp}")
    print(f"Payload SHA-256:  {result.payload_sha256}")
    print(f"File SHA-256:     {result.file_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
