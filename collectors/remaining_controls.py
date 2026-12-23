"""Read-only collector for remaining technical controls (MFA, TLS/SSH, patching, malware/LSM).

Strictly inspects local PAM MFA indicators, SSH/OpenSSL cryptographic settings,
OS/package patch management posture, and malware/LSM protection status without
modifying any system settings. Writes a timestamped JSON artifact and .sha256
sidecar to artifacts/ and optionally registers linked rows in evidence_artifacts.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from collectors.common import (
    normalize_service_status,
    DEFAULT_OUTPUT_DIR,
    CollectionResult,
    compute_canonical_sha256,
    read_text_safe,
    run_readonly_cmd,
    utc_now_iso,
    write_collector_artifact,
)

CONTROL_MAPPINGS = (
    "IA.L2-3.5.3",
    "SC.L2-3.13.8",
    "SI.L1-3.14.1",
    "SI.L1-3.14.2",
)

MFA_PAM_MODULES = (
    "pam_u2f",
    "pam_google_authenticator",
    "pam_oath",
    "pam_pkcs11",
    "pam_duo",
    "pam_sss",
    "pam_fprintd",
)

STRONG_MFA_MODULES = (
    "pam_u2f",
    "pam_google_authenticator",
    "pam_oath",
    "pam_pkcs11",
    "pam_duo",
)

DEFAULT_PAM_SECURITY_DIRS = (
    Path("/usr/lib/x86_64-linux-gnu/security"),
    Path("/usr/lib/aarch64-linux-gnu/security"),
    Path("/usr/lib/security"),
    Path("/lib/x86_64-linux-gnu/security"),
    Path("/lib/security"),
)


@dataclass(frozen=True)
class RemainingControlsRegistration:
    """Combined file artifact and SQLite registration summary."""

    collection: CollectionResult
    digest_path: Path
    linked_controls: tuple[str, ...]
    records_written: int


def collect_mfa_posture(
    *,
    pam_dir: Path = Path("/etc/pam.d"),
    pam_security_dirs: Sequence[Path] = DEFAULT_PAM_SECURITY_DIRS,
) -> dict[str, Any]:
    """Inspect PAM configuration and installed modules for MFA indicators (IA.L2-3.5.3)."""
    pam_files_scanned: list[str] = []
    detected_in_pam: dict[str, list[str]] = {mod: [] for mod in MFA_PAM_MODULES}

    if pam_dir.is_dir():
        try:
            for entry in sorted(pam_dir.iterdir(), key=lambda p: p.name):
                if not entry.is_file():
                    continue
                content = read_text_safe(entry)
                if content is None:
                    continue
                pam_files_scanned.append(entry.name)
                for raw_line in content.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    for mod in MFA_PAM_MODULES:
                        if mod in line and entry.name not in detected_in_pam[mod]:
                            detected_in_pam[mod].append(entry.name)
        except OSError:
            pass

    installed_module_files: list[str] = []
    for sec_dir in pam_security_dirs:
        if not sec_dir.is_dir():
            continue
        try:
            for mod in MFA_PAM_MODULES:
                candidate = sec_dir / f"{mod}.so"
                if candidate.is_file():
                    installed_module_files.append(str(candidate))
        except OSError:
            pass

    tools_available = {
        tool: shutil.which(tool) is not None
        for tool in ("pamu2fcfg", "fido2-token", "google-authenticator", "ykman")
    }
    mfa_configured_in_pam = any(bool(detected_in_pam[mod]) for mod in STRONG_MFA_MODULES)

    return {
        "mfa_configured_in_pam": mfa_configured_in_pam,
        "pam_files_scanned_count": len(pam_files_scanned),
        "pam_modules_referenced": {
            mod: files for mod, files in detected_in_pam.items() if files
        },
        "installed_mfa_pam_libraries": sorted(set(installed_module_files)),
        "mfa_cli_tools_available": tools_available,
    }


def _parse_ssh_crypto_directives(paths: Sequence[Path]) -> tuple[list[str], dict[str, str]]:
    """Extract cryptographic and auth directives from readable SSH config files."""
    target_keys = {
        "ciphers": "Ciphers",
        "macs": "MACs",
        "kexalgorithms": "KexAlgorithms",
        "hostkeyalgorithms": "HostKeyAlgorithms",
        "protocol": "Protocol",
        "permitrootlogin": "PermitRootLogin",
        "passwordauthentication": "PasswordAuthentication",
        "pubkeyauthentication": "PubkeyAuthentication",
    }
    readable: list[str] = []
    settings: dict[str, str] = {}
    for cfg in paths:
        content = read_text_safe(cfg)
        if content is None:
            continue
        readable.append(str(cfg))
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            canonical = target_keys.get(parts[0].lower())
            if canonical and canonical not in settings:
                settings[canonical] = parts[1].strip()
    return readable, settings


def collect_tls_and_ssh_crypto_posture(
    *,
    sshd_config_path: Path = Path("/etc/ssh/sshd_config"),
    sshd_dropin_dir: Path = Path("/etc/ssh/sshd_config.d"),
    ssh_config_path: Path = Path("/etc/ssh/ssh_config"),
    ssh_dropin_dir: Path = Path("/etc/ssh/ssh_config.d"),
    openssl_cnf_path: Path = Path("/etc/ssl/openssl.cnf"),
    probe_openssl: bool = True,
) -> dict[str, Any]:
    """Inspect SSH cipher/protocol config and OpenSSL TLS settings (SC.L2-3.13.8)."""
    sshd_paths = [sshd_config_path]
    if sshd_dropin_dir.is_dir():
        try:
            sshd_paths.extend(sorted(sshd_dropin_dir.glob("*.conf")))
        except OSError:
            pass
    sshd_readable, sshd_settings = _parse_ssh_crypto_directives(sshd_paths)

    ssh_client_paths = [ssh_config_path]
    if ssh_dropin_dir.is_dir():
        try:
            ssh_client_paths.extend(sorted(ssh_dropin_dir.glob("*.conf")))
        except OSError:
            pass
    ssh_client_readable, ssh_client_settings = _parse_ssh_crypto_directives(ssh_client_paths)

    openssl_version: str | None = None
    if probe_openssl:
        ossl_cmd = run_readonly_cmd(["openssl", "version"])
        if ossl_cmd.get("available") and ossl_cmd.get("returncode") == 0:
            openssl_version = ossl_cmd.get("stdout")

    openssl_cnf_text = read_text_safe(openssl_cnf_path)
    openssl_tls_settings: dict[str, str] = {}
    if openssl_cnf_text is not None:
        wanted = {"MinProtocol", "MaxProtocol", "CipherString", "Ciphersuites", "Options"}
        for raw_line in openssl_cnf_text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            k, v = [part.strip() for part in line.split("=", 1)]
            if k in wanted and k not in openssl_tls_settings:
                openssl_tls_settings[k] = v

    return {
        "sshd_config_present": bool(sshd_readable),
        "sshd_readable_files": sshd_readable,
        "sshd_crypto_settings": sshd_settings,
        "ssh_client_readable_files": ssh_client_readable,
        "ssh_client_crypto_settings": ssh_client_settings,
        "openssl_version": openssl_version,
        "openssl_cnf_readable": openssl_cnf_text is not None,
        "openssl_tls_settings": openssl_tls_settings,
    }


def collect_patch_management_posture(
    *,
    apt_conf_dir: Path = Path("/etc/apt/apt.conf.d"),
    apt_update_stamp: Path = Path("/var/lib/apt/periodic/update-success-stamp"),
    os_release_path: Path = Path("/etc/os-release"),
    probe_system: bool = True,
) -> dict[str, Any]:
    """Inspect OS patch status and unattended-upgrades configuration (SI.L1-3.14.1)."""
    periodic_settings: dict[str, str] = {}
    unattended_files: list[str] = []
    if apt_conf_dir.is_dir():
        try:
            for cfg in sorted(apt_conf_dir.iterdir(), key=lambda p: p.name):
                if not cfg.is_file():
                    continue
                if not any(tok in cfg.name for tok in ("periodic", "auto-upgrades", "unattended")):
                    continue
                text = read_text_safe(cfg)
                if text is None:
                    continue
                unattended_files.append(str(cfg))
                for match in re.finditer(
                    r'(APT::Periodic::[A-Za-z0-9_-]+|Unattended-Upgrade::[A-Za-z0-9_-]+)\s+"([^"]*)";',
                    text,
                ):
                    periodic_settings[match.group(1)] = match.group(2)
        except OSError:
            pass

    last_apt_update_utc: str | None = None
    if apt_update_stamp.exists():
        try:
            mtime = apt_update_stamp.stat().st_mtime
            last_apt_update_utc = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except OSError:
            pass

    unattended_service_status: str | None = None
    pending_upgrades_count: int | None = None
    if probe_system:
        svc = run_readonly_cmd(["systemctl", "is-active", "unattended-upgrades"])
        if svc.get("available"):
            unattended_service_status = normalize_service_status(svc)

        apt_sim = run_readonly_cmd(["apt-get", "-s", "-qq", "upgrade"], timeout=5.0)
        if apt_sim.get("available") and apt_sim.get("returncode") == 0:
            stdout = apt_sim.get("stdout", "")
            pending_upgrades_count = sum(
                1 for line in stdout.splitlines() if line.startswith("Inst ")
            )

    os_pretty_name: str | None = None
    os_text = read_text_safe(os_release_path)
    if os_text is not None:
        for line in os_text.splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty_name = line.split("=", 1)[1].strip().strip('"')
                break

    return {
        "os_pretty_name": os_pretty_name,
        "kernel_release": platform.release(),
        "unattended_upgrades_service_status": unattended_service_status,
        "apt_config_files": unattended_files,
        "apt_periodic_and_unattended_settings": periodic_settings,
        "last_apt_periodic_update_utc": last_apt_update_utc,
        "simulated_pending_upgrades_count": pending_upgrades_count,
    }


def collect_malware_and_lsm_posture(
    *,
    freshclam_conf_path: Path = Path("/etc/clamav/freshclam.conf"),
    lsm_path: Path = Path("/sys/kernel/security/lsm"),
    apparmor_enabled_path: Path = Path("/sys/module/apparmor/parameters/enabled"),
    probe_services: bool = True,
) -> dict[str, Any]:
    """Inspect ClamAV/malware tooling and AppArmor/LSM status (SI.L1-3.14.2)."""
    service_status: dict[str, str | None] = {
        "clamav-daemon": None,
        "clamav-freshclam": None,
        "apparmor": None,
    }
    if probe_services:
        for svc in service_status:
            probe = run_readonly_cmd(["systemctl", "is-active", svc])
            if probe.get("available"):
                service_status[svc] = normalize_service_status(probe)

    tools_available = {
        tool: shutil.which(tool) is not None
        for tool in ("clamscan", "clamdscan", "freshclam", "rkhunter", "chkrootkit", "aa-status")
    }

    freshclam_text = read_text_safe(freshclam_conf_path)
    freshclam_settings: dict[str, str] = {}
    if freshclam_text is not None:
        for raw_line in freshclam_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0] in {"Checks", "DatabaseMirror", "UpdateLogFile"}:
                freshclam_settings[parts[0]] = parts[1].strip()

    lsm_raw = read_text_safe(lsm_path, max_bytes=512)
    active_lsms = (
        [item.strip() for item in lsm_raw.strip().split(",") if item.strip()]
        if lsm_raw is not None
        else []
    )

    aa_enabled_raw = read_text_safe(apparmor_enabled_path, max_bytes=32)
    apparmor_kernel_enabled: bool | None = None
    if aa_enabled_raw is not None:
        apparmor_kernel_enabled = aa_enabled_raw.strip().upper() in {"Y", "1", "TRUE"}

    return {
        "service_status": service_status,
        "malware_and_security_tools": tools_available,
        "freshclam_conf_readable": freshclam_text is not None,
        "freshclam_settings": freshclam_settings,
        "kernel_active_lsms": active_lsms,
        "apparmor_kernel_enabled": apparmor_kernel_enabled,
        "clamav_or_av_active": any(
            service_status[s] == "active" for s in ("clamav-daemon", "clamav-freshclam")
        ),
    }


def collect_remaining_controls(timestamp: str | None = None) -> dict[str, Any]:
    """Gather read-only indicators for IA.L2-3.5.3, SC.L2-3.13.8, SI.L1-3.14.1, and SI.L1-3.14.2."""
    ts = timestamp or utc_now_iso()
    payload = {
        "mfa_posture": collect_mfa_posture(),
        "tls_and_ssh_crypto": collect_tls_and_ssh_crypto_posture(),
        "patch_management": collect_patch_management_posture(),
        "malware_and_lsm_protection": collect_malware_and_lsm_posture(),
    }
    sha256_hex = compute_canonical_sha256(payload)
    return {
        "schema_version": "1.0",
        "collector": "remaining_controls",
        "read_only": True,
        "timestamp": ts,
        "control_mappings": list(CONTROL_MAPPINGS),
        "sha256": sha256_hex,
        "payload": payload,
    }


def write_remaining_controls_artifact(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    artifact: dict[str, Any] | None = None,
) -> CollectionResult:
    """Write the timestamped remaining-controls JSON artifact to disk."""
    data = artifact if artifact is not None else collect_remaining_controls()
    return write_collector_artifact(
        artifact=data,
        output_dir=output_dir,
        prefix="remaining_controls",
    )


def collect_and_register(
    db_path: str | Path | None = None,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    schema_path: str | Path | None = None,
    control_ids: Sequence[str] | None = None,
    asset_id: str | None = None,
) -> RemainingControlsRegistration:
    """Write JSON + .sha256 sidecar and register linked evidence_artifacts rows."""
    from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, init_db
    from wisp_cmmc.ingest import record_evidence_artifact, write_sha256_sidecar

    if control_ids is not None or asset_id is not None:
        # Validate requested links before writing any artifact files.
        from wisp_cmmc.db import DEFAULT_DB_PATH as _DDB, DEFAULT_SCHEMA_PATH as _DSCH, init_db as _init
        from wisp_cmmc.ingest import validate_control_codes, _resolve_asset_pk
        from wisp_cmmc.seed import seed_controls as _seed

        _conn = _init(
            db_path=DEFAULT_DB_PATH if db_path is None else db_path,
            schema_path=DEFAULT_SCHEMA_PATH if schema_path is None else schema_path,
        )
        try:
            if _conn.execute("SELECT COUNT(*) FROM controls;").fetchone()[0] == 0:
                _seed(_conn)
            if control_ids is not None:
                validate_control_codes(_conn, control_ids)
            _resolve_asset_pk(_conn, asset_id)
        finally:
            _conn.close()

    artifact = collect_remaining_controls()
    collection = write_remaining_controls_artifact(output_dir=output_dir, artifact=artifact)
    digest_path = write_sha256_sidecar(collection.artifact_path, collection.file_sha256)

    target_db = DEFAULT_DB_PATH if db_path is None else db_path
    target_schema = DEFAULT_SCHEMA_PATH if schema_path is None else schema_path

    conn = init_db(db_path=target_db, schema_path=target_schema)
    try:
        resolved_asset_id = asset_id
        if resolved_asset_id is None:
            local_row = conn.execute(
                "SELECT asset_id FROM assets WHERE asset_id = 'AST-LOCAL-HOST';"
            ).fetchone()
            if local_row is not None:
                resolved_asset_id = str(local_row["asset_id"])

        ingestion = record_evidence_artifact(
            conn=conn,
            collection=collection,
            digest_path=digest_path,
            control_ids=control_ids,
            asset_id=resolved_asset_id,
        )
    finally:
        conn.close()

    return RemainingControlsRegistration(
        collection=collection,
        digest_path=digest_path,
        linked_controls=ingestion.linked_controls,
        records_written=ingestion.records_written,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the remaining controls collector."""
    from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH

    parser = argparse.ArgumentParser(
        description="Read-only collector for MFA, TLS/SSH crypto, patching, and malware/LSM posture."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for JSON and .sha256 artifacts (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help=f"Path to SQLite schema file (default: {DEFAULT_SCHEMA_PATH})",
    )
    parser.add_argument(
        "--controls",
        type=str,
        default=None,
        help="Optional comma-separated control IDs to link instead of defaults.",
    )
    parser.add_argument(
        "--asset-id",
        type=str,
        default=None,
        help="Optional assets.asset_id to link (defaults to AST-LOCAL-HOST if present).",
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="Only write JSON and .sha256 files without writing to SQLite.",
    )
    parser.add_argument(
        "--stdout-only",
        action="store_true",
        help="Print JSON artifact to stdout without writing files or DB records.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the read-only remaining controls collector."""
    args = parse_args(argv)
    if args.stdout_only:
        print(json.dumps(collect_remaining_controls(), indent=2))
        return 0

    if args.no_db:
        from wisp_cmmc.ingest import write_sha256_sidecar

        collection = write_remaining_controls_artifact(output_dir=args.output_dir)
        digest_path = write_sha256_sidecar(collection.artifact_path, collection.file_sha256)
        print(f"Artifact saved:   {collection.artifact_path}")
        print(f"Digest saved:     {digest_path}")
        print(f"File SHA-256:     {collection.file_sha256}")
        print(f"Payload SHA-256:  {collection.payload_sha256}")
        return 0

    control_ids = (
        [c.strip() for c in args.controls.split(",") if c.strip()]
        if args.controls
        else None
    )
    try:
        reg = collect_and_register(
            db_path=args.db,
            output_dir=args.output_dir,
            schema_path=args.schema,
            control_ids=control_ids,
            asset_id=args.asset_id,
        )
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2
    linked = ", ".join(reg.linked_controls) if reg.linked_controls else "none"
    print(f"Artifact saved:   {reg.collection.artifact_path}")
    print(f"Digest saved:     {reg.digest_path}")
    print(f"File SHA-256:     {reg.collection.file_sha256}")
    print(f"Payload SHA-256:  {reg.collection.payload_sha256}")
    print(f"Linked controls:  {linked}")
    print(f"DB rows written:  {reg.records_written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
