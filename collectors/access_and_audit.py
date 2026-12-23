"""Read-only collector for access/auth posture, audit retention, and disk encryption.

Strictly inspects local access control, account aging/lockout configs,
journald/auditd/rsyslog retention settings, and disk/crypto indicators
without modifying any system settings. Writes a timestamped JSON artifact and
.sha256 sidecar to artifacts/ and optionally registers linked rows in
evidence_artifacts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass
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
    "AC.L1-3.1.1",
    "AC.L1-3.1.2",
    "AC.L2-3.1.5",
    "AU.L2-3.3.1",
    "IA.L1-3.5.1",
    "SC.L2-3.13.11",
)

PRIVILEGED_GROUPS = (
    "root",
    "sudo",
    "wheel",
    "admin",
    "adm",
    "docker",
    "lxd",
    "shadow",
    "disk",
    "staff",
)

NON_INTERACTIVE_SHELLS = (
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/sync",
)

DEFAULT_AUDIT_LOG_PATHS = (
    "/var/log/journal",
    "/var/log/audit/audit.log",
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
)


@dataclass(frozen=True)
class AccessAuditCollectionRegistration:
    """Combined file artifact and SQLite registration summary."""

    collection: CollectionResult
    digest_path: Path
    linked_controls: tuple[str, ...]
    records_written: int


def _parse_kv_config(
    text: str,
    *,
    keys: set[str] | None = None,
    case_insensitive: bool = False,
) -> dict[str, str]:
    """Parse INI-style or whitespace-separated key=value / key value settings."""
    parsed: dict[str, str] = {}
    target_keys = {k.lower() for k in keys} if (keys and case_insensitive) else keys
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
        else:
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].strip(), parts[1].strip()
        lookup = key.lower() if case_insensitive else key
        if target_keys is None or lookup in target_keys:
            parsed[key] = val
    return parsed


def _parse_flag_or_kv_config(text: str, wanted_keys: set[str]) -> dict[str, str | bool]:
    """Parse configs like faillock.conf/pwquality.conf supporting bare flags and key=val."""
    parsed: dict[str, str | bool] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            if key in wanted_keys:
                parsed[key] = val.strip()
        else:
            token = line.split()[0]
            if token in wanted_keys:
                parsed[token] = True
    return parsed


def collect_sudoers_and_groups(
    *,
    passwd_path: Path = Path("/etc/passwd"),
    group_path: Path = Path("/etc/group"),
    sudoers_path: Path = Path("/etc/sudoers"),
    sudoers_dir: Path = Path("/etc/sudoers.d"),
) -> dict[str, Any]:
    """Inspect /etc/passwd, /etc/group, and readable sudoers files in read-only mode."""
    passwd_text = read_text_safe(passwd_path, max_bytes=262144)
    total_accounts = 0
    uid_zero_accounts: list[str] = []
    interactive_accounts: list[dict[str, Any]] = []

    if passwd_text is not None:
        for line in passwd_text.splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) < 7:
                continue
            total_accounts += 1
            username, _, uid_str, gid_str, _, _, shell = fields[:7]
            try:
                uid = int(uid_str)
            except ValueError:
                uid = -1
            if uid == 0:
                uid_zero_accounts.append(username)
            if shell and shell not in NON_INTERACTIVE_SHELLS:
                interactive_accounts.append(
                    {
                        "username": username,
                        "uid": uid,
                        "gid": int(gid_str) if gid_str.isdigit() else gid_str,
                        "shell": shell,
                    }
                )

    group_text = read_text_safe(group_path, max_bytes=262144)
    privileged_memberships: dict[str, list[str]] = {}
    total_groups = 0
    if group_text is not None:
        for line in group_text.splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) < 4:
                continue
            total_groups += 1
            group_name = fields[0]
            members = [m for m in fields[3].split(",") if m]
            if group_name in PRIVILEGED_GROUPS:
                privileged_memberships[group_name] = sorted(members)

    candidate_sudoers: list[Path] = [sudoers_path]
    if sudoers_dir.is_dir():
        try:
            for entry in sorted(sudoers_dir.iterdir(), key=lambda p: p.name):
                if entry.name != "README" and not entry.name.startswith("."):
                    candidate_sudoers.append(entry)
        except OSError:
            pass

    readable_sudoers: list[str] = []
    unreadable_sudoers: list[str] = []
    nopasswd_entries = 0
    sudo_rule_count = 0
    defaults_entries: list[str] = []

    for cfg in candidate_sudoers:
        if not cfg.exists():
            continue
        content = read_text_safe(cfg, max_bytes=131072)
        if content is None:
            unreadable_sudoers.append(str(cfg))
            continue
        readable_sudoers.append(str(cfg))
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("Defaults"):
                defaults_entries.append(line)
            else:
                sudo_rule_count += 1
                if "NOPASSWD" in line:
                    nopasswd_entries += 1

    return {
        "passwd_readable": passwd_text is not None,
        "total_accounts": total_accounts,
        "uid_zero_accounts": uid_zero_accounts,
        "interactive_account_count": len(interactive_accounts),
        "interactive_accounts": interactive_accounts,
        "group_readable": group_text is not None,
        "total_groups": total_groups,
        "privileged_group_memberships": privileged_memberships,
        "sudoers": {
            "readable_files": readable_sudoers,
            "restricted_or_unreadable_files": unreadable_sudoers,
            "rule_count": sudo_rule_count,
            "nopasswd_rule_count": nopasswd_entries,
            "defaults_directives": defaults_entries,
        },
    }


def collect_account_aging_and_lockout(
    *,
    login_defs_path: Path = Path("/etc/login.defs"),
    faillock_path: Path = Path("/etc/security/faillock.conf"),
    pwquality_path: Path = Path("/etc/security/pwquality.conf"),
    pam_auth_paths: Sequence[Path] = (
        Path("/etc/pam.d/common-auth"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    ),
    pam_password_paths: Sequence[Path] = (
        Path("/etc/pam.d/common-password"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    ),
) -> dict[str, Any]:
    """Inspect account password aging, pwquality, and PAM lockout configuration."""
    login_defs_text = read_text_safe(login_defs_path)
    login_defs_keys = {
        "PASS_MAX_DAYS",
        "PASS_MIN_DAYS",
        "PASS_WARN_AGE",
        "PASS_MIN_LEN",
        "LOGIN_RETRIES",
        "LOGIN_TIMEOUT",
        "UMASK",
        "ENCRYPT_METHOD",
    }
    login_defs = (
        _parse_kv_config(login_defs_text, keys=login_defs_keys)
        if login_defs_text is not None
        else {}
    )

    faillock_text = read_text_safe(faillock_path)
    faillock_keys = {
        "deny",
        "fail_interval",
        "unlock_time",
        "root_unlock_time",
        "even_deny_root",
        "audit",
        "silent",
    }
    faillock_settings = (
        _parse_flag_or_kv_config(faillock_text, faillock_keys)
        if faillock_text is not None
        else {}
    )

    pwquality_text = read_text_safe(pwquality_path)
    pwquality_keys = {
        "minlen",
        "dcredit",
        "ucredit",
        "lcredit",
        "ocredit",
        "minclass",
        "retry",
        "enforce_for_root",
    }
    pwquality_settings = (
        _parse_flag_or_kv_config(pwquality_text, pwquality_keys)
        if pwquality_text is not None
        else {}
    )

    pam_modules_detected: dict[str, bool] = {
        "pam_faillock": False,
        "pam_tally2": False,
        "pam_pwquality": False,
        "pam_u2f": False,
        "pam_unix": False,
    }
    readable_pam_files: list[str] = []
    for pam_path in dict.fromkeys((*pam_auth_paths, *pam_password_paths)):
        content = read_text_safe(pam_path)
        if content is None:
            continue
        readable_pam_files.append(str(pam_path))
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            for mod in pam_modules_detected:
                if mod in line:
                    pam_modules_detected[mod] = True

    return {
        "login_defs": {
            "readable": login_defs_text is not None,
            "settings": login_defs,
        },
        "faillock": {
            "readable": faillock_text is not None,
            "settings": faillock_settings,
        },
        "pwquality": {
            "readable": pwquality_text is not None,
            "settings": pwquality_settings,
        },
        "pam": {
            "readable_files": readable_pam_files,
            "modules_detected": pam_modules_detected,
        },
    }


def _collect_rsyslog_forwarding(rsyslog_texts: Sequence[str]) -> bool:
    """Detect whether rsyslog configs include remote forwarding directives."""
    for text in rsyslog_texts:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "@@" in line or re.search(r"\bomfwd\b", line):
                return True
            if re.search(r"(^|\s)@[^@\s]+", line):
                return True
    return False


def collect_audit_and_log_retention(
    *,
    journald_conf_path: Path = Path("/etc/systemd/journald.conf"),
    journald_dropin_dir: Path = Path("/etc/systemd/journald.conf.d"),
    auditd_conf_path: Path = Path("/etc/audit/auditd.conf"),
    audit_rules_dir: Path = Path("/etc/audit/rules.d"),
    rsyslog_conf_path: Path = Path("/etc/rsyslog.conf"),
    rsyslog_dropin_dir: Path = Path("/etc/rsyslog.d"),
    logrotate_conf_path: Path = Path("/etc/logrotate.conf"),
    log_paths: Sequence[str] = DEFAULT_AUDIT_LOG_PATHS,
    check_services: bool = True,
) -> dict[str, Any]:
    """Inspect journald, auditd, rsyslog, and logrotate retention configuration."""
    journald_files = [journald_conf_path]
    if journald_dropin_dir.is_dir():
        try:
            journald_files.extend(sorted(journald_dropin_dir.glob("*.conf")))
        except OSError:
            pass

    journald_keys = {
        "Storage",
        "Compress",
        "SystemMaxUse",
        "SystemKeepFree",
        "SystemMaxFileSize",
        "MaxRetentionSec",
        "MaxFileSec",
        "ForwardToSyslog",
        "RateLimitIntervalSec",
        "RateLimitBurst",
    }
    journald_settings: dict[str, str] = {}
    journald_readable: list[str] = []
    for cfg in journald_files:
        text = read_text_safe(cfg)
        if text is None:
            continue
        journald_readable.append(str(cfg))
        journald_settings.update(_parse_kv_config(text, keys=journald_keys))

    auditd_text = read_text_safe(auditd_conf_path)
    auditd_keys = {
        "log_file",
        "log_format",
        "max_log_file",
        "max_log_file_action",
        "num_logs",
        "space_left",
        "space_left_action",
        "admin_space_left_action",
        "disk_full_action",
        "disk_error_action",
    }
    auditd_settings = (
        _parse_kv_config(auditd_text, keys=auditd_keys)
        if auditd_text is not None
        else {}
    )

    audit_rule_files: list[str] = []
    if audit_rules_dir.is_dir():
        try:
            audit_rule_files = [p.name for p in sorted(audit_rules_dir.glob("*.rules"))]
        except OSError:
            audit_rule_files = []

    rsyslog_files = [rsyslog_conf_path]
    if rsyslog_dropin_dir.is_dir():
        try:
            rsyslog_files.extend(sorted(rsyslog_dropin_dir.glob("*.conf")))
        except OSError:
            pass

    rsyslog_readable: list[str] = []
    rsyslog_texts: list[str] = []
    for cfg in rsyslog_files:
        text = read_text_safe(cfg)
        if text is not None:
            rsyslog_readable.append(str(cfg))
            rsyslog_texts.append(text)

    logrotate_text = read_text_safe(logrotate_conf_path)
    logrotate_indicators: dict[str, str | bool] = {}
    if logrotate_text is not None:
        for raw_line in logrotate_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if parts[0] in {"daily", "weekly", "monthly", "compress"}:
                logrotate_indicators[parts[0]] = True
            elif parts[0] == "rotate" and len(parts) >= 2:
                logrotate_indicators["rotate"] = parts[1]

    service_status: dict[str, str | None] = {
        "systemd-journald": None,
        "auditd": None,
        "rsyslog": None,
    }
    journal_disk_usage: str | None = None
    if check_services:
        for svc in service_status:
            probe = run_readonly_cmd(["systemctl", "is-active", svc])
            service_status[svc] = normalize_service_status(probe)
        du_probe = run_readonly_cmd(["journalctl", "--disk-usage"])
        if du_probe.get("available") and du_probe.get("returncode") == 0:
            journal_disk_usage = du_probe.get("stdout")

    return {
        "service_status": service_status,
        "journald": {
            "readable_config_files": journald_readable,
            "settings": journald_settings,
            "disk_usage": journal_disk_usage,
        },
        "auditd": {
            "config_readable": auditd_text is not None,
            "settings": auditd_settings,
            "rules_d_files": audit_rule_files,
        },
        "rsyslog": {
            "readable_config_files": rsyslog_readable,
            "remote_forwarding_configured": _collect_rsyslog_forwarding(rsyslog_texts),
        },
        "logrotate": {
            "readable": logrotate_text is not None,
            "settings": logrotate_indicators,
        },
        "log_paths_present": {path: os.path.exists(path) for path in log_paths},
    }


def _flatten_lsblk_devices(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten nested lsblk JSON blockdevices tree into a linear list."""
    flat: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        flat.append(
            {
                "name": node.get("name"),
                "type": node.get("type"),
                "fstype": node.get("fstype"),
                "mountpoint": node.get("mountpoint"),
                "size": node.get("size"),
            }
        )
        children = node.get("children")
        if isinstance(children, list):
            flat.extend(_flatten_lsblk_devices(children))
    return flat


def collect_disk_and_encryption_indicators(
    *,
    crypttab_path: Path = Path("/etc/crypttab"),
    dev_mapper_dir: Path = Path("/dev/mapper"),
    mounts_path: Path = Path("/proc/mounts"),
    fips_enabled_path: Path = Path("/proc/sys/crypto/fips_enabled"),
    crypto_policy_path: Path = Path("/etc/crypto-policies/state/current"),
    probe_lsblk: bool = True,
) -> dict[str, Any]:
    """Inspect read-only disk encryption (LUKS/dm-crypt) and FIPS crypto indicators."""
    block_devices: list[dict[str, Any]] = []
    encrypted_block_devices: list[dict[str, Any]] = []
    loop_device_count = 0

    if probe_lsblk:
        lsblk_cmd = run_readonly_cmd(
            ["lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,SIZE"]
        )
        if lsblk_cmd.get("available") and lsblk_cmd.get("returncode") == 0 and lsblk_cmd.get("stdout"):
            try:
                parsed = json.loads(lsblk_cmd["stdout"])
                raw_nodes = parsed.get("blockdevices", [])
                if isinstance(raw_nodes, list):
                    for dev in _flatten_lsblk_devices(raw_nodes):
                        if dev.get("type") == "loop":
                            loop_device_count += 1
                            continue
                        block_devices.append(dev)
                        if dev.get("type") == "crypt" or dev.get("fstype") == "crypto_LUKS":
                            encrypted_block_devices.append(dev)
            except json.JSONDecodeError:
                pass

    crypttab_text = read_text_safe(crypttab_path)
    crypttab_entries: list[dict[str, str]] = []
    if crypttab_text is not None:
        for raw_line in crypttab_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                crypttab_entries.append(
                    {
                        "target": parts[0],
                        "source": parts[1],
                        "options": parts[3] if len(parts) >= 4 else "",
                    }
                )

    mapper_entries: list[str] = []
    if dev_mapper_dir.is_dir():
        try:
            mapper_entries = sorted(
                entry.name
                for entry in dev_mapper_dir.iterdir()
                if entry.name != "control"
            )
        except OSError:
            mapper_entries = []

    mounts_text = read_text_safe(mounts_path, max_bytes=131072)
    encrypted_mount_indicators: list[dict[str, str]] = []
    if mounts_text is not None:
        for raw_line in mounts_text.splitlines():
            parts = raw_line.split()
            if len(parts) < 3:
                continue
            device, mountpoint, fstype = parts[0], parts[1], parts[2]
            if (
                device.startswith("/dev/mapper/")
                or fstype in {"ecryptfs", "fuse.gocryptfs", "fuse.encfs"}
            ):
                encrypted_mount_indicators.append(
                    {
                        "device": device,
                        "mountpoint": mountpoint,
                        "fstype": fstype,
                    }
                )

    fips_raw = read_text_safe(fips_enabled_path, max_bytes=32)
    fips_enabled: bool | None = None
    if fips_raw is not None:
        cleaned = fips_raw.strip()
        if cleaned in {"0", "1"}:
            fips_enabled = cleaned == "1"

    crypto_policy_raw = read_text_safe(crypto_policy_path, max_bytes=128)

    encryption_detected = bool(
        encrypted_block_devices or crypttab_entries or encrypted_mount_indicators
    )

    return {
        "encryption_indicator_detected": encryption_detected,
        "block_devices": block_devices,
        "loop_device_count": loop_device_count,
        "encrypted_block_devices": encrypted_block_devices,
        "crypttab": {
            "present_and_readable": crypttab_text is not None,
            "entry_count": len(crypttab_entries),
            "entries": crypttab_entries,
        },
        "dev_mapper_entries": mapper_entries,
        "encrypted_mount_indicators": encrypted_mount_indicators,
        "fips_enabled": fips_enabled,
        "crypto_policy": crypto_policy_raw.strip() if crypto_policy_raw else None,
    }


def collect_access_and_audit(timestamp: str | None = None) -> dict[str, Any]:
    """Gather read-only access/auth, audit retention, and disk encryption posture."""
    ts = timestamp or utc_now_iso()
    payload = {
        "sudoers_and_groups": collect_sudoers_and_groups(),
        "account_aging_and_lockout": collect_account_aging_and_lockout(),
        "audit_and_log_retention": collect_audit_and_log_retention(),
        "disk_and_encryption": collect_disk_and_encryption_indicators(),
    }
    sha256_hex = compute_canonical_sha256(payload)
    return {
        "schema_version": "1.0",
        "collector": "access_and_audit",
        "read_only": True,
        "timestamp": ts,
        "control_mappings": list(CONTROL_MAPPINGS),
        "sha256": sha256_hex,
        "payload": payload,
    }


def write_access_and_audit_artifact(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    artifact: dict[str, Any] | None = None,
) -> CollectionResult:
    """Write the timestamped access/audit JSON artifact to disk."""
    data = artifact if artifact is not None else collect_access_and_audit()
    return write_collector_artifact(
        artifact=data,
        output_dir=output_dir,
        prefix="access_and_audit",
    )


def collect_and_register(
    db_path: str | Path | None = None,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    schema_path: str | Path | None = None,
    control_ids: Sequence[str] | None = None,
    asset_id: str | None = None,
) -> AccessAuditCollectionRegistration:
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

    artifact = collect_access_and_audit()
    collection = write_access_and_audit_artifact(output_dir=output_dir, artifact=artifact)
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

    return AccessAuditCollectionRegistration(
        collection=collection,
        digest_path=digest_path,
        linked_controls=ingestion.linked_controls,
        records_written=ingestion.records_written,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the access and audit collector."""
    from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH

    parser = argparse.ArgumentParser(
        description="Read-only collector for access/auth posture, audit retention, and disk encryption."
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
    """CLI entry point for the read-only access and audit collector."""
    args = parse_args(argv)
    if args.stdout_only:
        print(json.dumps(collect_access_and_audit(), indent=2))
        return 0

    if args.no_db:
        from wisp_cmmc.ingest import write_sha256_sidecar

        collection = write_access_and_audit_artifact(output_dir=args.output_dir)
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
