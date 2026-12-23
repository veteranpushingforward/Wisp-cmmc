"""Evidence content assessment: decide pass/fail from collected evidence, not file presence.

Collector JSON artifacts are parsed and each linked control gets a finding:

- pass: the collected data shows the safeguard in place.
- fail: the collected data shows the safeguard missing or misconfigured.
- partial: some indicators are good, others are weak or incomplete.
- collected_not_assessed: evidence exists but needs manual review (policy
  documents, attestations, unreadable files, or checks the collector could not run).

A control is never reported as passing just because an evidence file exists.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

PASS = "pass"
FAIL = "fail"
PARTIAL = "partial"
NOT_ASSESSED = "collected_not_assessed"

_SEVERITY = {FAIL: 0, PARTIAL: 1, NOT_ASSESSED: 2, PASS: 3}

PLACEHOLDER_MARKERS = (
    "pending sign-off",
    "pending sign off",
    "pending signature",
    "[client name]",
    "[organization name]",
    "[insert",
    "[tbd]",
    "<tbd>",
    "todo:",
)

TEXT_SUFFIXES = {".md", ".txt", ".markdown", ".rst", ".csv", ".json", ".yaml", ".yml", ".html"}

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class EvidenceFinding:
    """Assessment outcome for one evidence artifact linked to one control."""

    artifact_id: str
    control_id: str
    file_path: str
    file_name: str
    collector_name: str
    artifact_type: str
    timestamp: str
    result: str
    detail: str
    integrity_ok: bool | None
    placeholders: tuple[str, ...] = ()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_evidence_path(raw_path: str, base_dir: Path | None = None) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return ((base_dir or PROJECT_ROOT) / candidate).resolve()


def _known(value: Any) -> bool:
    return value is not None and str(value).strip().lower() not in {"", "unknown", "none"}


def _is_active(value: Any) -> bool:
    return str(value or "").strip().lower() == "active"


Rule = Callable[[dict[str, Any]], tuple[str, str]]


def _accounts(payload: dict[str, Any]) -> dict[str, Any]:
    return payload.get("sudoers_and_groups") or {}


def _rule_authorized_access(p: dict[str, Any]) -> tuple[str, str]:
    sg = _accounts(p)
    if not sg.get("passwd_readable"):
        return NOT_ASSESSED, "Local account database was not readable."
    extra_root = [u for u in sg.get("uid_zero_accounts") or [] if u != "root"]
    if extra_root:
        return FAIL, f"Additional UID 0 account(s) found: {', '.join(extra_root)}."
    interactive = int(sg.get("interactive_account_count") or 0)
    return PASS, (
        f"Only root holds UID 0; {interactive} interactive account(s) identified. "
        "Confirm each belongs to an authorized user."
    )


def _rule_least_privilege(p: dict[str, Any]) -> tuple[str, str]:
    sudoers = _accounts(p).get("sudoers") or {}
    if not sudoers.get("readable_files"):
        return NOT_ASSESSED, "Sudoers configuration was not readable; review privileged access manually."
    nopasswd = int(sudoers.get("nopasswd_rule_count") or 0)
    if nopasswd:
        return PARTIAL, f"{nopasswd} sudo rule(s) allow passwordless privilege escalation."
    return PASS, "Sudo rules reviewed; no passwordless sudo rules found."


def _rule_identification(p: dict[str, Any]) -> tuple[str, str]:
    sg = _accounts(p)
    if not sg.get("passwd_readable"):
        return NOT_ASSESSED, "Local account database was not readable."
    names = [a.get("username") for a in sg.get("interactive_accounts") or []]
    if len(names) != len(set(names)):
        return FAIL, "Duplicate interactive account names found."
    extra_root = [u for u in sg.get("uid_zero_accounts") or [] if u != "root"]
    if extra_root:
        return FAIL, f"Shared UID 0 prevents unique identification: {', '.join(extra_root)}."
    return PASS, f"{len(names)} interactive account(s), each with a unique name and UID."


def _rule_authentication(p: dict[str, Any]) -> tuple[str, str]:
    aging = p.get("account_aging_and_lockout") or {}
    method = str(((aging.get("login_defs") or {}).get("settings") or {}).get("ENCRYPT_METHOD", "")).upper()
    pam_unix = ((aging.get("pam") or {}).get("modules_detected") or {}).get("pam_unix")
    if method in {"MD5", "DES"}:
        return FAIL, f"Weak password hashing method configured: {method}."
    if method or pam_unix:
        label = method or "PAM unix authentication"
        return PARTIAL, f"Password authentication present ({label}). Password strength and lockout settings need review."
    return NOT_ASSESSED, "Authentication configuration could not be read."


def _rule_disk_encryption(p: dict[str, Any]) -> tuple[str, str]:
    enc = p.get("disk_and_encryption") or {}
    if enc.get("encryption_indicator_detected"):
        return PASS, "Full-disk encryption indicators detected."
    if not enc.get("block_devices"):
        return NOT_ASSESSED, "Block device information was not available."
    return FAIL, "No full-disk encryption (LUKS/dm-crypt) indicators detected."


def _rule_audit(p: dict[str, Any]) -> tuple[str, str]:
    audit = p.get("audit_and_log_retention")
    if audit is not None:
        status = audit.get("service_status") or {}
        logs = audit.get("log_paths_present") or {}
        journald = status.get("systemd-journald")
        auditd = status.get("auditd")
        if _is_active(journald) or _is_active(auditd) or any(logs.values()):
            active = [k for k, v in status.items() if _is_active(v)]
            return PASS, f"Logging active ({', '.join(active) or 'log files present'})."
        if not _known(journald) and not _known(auditd):
            if logs.get("/var/log/journal"):
                return PARTIAL, "Journal directory present but logging service state is unknown."
            return NOT_ASSESSED, "Logging service state is unknown on this host."
        return FAIL, "No active system logging or audit service detected."
    fw = p.get("firewall_and_logging") or {}
    logs = fw.get("log_files_present") or {}
    journald = fw.get("systemd_journald_status")
    if _is_active(journald) or any(logs.values()):
        return PASS, "System logging is active."
    if not _known(journald):
        return NOT_ASSESSED, "Logging service state is unknown on this host."
    return FAIL, "No active system logging detected."


def _firewall_state(p: dict[str, Any]) -> tuple[str, str]:
    fw = p.get("firewall_and_logging")
    if fw is not None:
        ufw = str(fw.get("ufw_enabled_config") or "").lower()
        tables = fw.get("proc_ip_tables_names")
        if ufw in {"yes", "true"}:
            return PASS, "Host firewall (ufw) is enabled."
        if tables:
            return PARTIAL, f"Firewall tables loaded ({', '.join(tables)}); review rules for boundary protection."
        if ufw in {"no", "false"}:
            return FAIL, "Host firewall (ufw) is disabled."
        return NOT_ASSESSED, "Host firewall state could not be determined from this host."
    services = (p.get("active_services") or {}).get("key_network_services") or {}
    fw_services = {k: services.get(k) for k in ("ufw", "nftables", "firewalld") if k in services}
    active = [k for k, v in fw_services.items() if _is_active(v)]
    if active:
        return PASS, f"Firewall service active: {', '.join(active)}."
    if fw_services and all(not _known(v) for v in fw_services.values()):
        return NOT_ASSESSED, "Firewall service state is unknown on this host."
    if fw_services:
        return FAIL, "No active host firewall service detected."
    return NOT_ASSESSED, "Firewall state could not be determined."


def _rule_remote_access(p: dict[str, Any]) -> tuple[str, str]:
    ssh = p.get("ssh_posture")
    if ssh is not None:
        settings = ssh.get("settings") or {}
        if not ssh.get("readable_config_files"):
            return NOT_ASSESSED, "SSH daemon configuration was not found or not readable; confirm how remote access is controlled."
        root = str(settings.get("PermitRootLogin", "prohibit-password")).lower()
        if root == "yes":
            return FAIL, "SSH permits direct root login."
        pw = str(settings.get("PasswordAuthentication", "yes")).lower()
        if pw == "yes":
            return PARTIAL, "SSH allows password authentication; prefer key-based or MFA-backed logins."
        return PASS, "SSH root login disabled and password authentication disabled."
    listeners = (p.get("listening_sockets") or {}).get("sockets")
    if listeners is not None and not any(int(s.get("local_port") or 0) == 22 for s in listeners):
        return NOT_ASSESSED, "SSH is not listening; confirm whether and how remote access is used."
    return NOT_ASSESSED, "Remote access configuration requires manual review."


def _rule_least_functionality(p: dict[str, Any]) -> tuple[str, str]:
    ls = p.get("listening_sockets")
    if ls is None:
        return NOT_ASSESSED, "Review running services and listening ports for least functionality."
    sockets = ls.get("sockets") or []
    exposed = sorted({
        int(s.get("local_port") or 0)
        for s in sockets
        if str(s.get("local_address")) in {"0.0.0.0", "::", "*"}
    })
    if exposed:
        ports = ", ".join(str(x) for x in exposed)
        return PARTIAL, f"{len(exposed)} port(s) listen on all interfaces ({ports}); confirm each service is required."
    return PASS, "No services listen on all network interfaces."


def _rule_baseline(p: dict[str, Any]) -> tuple[str, str]:
    return NOT_ASSESSED, "Configuration snapshot collected; compare against the approved baseline manually."


def _rule_mfa(p: dict[str, Any]) -> tuple[str, str]:
    mfa = p.get("mfa_posture")
    if mfa is None:
        return NOT_ASSESSED, "MFA evidence not present in this artifact."
    if mfa.get("mfa_configured_in_pam"):
        return PASS, "MFA module configured in PAM."
    return FAIL, "No multi-factor authentication configured for local logins."


def _rule_transit_crypto(p: dict[str, Any]) -> tuple[str, str]:
    tls = p.get("tls_and_ssh_crypto") or {}
    version = str(tls.get("openssl_version") or "")
    if not version:
        return NOT_ASSESSED, "TLS library version not available."
    return PARTIAL, f"{version.split(' (')[0]} present; confirm TLS 1.2+ only and approved cipher settings."


def _rule_patching(p: dict[str, Any]) -> tuple[str, str]:
    pm = p.get("patch_management") or {}
    pending = pm.get("simulated_pending_upgrades_count")
    svc = pm.get("unattended_upgrades_service_status")
    if pending is None:
        return NOT_ASSESSED, "Pending update count could not be determined."
    if int(pending) > 0:
        return FAIL, f"{pending} pending package update(s) not yet installed."
    if _is_active(svc):
        return PASS, "No pending updates and automatic security updates are active."
    if not _known(svc):
        return PARTIAL, "No pending updates, but automatic update service state is unknown."
    return PARTIAL, f"No pending updates, but automatic security updates are {svc}."


def _av(p: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    mal = p.get("malware_and_lsm_protection") or {}
    return mal, mal.get("malware_and_security_tools") or {}


def _has_av_tools(tools: dict[str, Any]) -> bool:
    return any(tools.get(t) for t in ("clamscan", "clamdscan", "freshclam"))


def _rule_malware(p: dict[str, Any]) -> tuple[str, str]:
    mal, tools = _av(p)
    if mal.get("clamav_or_av_active"):
        return PASS, "Anti-malware service is active."
    if _has_av_tools(tools):
        return PARTIAL, "Anti-malware tools installed but no active scanning service detected."
    lsms = mal.get("kernel_active_lsms") or []
    extra = " Kernel hardening modules present: " + ", ".join(lsms) + "." if lsms else ""
    return FAIL, "No anti-malware / antivirus protection detected." + extra


def _rule_malware_updates(p: dict[str, Any]) -> tuple[str, str]:
    mal, tools = _av(p)
    status = (mal.get("service_status") or {}).get("clamav-freshclam")
    if _is_active(status):
        return PASS, "Malware definition updates (freshclam) are active."
    if not _has_av_tools(tools):
        return FAIL, "No anti-malware product detected, so definitions cannot be kept current."
    if not _known(status):
        return NOT_ASSESSED, "Definition update service state is unknown."
    return FAIL, f"Malware definition update service is {status}."


def _rule_scanning(p: dict[str, Any]) -> tuple[str, str]:
    mal, tools = _av(p)
    status = (mal.get("service_status") or {}).get("clamav-daemon")
    if _is_active(status):
        return PASS, "Real-time malware scanning service is active."
    if not any(tools.get(t) for t in ("clamscan", "clamdscan")):
        return FAIL, "No malware scanning tool detected."
    return PARTIAL, "On-demand scanner installed; periodic and real-time scanning schedule not confirmed."


RULES: dict[str, Rule] = {
    "AC.L1-3.1.1": _rule_authorized_access,
    "AC.L1-3.1.2": _rule_least_privilege,
    "IA.L1-3.5.1": _rule_identification,
    "IA.L1-3.5.2": _rule_authentication,
    "SC.L1-3.13.1": _firewall_state,
    "SI.L1-3.14.1": _rule_patching,
    "SI.L1-3.14.2": _rule_malware,
    "SI.L1-3.14.4": _rule_malware_updates,
    "SI.L1-3.14.5": _rule_scanning,
    "AC.L2-3.1.5": _rule_least_privilege,
    "AC.L2-3.1.12": _rule_remote_access,
    "AU.L2-3.3.1": _rule_audit,
    "CM.L2-3.4.1": _rule_baseline,
    "CM.L2-3.4.6": _rule_least_functionality,
    "IA.L2-3.5.3": _rule_mfa,
    "SC.L2-3.13.8": _rule_transit_crypto,
    "SC.L2-3.13.11": _rule_disk_encryption,
    "WISP-05": _rule_authorized_access,
    "WISP-06": _rule_mfa,
    "WISP-07": _rule_disk_encryption,
    "WISP-08": _rule_patching,
    "WISP-09": _rule_malware,
    "WISP-10": _firewall_state,
    "WISP-16": _rule_audit,
}


def find_placeholders(text: str) -> tuple[str, ...]:
    lowered = text.lower()
    return tuple(marker for marker in PLACEHOLDER_MARKERS if marker in lowered)


def assess_document(path: Path) -> tuple[str, str, tuple[str, ...]]:
    """Assess a manual policy/attestation document."""
    if path.suffix.lower() not in TEXT_SUFFIXES:
        return NOT_ASSESSED, "Document linked; requires manual review and sign-off.", ()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return NOT_ASSESSED, "Document could not be read.", ()
    markers = find_placeholders(text)
    if markers:
        pretty = ", ".join(f"'{m}'" for m in markers)
        return PARTIAL, (
            f"Document contains unresolved placeholder(s): {pretty}. "
            "Complete and sign off before relying on it."
        ), markers
    return NOT_ASSESSED, "Document linked with no unresolved placeholders; assessor review required.", ()


def assess_evidence_row(row: sqlite3.Row, base_dir: Path | None = None) -> EvidenceFinding:
    """Assess a single evidence_artifacts row (joined with controls.control_id)."""
    control_id = str(row["control_code"] or "")
    path = resolve_evidence_path(str(row["file_path"]), base_dir)
    base: dict[str, Any] = dict(
        artifact_id=str(row["artifact_id"]),
        control_id=control_id,
        file_path=str(row["file_path"]),
        file_name=path.name,
        collector_name=str(row["collector_name"]),
        artifact_type=str(row["artifact_type"]),
        timestamp=str(row["timestamp"]),
    )
    if not path.is_file():
        return EvidenceFinding(**base, result=NOT_ASSESSED, detail="Evidence file is missing from disk.", integrity_ok=False)

    try:
        integrity_ok: bool | None = _sha256(path) == str(row["sha256"]).lower()
    except OSError:
        integrity_ok = False
    if integrity_ok is False:
        return EvidenceFinding(
            **base,
            result=NOT_ASSESSED,
            detail="Evidence file no longer matches its recorded SHA-256; re-collect before relying on it.",
            integrity_ok=False,
        )

    if path.suffix.lower() == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("payload"), dict) and data.get("collector"):
            rule = RULES.get(control_id)
            if rule is None:
                return EvidenceFinding(**base, result=NOT_ASSESSED, detail="Collector snapshot linked; this control requires manual assessment.", integrity_ok=True)
            try:
                result, detail = rule(data["payload"])
            except Exception:  # defensive: a malformed payload never counts as pass
                result, detail = NOT_ASSESSED, "Collector snapshot could not be interpreted."
            return EvidenceFinding(**base, result=result, detail=detail, integrity_ok=True)

    result, detail, markers = assess_document(path)
    return EvidenceFinding(**base, result=result, detail=detail, integrity_ok=True, placeholders=markers)


EVIDENCE_ROWS_SQL = """
SELECT
    e.artifact_id,
    e.file_path,
    e.collector_name,
    e.artifact_type,
    e.timestamp,
    e.sha256,
    c.control_id AS control_code
FROM evidence_artifacts AS e
LEFT JOIN controls AS c ON c.id = e.control_id
ORDER BY e.timestamp ASC, e.id ASC;
"""


def assess_all_evidence(
    conn: sqlite3.Connection,
    base_dir: Path | None = None,
) -> dict[str, list[EvidenceFinding]]:
    """Assess every linked evidence row, grouped by control_id."""
    grouped: dict[str, list[EvidenceFinding]] = {}
    for row in conn.execute(EVIDENCE_ROWS_SQL).fetchall():
        if row["control_code"] is None:
            continue
        finding = assess_evidence_row(row, base_dir)
        grouped.setdefault(finding.control_id, []).append(finding)
    return grouped


def combine_findings(findings: list[EvidenceFinding]) -> tuple[str | None, str]:
    """Combine findings for one control.

    For automated collector snapshots only the most recent snapshot per collector
    counts, and the worst result across sources wins, so a failing check is never
    hidden by an unrelated passing artifact. Manual documents contribute their own
    result (unresolved placeholders count as partial).
    """
    if not findings:
        return None, ""
    latest_by_collector: dict[str, EvidenceFinding] = {}
    manual: list[EvidenceFinding] = []
    for f in findings:
        if f.artifact_type == "json" and f.collector_name != "manual_attestation":
            prev = latest_by_collector.get(f.collector_name)
            if prev is None or f.timestamp >= prev.timestamp:
                latest_by_collector[f.collector_name] = f
        else:
            manual.append(f)
    considered = [*latest_by_collector.values(), *manual]
    assessed = [f for f in considered if f.result != NOT_ASSESSED]
    pool = assessed or considered
    worst = min(pool, key=lambda f: _SEVERITY.get(f.result, 2))
    details: list[str] = []
    for f in [*pool, *(f for f in considered if f not in pool)]:
        if f.detail and f.detail not in details:
            details.append(f.detail)
    if assessed:
        # Drop "could not determine" notes from sources that were superseded by a real result.
        details = [f.detail for f in pool if f.detail] or details
        details = list(dict.fromkeys(details))
    return worst.result, " ".join(details)
