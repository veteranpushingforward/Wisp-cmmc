"""Idempotent scope seeder for CUI boundaries, assets, and POA&M items."""

from __future__ import annotations

import argparse
import platform
import socket
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, init_db
from wisp_cmmc.seed import seed_controls

UPSERT_BOUNDARY_SQL = """
INSERT INTO cui_boundaries (
    boundary_id,
    name,
    description,
    environment_type,
    cui_category,
    network_segment,
    data_flow_summary,
    owner
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(boundary_id) DO UPDATE SET
    name = excluded.name,
    description = excluded.description,
    environment_type = excluded.environment_type,
    cui_category = excluded.cui_category,
    network_segment = excluded.network_segment,
    data_flow_summary = excluded.data_flow_summary,
    owner = excluded.owner;
"""

UPSERT_ASSET_SQL = """
INSERT INTO assets (
    asset_id,
    hostname,
    asset_type,
    cmmc_asset_category,
    os_name,
    os_version,
    ip_address,
    boundary_id,
    owner,
    in_scope
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(asset_id) DO UPDATE SET
    hostname = excluded.hostname,
    asset_type = excluded.asset_type,
    cmmc_asset_category = excluded.cmmc_asset_category,
    os_name = excluded.os_name,
    os_version = excluded.os_version,
    ip_address = excluded.ip_address,
    boundary_id = excluded.boundary_id,
    owner = excluded.owner,
    in_scope = excluded.in_scope;
"""

UPSERT_POAM_SQL = """
INSERT INTO poam_items (
    poam_id,
    control_id,
    asset_id,
    weakness_title,
    weakness_description,
    risk_level,
    remediation_plan,
    milestones,
    responsible_party,
    scheduled_completion_date,
    status
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(poam_id) DO UPDATE SET
    control_id = excluded.control_id,
    asset_id = excluded.asset_id,
    weakness_title = excluded.weakness_title,
    weakness_description = excluded.weakness_description,
    risk_level = excluded.risk_level,
    remediation_plan = excluded.remediation_plan,
    milestones = excluded.milestones,
    responsible_party = excluded.responsible_party,
    scheduled_completion_date = excluded.scheduled_completion_date,
    -- status is intentionally preserved on conflict so re-running seed_scope never
    -- reopens POA&M items that were updated (e.g., completed) after the first seed.
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now');
"""


@dataclass(frozen=True)
class ScopeSeedResult:
    """Counts of upserted CUI boundaries, assets, and POA&M items."""

    boundaries_count: int
    assets_count: int
    poam_items_count: int
    local_asset_id: str
    local_hostname: str


def _detect_local_ip() -> str:
    """Best-effort read-only detection of a primary local IP address."""
    try:
        hostname = socket.gethostname()
        addr = socket.gethostbyname(hostname)
        if addr:
            return addr
    except OSError:
        pass
    return "127.0.0.1"


def _detect_os_pretty_name() -> tuple[str, str]:
    """Read OS name and version cleanly from /etc/os-release or platform."""
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        try:
            values: dict[str, str] = {}
            for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    values[k.strip()] = v.strip().strip('"')
            name = values.get("NAME") or platform.system()
            version = values.get("VERSION_ID") or platform.release()
            return name, version
        except OSError:
            pass
    return platform.system(), platform.release()


def seed_scope(conn: sqlite3.Connection) -> ScopeSeedResult:
    """Idempotently populate cui_boundaries, assets (including local host), and poam_items."""
    # Ensure controls exist before inserting POA&M items referencing controls(id).
    existing_controls = conn.execute("SELECT COUNT(*) FROM controls;").fetchone()[0]
    if existing_controls == 0:
        seed_controls(conn)

    boundaries = [
        (
            "BND-CUI-ENCLAVE",
            "Local CUI Engineering Enclave",
            "Isolated engineering workstations and bastion services handling CUI technical artifacts.",
            "enclave",
            "CUI Basic",
            "10.20.0.0/24",
            "Encrypted SSH/TLS ingress through edge firewall; outbound backups to encrypted vault.",
            "Security Engineering",
        ),
        (
            "BND-CLOUD-COLLAB",
            "Cloud CUI Collaboration Boundary",
            "FedRAMP-authorized cloud workspace used for CUI document storage and review.",
            "cloud",
            "CUI Basic",
            "SaaS / TLS 1.3",
            "SSO/MFA-protected HTTPS sessions from enclave endpoints.",
            "IT Administration",
        ),
    ]
    conn.executemany(UPSERT_BOUNDARY_SQL, boundaries)

    boundary_pks = {
        str(row["boundary_id"]): int(row["id"])
        for row in conn.execute("SELECT id, boundary_id FROM cui_boundaries;").fetchall()
    }

    local_hostname = socket.gethostname()
    os_name, os_version = _detect_os_pretty_name()
    local_ip = _detect_local_ip()
    local_asset_id = "AST-LOCAL-HOST"

    assets = [
        (
            local_asset_id,
            local_hostname,
            "workstation",
            "CUI",
            os_name,
            f"{os_version} ({platform.machine()}, kernel {platform.release()})",
            local_ip,
            boundary_pks["BND-CUI-ENCLAVE"],
            "System Administrator",
            1,
        ),
        (
            "AST-FW-EDGE-01",
            "fw-edge-01.internal",
            "network_device",
            "Security Protection",
            "Linux",
            "Hardened Appliance",
            "10.20.0.1",
            boundary_pks["BND-CUI-ENCLAVE"],
            "Network Engineering",
            1,
        ),
        (
            "AST-CLOUD-VAULT-01",
            "cui-vault.cloud.internal",
            "cloud_service",
            "CUI",
            "Managed SaaS",
            "FedRAMP Moderate",
            None,
            boundary_pks["BND-CLOUD-COLLAB"],
            "IT Administration",
            1,
        ),
    ]
    conn.executemany(UPSERT_ASSET_SQL, assets)

    asset_pks = {
        str(row["asset_id"]): int(row["id"])
        for row in conn.execute("SELECT id, asset_id FROM assets;").fetchall()
    }
    control_pks = {
        str(row["control_id"]): int(row["id"])
        for row in conn.execute("SELECT id, control_id FROM controls;").fetchall()
    }

    poam_specs = [
        (
            "POAM-2026-001",
            "IA.L2-3.5.3",
            local_asset_id,
            "Enforce phishing-resistant MFA on local privileged access",
            "Hardware-backed MFA / PAM U2F enforcement and verification evidence are not yet collected for local privileged sessions.",
            "high",
            "Configure PAM FIDO2/WebAuthn or centralized IdP MFA for local and SSH privileged logins and archive verification logs.",
            "1. Procure FIDO2 tokens; 2. Configure PAM/SSH MFA; 3. Capture verification evidence.",
            "IT Administration",
            "2027-02-15",
            "open",
        ),
        (
            "POAM-2026-002",
            "SC.L2-3.13.11",
            local_asset_id,
            "Validate FIPS 140-3 cryptographic mode and LUKS full-disk encryption evidence",
            "FIPS-validated cryptographic module posture and disk encryption attestation have not yet been captured as signed evidence.",
            "high",
            "Verify FIPS kernel/OpenSSL provider status and capture read-only encryption configuration evidence into evidence_artifacts.",
            "1. Audit LUKS and crypto-policies; 2. Enable FIPS profile where required; 3. Ingest attestation artifact.",
            "Security Engineering",
            "2027-03-01",
            "in_progress",
        ),
    ]

    poam_rows = []
    for (
        poam_id,
        control_code,
        asset_code,
        title,
        desc,
        risk,
        plan,
        milestones,
        responsible,
        due_date,
        status,
    ) in poam_specs:
        if control_code not in control_pks:
            raise ValueError(f"Control '{control_code}' not found in controls table.")
        poam_rows.append(
            (
                poam_id,
                control_pks[control_code],
                asset_pks.get(asset_code),
                title,
                desc,
                risk,
                plan,
                milestones,
                responsible,
                due_date,
                status,
            )
        )

    conn.executemany(UPSERT_POAM_SQL, poam_rows)
    conn.commit()

    return ScopeSeedResult(
        boundaries_count=len(boundaries),
        assets_count=len(assets),
        poam_items_count=len(poam_rows),
        local_asset_id=local_asset_id,
        local_hostname=local_hostname,
    )


def seed_scope_database(
    db_path: str | Path = DEFAULT_DB_PATH,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
) -> ScopeSeedResult:
    """Initialize DB if needed and idempotently seed boundaries, assets, and POA&Ms."""
    conn = init_db(db_path=db_path, schema_path=schema_path)
    try:
        return seed_scope(conn)
    finally:
        conn.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for scope seeding."""
    parser = argparse.ArgumentParser(
        description="Idempotently seed sample CUI boundaries, assets, and POA&M items."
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
        help=f"Path to schema SQL file (default: {DEFAULT_SCHEMA_PATH})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for scope seeding."""
    args = parse_args(argv)
    result = seed_scope_database(db_path=args.db, schema_path=args.schema)
    print(
        f"Seeded scope in {args.db}: "
        f"{result.boundaries_count} boundaries, "
        f"{result.assets_count} assets (local={result.local_asset_id}:{result.local_hostname}), "
        f"{result.poam_items_count} POA&M items"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
