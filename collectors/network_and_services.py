"""Read-only collector for listening sockets, active services, and interfaces.

Strictly inspects runtime network and service state without modifying any
system settings. Writes a timestamped JSON artifact and .sha256 sidecar to
artifacts/ and optionally registers linked rows in evidence_artifacts.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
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
    "AC.L2-3.1.12",
    "CM.L2-3.4.1",
    "CM.L2-3.4.6",
    "SC.L1-3.13.1",
)

KEY_NETWORK_SERVICES = (
    "ssh",
    "sshd",
    "NetworkManager",
    "systemd-networkd",
    "systemd-resolved",
    "ufw",
    "nftables",
    "firewalld",
    "auditd",
    "tailscaled",
)


@dataclass(frozen=True)
class NetworkCollectionRegistration:
    """Combined file artifact and SQLite registration summary."""

    collection: CollectionResult
    digest_path: Path
    linked_controls: tuple[str, ...]
    records_written: int


def _decode_proc_ipv4(hex_addr: str) -> str:
    """Convert little-endian /proc/net/tcp hex IPv4 address to dotted-quad."""
    raw = bytes.fromhex(hex_addr)
    return str(ipaddress.IPv4Address(raw[::-1]))


def _parse_proc_net_listeners(proc_path: Path, proto: str) -> list[dict[str, Any]]:
    """Parse listening sockets (TCP state 0A or UDP state 07) from /proc/net/*."""
    text = read_text_safe(proc_path, max_bytes=262144)
    if not text:
        return []
    target_state = "0A" if proto.startswith("tcp") else "07"
    listeners: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local_ep, _, state = parts[1], parts[2], parts[3]
        if state.upper() != target_state or ":" not in local_ep:
            continue
        addr_hex, port_hex = local_ep.split(":", 1)
        port = int(port_hex, 16)
        if len(addr_hex) == 8:
            address = _decode_proc_ipv4(addr_hex)
        else:
            address = f"ipv6:{addr_hex}"
        listeners.append(
            {
                "protocol": proto,
                "local_address": address,
                "local_port": port,
                "state": "LISTEN" if target_state == "0A" else "UNCONN",
            }
        )
    return listeners


def _parse_ss_output(stdout: str) -> list[dict[str, Any]]:
    """Parse tabular output from `ss -tuln` into structured listener records."""
    records: list[dict[str, Any]] = []
    for line in stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, state, local = parts[0], parts[1], parts[4]
        host, _, port_str = local.rpartition(":")
        try:
            port: int | str = int(port_str)
        except ValueError:
            port = port_str
        records.append(
            {
                "protocol": proto,
                "state": state,
                "local_address": host.strip("[]") or "*",
                "local_port": port,
            }
        )
    return records


def collect_listening_sockets() -> dict[str, Any]:
    """Collect listening TCP/UDP sockets in read-only mode."""
    ss_res = run_readonly_cmd(["ss", "-tuln"])
    if ss_res.get("available") and ss_res.get("returncode") == 0:
        sockets = _parse_ss_output(ss_res.get("stdout", ""))
        return {
            "source": "ss -tuln",
            "count": len(sockets),
            "sockets": sockets,
        }

    sockets = (
        _parse_proc_net_listeners(Path("/proc/net/tcp"), "tcp")
        + _parse_proc_net_listeners(Path("/proc/net/tcp6"), "tcp6")
        + _parse_proc_net_listeners(Path("/proc/net/udp"), "udp")
        + _parse_proc_net_listeners(Path("/proc/net/udp6"), "udp6")
    )
    return {
        "source": "/proc/net",
        "count": len(sockets),
        "sockets": sockets,
    }


def collect_active_services() -> dict[str, Any]:
    """Inspect active systemd services and key network/security daemon states."""
    running_cmd = run_readonly_cmd(
        ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"]
    )
    running_services: list[dict[str, str]] = []
    systemd_available = bool(running_cmd.get("available") and running_cmd.get("returncode") == 0)

    if systemd_available:
        for line in running_cmd.get("stdout", "").splitlines():
            parts = line.split(None, 4)
            if len(parts) >= 4:
                running_services.append(
                    {
                        "unit": parts[0],
                        "load": parts[1],
                        "active": parts[2],
                        "sub": parts[3],
                        "description": parts[4] if len(parts) > 4 else "",
                    }
                )

    key_status: dict[str, str | None] = {}
    if running_cmd.get("available"):
        for svc in KEY_NETWORK_SERVICES:
            probe = run_readonly_cmd(["systemctl", "is-active", svc])
            key_status[svc] = normalize_service_status(probe)
    else:
        for svc in KEY_NETWORK_SERVICES:
            key_status[svc] = None

    return {
        "systemd_available": systemd_available,
        "running_service_count": len(running_services),
        "running_services": running_services,
        "key_network_services": key_status,
    }


def collect_interface_state() -> dict[str, Any]:
    """Inspect network interfaces from /sys/class/net and `ip -j addr show`."""
    ip_cmd = run_readonly_cmd(["ip", "-j", "addr", "show"])
    ip_by_name: dict[str, dict[str, Any]] = {}
    if ip_cmd.get("available") and ip_cmd.get("returncode") == 0 and ip_cmd.get("stdout"):
        try:
            for item in json.loads(ip_cmd["stdout"]):
                if isinstance(item, dict) and "ifname" in item:
                    ip_by_name[str(item["ifname"])] = item
        except json.JSONDecodeError:
            ip_by_name = {}

    interfaces: list[dict[str, Any]] = []
    sys_net = Path("/sys/class/net")
    if sys_net.is_dir():
        for iface_dir in sorted(sys_net.iterdir(), key=lambda p: p.name):
            name = iface_dir.name
            operstate = read_text_safe(iface_dir / "operstate", max_bytes=64)
            mac = read_text_safe(iface_dir / "address", max_bytes=64)
            mtu = read_text_safe(iface_dir / "mtu", max_bytes=64)

            ip_meta = ip_by_name.get(name, {})
            addresses = [
                {
                    "family": addr.get("family"),
                    "local": addr.get("local"),
                    "prefixlen": addr.get("prefixlen"),
                    "scope": addr.get("scope"),
                }
                for addr in ip_meta.get("addr_info", [])
                if isinstance(addr, dict)
            ]

            interfaces.append(
                {
                    "name": name,
                    "operstate": operstate.strip() if operstate else None,
                    "mac_address": mac.strip() if mac else None,
                    "mtu": int(mtu.strip()) if mtu and mtu.strip().isdigit() else None,
                    "addresses": addresses,
                }
            )

    return {
        "count": len(interfaces),
        "interfaces": interfaces,
    }


def collect_network_and_services(timestamp: str | None = None) -> dict[str, Any]:
    """Gather read-only sockets, services, and interfaces wrapped with SHA-256."""
    ts = timestamp or utc_now_iso()
    payload = {
        "listening_sockets": collect_listening_sockets(),
        "active_services": collect_active_services(),
        "interface_state": collect_interface_state(),
    }
    sha256_hex = compute_canonical_sha256(payload)
    return {
        "schema_version": "1.0",
        "collector": "network_and_services",
        "read_only": True,
        "timestamp": ts,
        "control_mappings": list(CONTROL_MAPPINGS),
        "sha256": sha256_hex,
        "payload": payload,
    }


def write_network_artifact(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    artifact: dict[str, Any] | None = None,
) -> CollectionResult:
    """Write the timestamped network/services JSON artifact to disk."""
    data = artifact if artifact is not None else collect_network_and_services()
    return write_collector_artifact(
        artifact=data,
        output_dir=output_dir,
        prefix="network_and_services",
    )


def collect_and_register(
    db_path: str | Path | None = None,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    schema_path: str | Path | None = None,
    control_ids: Sequence[str] | None = None,
    asset_id: str | None = None,
) -> NetworkCollectionRegistration:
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

    artifact = collect_network_and_services()
    collection = write_network_artifact(output_dir=output_dir, artifact=artifact)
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

    return NetworkCollectionRegistration(
        collection=collection,
        digest_path=digest_path,
        linked_controls=ingestion.linked_controls,
        records_written=ingestion.records_written,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the network and services collector."""
    from wisp_cmmc.db import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH

    parser = argparse.ArgumentParser(
        description="Read-only collector for listening sockets, active services, and interfaces."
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
    """CLI entry point for the read-only network and services collector."""
    args = parse_args(argv)
    if args.stdout_only:
        print(json.dumps(collect_network_and_services(), indent=2))
        return 0

    if args.no_db:
        from wisp_cmmc.ingest import write_sha256_sidecar

        collection = write_network_artifact(output_dir=args.output_dir)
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
