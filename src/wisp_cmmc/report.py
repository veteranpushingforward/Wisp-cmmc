"""Structured Markdown WISP / SSP draft generator."""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

from wisp_cmmc.db import DEFAULT_DB_PATH, get_connection
from wisp_cmmc.evaluator import RESULT_LABELS, EvaluationReport, evaluate_compliance

DEFAULT_REPORT_PATH = Path(__file__).resolve().parents[2] / "reports" / "wisp_ssp_draft.md"

BOUNDARIES_SQL = """
SELECT
    boundary_id,
    name,
    environment_type,
    cui_category,
    network_segment,
    data_flow_summary,
    owner,
    description
FROM cui_boundaries
ORDER BY boundary_id ASC;
"""

ASSETS_SQL = """
SELECT
    a.asset_id,
    a.hostname,
    a.asset_type,
    a.cmmc_asset_category,
    a.os_name,
    a.os_version,
    a.ip_address,
    a.owner,
    a.in_scope,
    b.boundary_id AS boundary_code,
    b.name AS boundary_name
FROM assets AS a
LEFT JOIN cui_boundaries AS b ON b.id = a.boundary_id
ORDER BY a.asset_id ASC;
"""

EVIDENCE_SUMMARY_SQL = """
SELECT
    e.file_path,
    e.collector_name,
    e.artifact_type,
    e.timestamp,
    e.sha256,
    COALESCE(a.asset_id, '-') AS asset_code,
    GROUP_CONCAT(c.control_id, ', ') AS linked_controls
FROM evidence_artifacts AS e
LEFT JOIN controls AS c ON c.id = e.control_id
LEFT JOIN assets AS a ON a.id = e.asset_id
GROUP BY e.file_path, e.collector_name, e.artifact_type, e.timestamp, e.sha256, a.asset_id
ORDER BY e.timestamp DESC, e.file_path ASC;
"""

POAM_DETAILS_SQL = """
SELECT
    p.poam_id,
    c.control_id AS control_code,
    c.title AS control_title,
    COALESCE(a.asset_id, '-') AS asset_code,
    p.weakness_title,
    p.weakness_description,
    p.risk_level,
    p.remediation_plan,
    p.milestones,
    p.responsible_party,
    p.scheduled_completion_date,
    p.status
FROM poam_items AS p
JOIN controls AS c ON c.id = p.control_id
LEFT JOIN assets AS a ON a.id = p.asset_id
ORDER BY
    CASE p.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,
    p.poam_id ASC;
"""


def _md_cell(value: object) -> str:
    """Format a nullable value safely for Markdown table cells."""
    if value is None or value == "":
        return "-"
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_wisp_ssp_markdown(
    conn: sqlite3.Connection,
    db_path: str | Path = "",
    *,
    client_name: str | None = None,
    client_safe: bool = False,
) -> str:
    """Generate a structured Markdown WISP / SSP draft from all compliance tables."""
    eval_report: EvaluationReport = evaluate_compliance(conn=conn, db_path=db_path)
    boundaries = conn.execute(BOUNDARIES_SQL).fetchall()
    assets = conn.execute(ASSETS_SQL).fetchall()
    evidence_rows = conn.execute(EVIDENCE_SUMMARY_SQL).fetchall()
    poam_rows = conn.execute(POAM_DETAILS_SQL).fetchall()

    coverage_pct = (
        (eval_report.controls_with_evidence / eval_report.total_controls) * 100.0
        if eval_report.total_controls > 0
        else 0.0
    )

    lines: list[str] = [
        "# Written Information Security Program (WISP) & System Security Plan (SSP) Draft",
        "",
        "> **Status:** Working Draft: Generated from local compliance SQLite store and read-only evidence artifacts.",
        "",
        f"- **Generated At:** `{eval_report.generated_at}`",
        *([f"- **Prepared For:** {client_name}"] if client_name else []),
        *([] if client_safe else [f"- **Compliance Database:** `{eval_report.db_path or 'in-memory'}`"]),
        "",
        "## 1. Executive Summary & Readiness Metrics",
        "",
        "| Metric | Count / Value |",
        "| --- | ---: |",
        f"| CUI Boundaries Defined | {len(boundaries)} |",
        f"| In-Scope Assets Inventoried | {sum(1 for a in assets if a['in_scope'])} / {len(assets)} |",
        f"| Controls Tracked (WISP & NIST SP 800-171 / CMMC) | {eval_report.total_controls} |",
        f"| Controls Supported by Evidence | {eval_report.controls_with_evidence} ({coverage_pct:.1f}%) |",
        f"| Controls Missing Evidence | {eval_report.controls_missing_evidence} |",
        f"| Controls with Open POA&Ms | {eval_report.controls_with_open_poams} |",
        f"| Total Open / In-Progress POA&M Items | {eval_report.open_poam_total} |",
        f"| Flagged Controls Requiring Action | {eval_report.flagged_controls_count} |",
        "",
        "## 2. CUI System Boundaries & Data Flows",
        "",
    ]

    if not boundaries:
        lines.append("_No CUI boundaries are currently defined in `cui_boundaries`._")
    else:
        lines.extend(
            [
                "| Boundary ID | Name | Environment | CUI Category | Network Segment | Owner | Data Flow Summary |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for b in boundaries:
            lines.append(
                f"| `{b['boundary_id']}` | {_md_cell(b['name'])} | `{b['environment_type']}` | "
                f"{_md_cell(b['cui_category'])} | {_md_cell(b['network_segment'])} | "
                f"{_md_cell(b['owner'])} | {_md_cell(b['data_flow_summary'])} |"
            )
    lines.append("")

    lines.extend(["## 3. In-Scope Asset Inventory", ""])
    if not assets:
        lines.append("_No assets are currently recorded in `assets`._")
    else:
        lines.extend(
            [
                "| Asset ID | Hostname | Type | CMMC Category | OS | IP Address | Boundary | Owner | Scope |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for a in assets:
            os_label = " ".join(part for part in (a["os_name"], a["os_version"]) if part) or "-"
            boundary_label = (
                f"`{a['boundary_code']}`" if a["boundary_code"] else "-"
            )
            scope_label = "In Scope" if a["in_scope"] else "Out of Scope"
            lines.append(
                f"| `{a['asset_id']}` | `{a['hostname']}` | `{a['asset_type']}` | "
                f"{_md_cell(a['cmmc_asset_category'])} | {_md_cell(os_label)} | "
                f"{_md_cell(a['ip_address'])} | {boundary_label} | "
                f"{_md_cell(a['owner'])} | {scope_label} |"
            )
    lines.append("")

    lines.extend(["## 4. Collected Evidence Artifacts", ""])
    if not evidence_rows:
        lines.append("_No evidence artifacts have been ingested into `evidence_artifacts`._")
    else:
        lines.extend(
            [
                (
                    "| Collector | Timestamp | Asset | Linked Controls | Evidence File | SHA-256 |"
                    if client_safe
                    else "| Collector | Timestamp | Asset | Linked Controls | File Path | SHA-256 |"
                ),
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for e in evidence_rows:
            lines.append(
                f"| `{e['collector_name']}` | `{e['timestamp']}` | `{e['asset_code']}` | "
                f"{_md_cell(e['linked_controls'])} | `{Path(str(e['file_path'])).name if client_safe else e['file_path']}` | `{e['sha256']}` |"
            )
    lines.append("")

    flagged = [c for c in eval_report.controls if c.flagged]
    lines.extend(
        [
            "## 5. Flagged Control Gaps (Missing Evidence or Open POA&Ms)",
            "",
        ]
    )
    if not flagged:
        lines.append("All tracked controls have linked evidence and no open POA&M items.")
    else:
        lines.extend(
            [
                "| Control ID | Domain | WISP Section | NIST 800-171 | Evidence | Open POA&Ms | Gap Flags |",
                "| --- | --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for item in flagged:
            lines.append(
                f"| `{item.control_id}` | {_md_cell(item.domain)} | "
                f"{_md_cell(item.wisp_section)} | {_md_cell(item.nist_800_171_ref)} | "
                f"{item.evidence_count} | {item.open_poam_count} | "
                f"{_md_cell('; '.join(item.gap_reasons))} |"
            )
    lines.append("")

    lines.extend(["## 6. Plan of Action & Milestones (POA&M)", ""])
    if not poam_rows:
        lines.append("_No POA&M items are currently recorded in `poam_items`._")
    else:
        lines.extend(
            [
                "| POA&M ID | Control | Asset | Risk | Status | Target Date | Owner | Weakness & Remediation Plan |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for p in poam_rows:
            summary = f"**{_md_cell(p['weakness_title'])}**: {_md_cell(p['remediation_plan'])}"
            lines.append(
                f"| `{p['poam_id']}` | `{p['control_code']}` | `{p['asset_code']}` | "
                f"`{p['risk_level']}` | `{p['status']}` | "
                f"{_md_cell(p['scheduled_completion_date'])} | {_md_cell(p['responsible_party'])} | "
                f"{summary} |"
            )
    lines.append("")

    lines.extend(
        [
            "## 7. Control Implementation Matrix (WISP & NIST SP 800-171 / CMMC)",
            "",
            "| Control ID | Framework | WISP Section | NIST / Level | Status | Evidence | Open POA&Ms | Readiness |",
            "| --- | --- | --- | --- | --- | ---: | ---: | --- |",
        ]
    )
    for item in eval_report.controls:
        level = f"L{item.cmmc_level}" if item.cmmc_level is not None else "-"
        nist_level = f"{item.nist_800_171_ref or '-'} ({level})"
        readiness = "**FLAGGED**" if item.flagged else RESULT_LABELS.get(item.assessment_result, item.assessment_result)
        lines.append(
            f"| `{item.control_id}` | {_md_cell(item.framework)} | "
            f"{_md_cell(item.wisp_section)} | {nist_level} | `{item.status}` | "
            f"{item.evidence_count} | {item.open_poam_count} | {readiness} |"
        )
    lines.append("")

    return "\n".join(lines)


def generate_wisp_ssp_report(
    db_path: str | Path = DEFAULT_DB_PATH,
    output_path: Path | None = DEFAULT_REPORT_PATH,
    *,
    client_name: str | None = None,
    client_safe: bool = False,
) -> tuple[str, Path | None]:
    """Generate the WISP/SSP Markdown draft and optionally write it to disk."""
    resolved_db = Path(db_path)
    if str(db_path) != ":memory:" and not resolved_db.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved_db}")

    conn = get_connection(db_path)
    try:
        markdown = build_wisp_ssp_markdown(
            conn=conn,
            db_path=db_path,
            client_name=client_name,
            client_safe=client_safe or client_name is not None,
        )
    finally:
        conn.close()

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(markdown, encoding="utf-8")

    return markdown, output_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the WISP/SSP draft generator."""
    parser = argparse.ArgumentParser(
        description="Generate a structured Markdown WISP/SSP draft from the compliance SQLite database."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=f"Output Markdown file path (default: {DEFAULT_REPORT_PATH})",
    )
    parser.add_argument(
        "--client-name",
        type=str,
        default=None,
        help="Client organization name. When set, the draft is personalized and internal paths are omitted.",
    )
    parser.add_argument(
        "--client-safe",
        action="store_true",
        help="Omit the internal database path and show evidence file names instead of full paths.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print Markdown draft to stdout instead of writing a file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for WISP/SSP Markdown report generation."""
    args = parse_args(argv)
    target_output = None if args.stdout else args.output
    markdown, written_path = generate_wisp_ssp_report(
        db_path=args.db,
        output_path=target_output,
        client_name=args.client_name,
        client_safe=args.client_safe,
    )
    if written_path is not None:
        print(f"WISP/SSP draft saved to {written_path}")
    else:
        print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
