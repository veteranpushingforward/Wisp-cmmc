"""Gap evaluation module querying controls, evidence, and POA&M items."""

from __future__ import annotations

import argparse
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from wisp_cmmc.db import DEFAULT_DB_PATH, get_connection

OPEN_POAM_STATUSES = ("open", "in_progress")

CONTROL_EVAL_SQL = """
SELECT
    c.id AS pk,
    c.control_id,
    c.framework,
    c.domain,
    c.wisp_section,
    c.nist_800_171_ref,
    c.cmmc_level,
    c.title,
    c.status,
    COUNT(DISTINCT e.id) AS evidence_count,
    MAX(e.timestamp) AS latest_evidence_at
FROM controls AS c
LEFT JOIN evidence_artifacts AS e ON e.control_id = c.id
GROUP BY c.id
ORDER BY c.id ASC;
"""

OPEN_POAMS_SQL = """
SELECT
    p.control_id AS control_pk,
    p.poam_id,
    p.risk_level,
    p.status,
    p.weakness_title
FROM poam_items AS p
WHERE p.status IN ('open', 'in_progress')
ORDER BY p.id ASC;
"""


@dataclass(frozen=True)
class ControlEvaluation:
    """Gap-evaluation state for a single WISP / CMMC control."""

    control_id: str
    framework: str
    domain: str
    wisp_section: str | None
    nist_800_171_ref: str | None
    cmmc_level: int | None
    title: str
    status: str
    evidence_count: int
    latest_evidence_at: str | None
    open_poam_count: int
    open_poam_ids: tuple[str, ...]
    missing_evidence: bool
    has_open_poam: bool
    flagged: bool
    gap_reasons: tuple[str, ...]


@dataclass(frozen=True)
class EvaluationReport:
    """Aggregated compliance gap report across controls, evidence, and POA&Ms."""

    generated_at: str
    db_path: str
    total_controls: int
    controls_with_evidence: int
    controls_missing_evidence: int
    controls_with_open_poams: int
    flagged_controls_count: int
    open_poam_total: int
    controls: tuple[ControlEvaluation, ...]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evaluate_compliance(
    conn: sqlite3.Connection,
    db_path: str | Path = "",
) -> EvaluationReport:
    """Evaluate all controls for missing evidence or open POA&M items."""
    control_rows = conn.execute(CONTROL_EVAL_SQL).fetchall()
    poam_rows = conn.execute(OPEN_POAMS_SQL).fetchall()

    poams_by_control: dict[int, list[str]] = {}
    for row in poam_rows:
        pk = int(row["control_pk"])
        poams_by_control.setdefault(pk, []).append(str(row["poam_id"]))

    evaluations: list[ControlEvaluation] = []
    for row in control_rows:
        pk = int(row["pk"])
        evidence_count = int(row["evidence_count"])
        open_poam_ids = tuple(poams_by_control.get(pk, []))
        open_poam_count = len(open_poam_ids)

        missing_evidence = evidence_count == 0
        has_open_poam = open_poam_count > 0

        reasons: list[str] = []
        if missing_evidence:
            reasons.append("Missing evidence")
        if has_open_poam:
            reasons.append(f"Open POA&M ({', '.join(open_poam_ids)})")

        evaluations.append(
            ControlEvaluation(
                control_id=str(row["control_id"]),
                framework=str(row["framework"]),
                domain=str(row["domain"]),
                wisp_section=row["wisp_section"],
                nist_800_171_ref=row["nist_800_171_ref"],
                cmmc_level=row["cmmc_level"],
                title=str(row["title"]),
                status=str(row["status"]),
                evidence_count=evidence_count,
                latest_evidence_at=row["latest_evidence_at"],
                open_poam_count=open_poam_count,
                open_poam_ids=open_poam_ids,
                missing_evidence=missing_evidence,
                has_open_poam=has_open_poam,
                flagged=missing_evidence or has_open_poam,
                gap_reasons=tuple(reasons),
            )
        )

    total = len(evaluations)
    with_evidence = sum(1 for item in evaluations if not item.missing_evidence)
    missing_evidence_count = sum(1 for item in evaluations if item.missing_evidence)
    with_open_poams = sum(1 for item in evaluations if item.has_open_poam)
    flagged_count = sum(1 for item in evaluations if item.flagged)

    return EvaluationReport(
        generated_at=_utc_now_iso(),
        db_path=str(db_path),
        total_controls=total,
        controls_with_evidence=with_evidence,
        controls_missing_evidence=missing_evidence_count,
        controls_with_open_poams=with_open_poams,
        flagged_controls_count=flagged_count,
        open_poam_total=len(poam_rows),
        controls=tuple(evaluations),
    )


def evaluate_database(db_path: str | Path = DEFAULT_DB_PATH) -> EvaluationReport:
    """Open an existing SQLite database and evaluate compliance gaps."""
    resolved = Path(db_path)
    if str(db_path) != ":memory:" and not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved}")
    conn = get_connection(db_path)
    try:
        return evaluate_compliance(conn=conn, db_path=db_path)
    finally:
        conn.close()


def _md_escape(value: str | None) -> str:
    """Escape pipe characters for clean Markdown table cells."""
    if not value:
        return "-"
    return value.replace("|", "\\|")


def render_markdown_summary(report: EvaluationReport) -> str:
    """Render a starter Markdown WISP / SSP compliance status summary."""
    coverage_pct = (
        (report.controls_with_evidence / report.total_controls) * 100.0
        if report.total_controls > 0
        else 0.0
    )

    lines: list[str] = [
        "# WISP & CMMC / SSP Starter Status Summary",
        "",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **Database:** `{report.db_path or 'in-memory'}`",
        "",
        "## Executive Overview",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total Tracked Controls | {report.total_controls} |",
        f"| Controls with Evidence | {report.controls_with_evidence} ({coverage_pct:.1f}%) |",
        f"| Controls Missing Evidence | {report.controls_missing_evidence} |",
        f"| Controls with Open POA&Ms | {report.controls_with_open_poams} |",
        f"| Total Open POA&M Items | {report.open_poam_total} |",
        f"| Flagged Controls Requiring Action | {report.flagged_controls_count} |",
        "",
    ]

    flagged = [c for c in report.controls if c.flagged]
    lines.append("## Flagged Controls (Missing Evidence or Open POA&Ms)")
    lines.append("")
    if not flagged:
        lines.append("No compliance gaps flagged; all controls have evidence and no open POA&Ms.")
    else:
        lines.extend(
            [
                "| Control ID | Domain | WISP Section | Evidence | Open POA&Ms | Gap Flags |",
                "| --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for item in flagged:
            lines.append(
                f"| `{item.control_id}` | {_md_escape(item.domain)} | "
                f"{_md_escape(item.wisp_section)} | {item.evidence_count} | "
                f"{item.open_poam_count} | {_md_escape('; '.join(item.gap_reasons))} |"
            )
    lines.append("")

    supported = [c for c in report.controls if not c.missing_evidence]
    lines.append("## Controls Supported by Collected Evidence")
    lines.append("")
    if not supported:
        lines.append("No controls currently have linked evidence artifacts.")
    else:
        lines.extend(
            [
                "| Control ID | Title | Evidence Count | Latest Timestamp | Open POA&Ms |",
                "| --- | --- | ---: | --- | ---: |",
            ]
        )
        for item in supported:
            lines.append(
                f"| `{item.control_id}` | {_md_escape(item.title)} | "
                f"{item.evidence_count} | {_md_escape(item.latest_evidence_at)} | "
                f"{item.open_poam_count} |"
            )
    lines.append("")

    lines.append("## Starter WISP / SSP Control Baseline")
    lines.append("")
    lines.extend(
        [
            "| Control ID | Framework | NIST 800-171 | Level | Status | Readiness |",
            "| --- | --- | --- | ---: | --- | --- |",
        ]
    )
    for item in report.controls:
        level = f"L{item.cmmc_level}" if item.cmmc_level is not None else "-"
        readiness = "Action Required" if item.flagged else "Evidence Linked"
        lines.append(
            f"| `{item.control_id}` | {_md_escape(item.framework)} | "
            f"{_md_escape(item.nist_800_171_ref)} | {level} | "
            f"`{item.status}` | {readiness} |"
        )
    lines.append("")

    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the gap evaluation tool."""
    parser = argparse.ArgumentParser(
        description="Evaluate WISP/CMMC compliance gaps and output a Markdown SSP status summary."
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
        default=None,
        help="Optional output path to write the Markdown summary (defaults to stdout).",
    )
    parser.add_argument(
        "--fail-on-gaps",
        action="store_true",
        help="Exit with status code 1 if any controls are flagged with gaps.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for gap evaluation and Markdown summary generation."""
    args = parse_args(argv)
    report = evaluate_database(db_path=args.db)
    markdown = render_markdown_summary(report)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(markdown, encoding="utf-8")
        print(f"Markdown status summary written to {args.output}")
    else:
        print(markdown)

    if args.fail_on_gaps and report.flagged_controls_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
