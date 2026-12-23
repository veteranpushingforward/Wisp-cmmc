"""Gap evaluation module querying controls, evidence, and POA&M items."""

from __future__ import annotations

import argparse
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from wisp_cmmc.db import DEFAULT_DB_PATH, get_connection
from wisp_cmmc.evidence_assessment import (
    FAIL,
    NOT_ASSESSED,
    PARTIAL,
    PASS,
    assess_all_evidence,
    combine_findings,
)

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
    evidence_result: str | None = None
    evidence_detail: str = ""
    assessment_result: str = "not_assessed"
    has_placeholders: bool = False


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
    result_counts: tuple[tuple[str, int], ...] = ()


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

    findings_by_control = assess_all_evidence(conn)

    evaluations: list[ControlEvaluation] = []
    for row in control_rows:
        pk = int(row["pk"])
        control_code = str(row["control_id"])
        status = str(row["status"])
        evidence_count = int(row["evidence_count"])
        open_poam_ids = tuple(poams_by_control.get(pk, []))
        open_poam_count = len(open_poam_ids)

        missing_evidence = evidence_count == 0
        has_open_poam = open_poam_count > 0
        findings = findings_by_control.get(control_code, [])
        evidence_result, evidence_detail = combine_findings(findings)
        has_placeholders = any(f.placeholders for f in findings)

        assessment_result = _assessment_result(
            status=status,
            evidence_count=evidence_count,
            evidence_result=evidence_result,
            has_open_poam=has_open_poam,
            has_placeholders=has_placeholders,
        )

        reasons: list[str] = []
        if status == "not_applicable":
            pass  # not applicable controls are never flagged for missing evidence
        else:
            if missing_evidence:
                reasons.append("Missing evidence")
            elif evidence_result == FAIL:
                reasons.append("Evidence shows safeguard not met")
            elif evidence_result == PARTIAL:
                reasons.append(
                    "Evidence contains unresolved placeholders"
                    if has_placeholders
                    else "Evidence shows safeguard partially met"
                )
            elif evidence_result == NOT_ASSESSED and status not in ("implemented",):
                reasons.append("Evidence collected, not yet assessed")
            if status == "planned":
                reasons.append("Control status: planned")
            elif status == "partially_implemented":
                reasons.append("Control status: partially implemented")
        if has_open_poam:
            reasons.append(f"Open POA&M ({', '.join(open_poam_ids)})")

        evaluations.append(
            ControlEvaluation(
                control_id=control_code,
                framework=str(row["framework"]),
                domain=str(row["domain"]),
                wisp_section=row["wisp_section"],
                nist_800_171_ref=row["nist_800_171_ref"],
                cmmc_level=row["cmmc_level"],
                title=str(row["title"]),
                status=status,
                evidence_count=evidence_count,
                latest_evidence_at=row["latest_evidence_at"],
                open_poam_count=open_poam_count,
                open_poam_ids=open_poam_ids,
                missing_evidence=missing_evidence,
                has_open_poam=has_open_poam,
                flagged=bool(reasons),
                gap_reasons=tuple(reasons),
                evidence_result=evidence_result,
                evidence_detail=evidence_detail,
                assessment_result=assessment_result,
                has_placeholders=has_placeholders,
            )
        )

    total = len(evaluations)
    with_evidence = sum(1 for item in evaluations if not item.missing_evidence)
    missing_evidence_count = sum(1 for item in evaluations if item.missing_evidence)
    with_open_poams = sum(1 for item in evaluations if item.has_open_poam)
    flagged_count = sum(1 for item in evaluations if item.flagged)

    counts: dict[str, int] = {}
    for item in evaluations:
        counts[item.assessment_result] = counts.get(item.assessment_result, 0) + 1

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
        result_counts=tuple(sorted(counts.items())),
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


RESULT_LABELS = {
    "pass": "Pass",
    "gap": "Gap",
    "partial": "Partial",
    "not_assessed": "Not Assessed",
    "not_applicable": "Not Applicable",
}


def _assessment_result(
    *,
    status: str,
    evidence_count: int,
    evidence_result: str | None,
    has_open_poam: bool,
    has_placeholders: bool,
) -> str:
    """Derive the overall assessment result for a control.

    Evidence file presence alone never yields ``pass``. Evidence content must
    show the safeguard is met, or an assessor must have recorded the control as
    ``implemented`` with no contrary evidence.
    """
    if status == "not_applicable":
        return "not_applicable"
    if evidence_result == FAIL:
        return "gap"
    if has_open_poam:
        return "gap"
    if evidence_result == PARTIAL or has_placeholders:
        return "partial"
    if status in ("planned", "partially_implemented"):
        return "partial" if status == "partially_implemented" else "gap"
    if evidence_count == 0:
        return "pass" if status == "implemented" else "not_assessed"
    if evidence_result == PASS:
        return "pass"
    # Evidence collected but not assessed (manual docs, unreadable checks).
    if status == "implemented":
        return "pass"
    return "not_assessed"


def _md_escape(value: str | None) -> str:
    """Escape pipe characters for clean Markdown table cells."""
    if not value:
        return "-"
    return value.replace("|", "\\|")


def render_markdown_summary(report: EvaluationReport, include_db_path: bool = True) -> str:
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
        *([f"- **Database:** `{report.db_path}`"] if report.db_path and include_db_path else []),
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
    ]
    for key in ("pass", "gap", "partial", "not_assessed", "not_applicable"):
        value = dict(report.result_counts).get(key, 0)
        lines.append(f"| Assessment: {RESULT_LABELS[key]} | {value} |")
    lines.append("")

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
    lines.append("## Controls with Collected Evidence")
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
        lines.append(
            "Evidence presence alone does not mean a control passes; see the evidence result column below."
        )
    lines.append("")

    lines.append("## Starter WISP / SSP Control Baseline")
    lines.append("")
    lines.extend(
        [
            "| Control ID | Framework | NIST 800-171 | Level | Status | Evidence Result | Assessment |",
            "| --- | --- | --- | ---: | --- | --- | --- |",
        ]
    )
    for item in report.controls:
        level = f"L{item.cmmc_level}" if item.cmmc_level is not None else "-"
        evidence_label = (
            "none" if item.missing_evidence else (item.evidence_result or NOT_ASSESSED)
        )
        assessment = RESULT_LABELS.get(item.assessment_result, item.assessment_result)
        if item.flagged and item.assessment_result == "pass":
            assessment = f"{assessment} (review)"
        lines.append(
            f"| `{item.control_id}` | {_md_escape(item.framework)} | "
            f"{_md_escape(item.nist_800_171_ref)} | {level} | "
            f"`{item.status}` | `{evidence_label}` | {assessment} |"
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
        "--client-safe",
        action="store_true",
        help="Omit the internal database path from the Markdown summary.",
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
    markdown = render_markdown_summary(report, include_db_path=not args.client_safe)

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
