"""Branded Veteran Pushing Forward LLC client PDF reports (WISP and CMMC Level 1).

Reports are rendered from HTML/CSS with headless Google Chrome or Chromium, so the
core package keeps zero third-party Python dependencies. The PDF renderer is an
optional external dependency; ``--html-output`` can save the HTML when no browser
is available.
"""

from __future__ import annotations

import argparse
import html
import os
import shutil
import sqlite3
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Sequence

from wisp_cmmc.controls_catalog import CMMC_L1_DOMAINS, CMMC_L1_NIST_REFS
from wisp_cmmc.db import DEFAULT_DB_PATH, get_connection
from wisp_cmmc.evaluator import ControlEvaluation, evaluate_compliance

BRAND_NAME = "Veteran Pushing Forward LLC"
BRAND_LOCATION = "Phoenix, Arizona"
BRAND_CERT = "SBA-certified VOSB and SDVOSB"
BRAND_PHONE = "(602) 456-0961"
BRAND_EMAIL = "david.ingles@veteranpushingforward.com"
BRAND_WEB = "veteranpushingforward.com"
DEFAULT_ASSESSOR = "David Ingles, Founder, Veteran Pushing Forward LLC"

DISCLAIMER = (
    "This report is an independent readiness assessment and planning document prepared by "
    "Veteran Pushing Forward LLC. It is not a formal CMMC certification, C3PAO assessment, "
    "or legal attestation."
)

BRAND_MARK_SVG = (
    '<svg class="mark" viewBox="0 0 64 64" aria-hidden="true">'
    '<path d="M32 3 7 12v18c0 15.5 10.6 26.6 25 31 14.4-4.4 25-15.5 25-31V12L32 3z" fill="#13305a"/>'
    '<path d="M32 7.6 11 15.2V30c0 13.2 8.8 22.7 21 26.7 12.2-4 21-13.5 21-26.7V15.2L32 7.6z" fill="none" stroke="#d4a72c" stroke-width="2.5"/>'
    '<path d="m32 17 3.5 10.7h11.3l-9.1 6.6 3.5 10.7-9.2-6.6-9.2 6.6 3.5-10.7-9.1-6.6h11.3z" fill="#d4a72c"/>'
    "</svg>"
)

STATUS_LABELS = {
    "pass": "Pass",
    "gap": "Gap",
    "partial": "Partial",
    "not_assessed": "Not Assessed",
    "not_applicable": "N/A",
}

EVIDENCE_LABELS = {
    "pass": "Supports",
    "fail": "Shows gap",
    "partial": "Partial",
    "collected_not_assessed": "Needs review",
}

PRIORITY_BY_RESULT = {"gap": "High", "partial": "Medium", "not_assessed": "Medium"}
PRIORITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
RISK_TO_PRIORITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}

REMEDIATION: dict[str, str] = {
    "WISP-01": "Designate a qualified individual in writing and approve the WISP.",
    "WISP-02": "Complete and document a written risk assessment covering all areas that handle client data.",
    "WISP-03": "Deliver security awareness training to all staff and retain signed acknowledgments.",
    "WISP-04": "Document screening steps and an access removal checklist for departing or seasonal staff.",
    "WISP-05": "Give every user a unique account, remove shared logins, and review admin rights.",
    "WISP-06": "Turn on multi-factor authentication for email, tax software, remote access, and cloud storage.",
    "WISP-07": "Enable full-disk encryption on laptops and workstations and use encrypted delivery for client documents.",
    "WISP-08": "Enable automatic updates and apply pending security patches on a set schedule.",
    "WISP-09": "Deploy managed anti-malware protection on every device and confirm it is active.",
    "WISP-10": "Confirm the firewall is enabled, secure Wi-Fi with WPA2/WPA3, and separate guest wireless.",
    "WISP-11": "Set up encrypted daily backups with an offline or offsite copy and test a restore.",
    "WISP-12": "Adopt a retention schedule and shred or wipe media before disposal.",
    "WISP-13": "Lock paper files and network equipment, and use clean-desk and screen-lock practices.",
    "WISP-14": "Adopt and test a written incident response plan with notification steps.",
    "WISP-15": "Inventory service providers, collect their safeguard commitments, and review them yearly.",
    "WISP-16": "Enable and review activity logs, and schedule periodic safeguard testing.",
    "WISP-17": "Schedule an annual WISP review and update the plan after changes or incidents.",
    "AC.L1-3.1.1": "Maintain an authorized user list and remove accounts that are not approved.",
    "AC.L1-3.1.2": "Restrict administrative functions to approved admins and document role permissions.",
    "AC.L1-3.1.20": "Inventory external systems (personal devices, cloud services) and control their connections.",
    "AC.L1-3.1.22": "Assign a reviewer to approve any FCI posted to public websites or portals.",
    "IA.L1-3.5.1": "Ensure every user and device has a unique identifier; eliminate shared accounts.",
    "IA.L1-3.5.2": "Enforce strong passwords or other authenticators before granting system access.",
    "MP.L1-3.8.3": "Adopt a media sanitization procedure and keep disposal records.",
    "PE.L1-3.10.1": "Limit physical access to systems and server or network areas to authorized staff.",
    "PE.L1-3.10.3": "Require visitor sign-in and escort visitors in areas with FCI systems.",
    "PE.L1-3.10.4": "Keep physical access logs (visitor log, badge, or alarm records).",
    "PE.L1-3.10.5": "Inventory keys, badges, and codes, and recover or change them when staff leave.",
    "SC.L1-3.13.1": "Confirm a boundary firewall is enabled and review inbound and outbound rules.",
    "SC.L1-3.13.5": "Place public-facing systems on a separate network segment or DMZ.",
    "SI.L1-3.14.1": "Apply security patches promptly and track patch status.",
    "SI.L1-3.14.2": "Deploy anti-malware protection at endpoints and email.",
    "SI.L1-3.14.4": "Enable automatic malware definition updates.",
    "SI.L1-3.14.5": "Schedule periodic full scans and enable real-time scanning of downloaded files.",
}


class PdfRenderError(RuntimeError):
    """Raised when no HTML-to-PDF renderer is available or rendering fails."""


@dataclass(frozen=True)
class ReportMeta:
    client_name: str
    client_location: str | None
    assessor: str
    assessment_date: str
    sample: bool = False


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _clean_copy(text: str) -> str:
    """Normalize dashes in report copy so no em dash appears in client output."""
    return text.replace("\u2014", " - ").replace("\u2013", "-")


def format_display_date(value: str) -> str:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return value
    return f"{parsed.strftime('%B')} {parsed.day}, {parsed.year}"


def find_browser() -> str | None:
    override = os.environ.get("WISP_CMMC_BROWSER")
    if override and Path(override).exists():
        return override
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def render_pdf_from_html(html_text: str, output_path: Path) -> Path:
    browser = find_browser()
    if browser is None:
        raise PdfRenderError(
            "No Chrome/Chromium browser found for PDF rendering. Install Google Chrome or "
            "Chromium, set WISP_CMMC_BROWSER, or use --html-output to save the HTML."
        )
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        html_path = Path(tmp) / "report.html"
        html_path.write_text(html_text, encoding="utf-8")
        cmd = [
            browser,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={output_path.resolve()}",
            html_path.resolve().as_uri(),
        ]
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if completed.returncode != 0 or not output_path.is_file():
        raise PdfRenderError(f"PDF rendering failed: {completed.stderr.strip()[:500]}")
    return output_path


# ---------------------------------------------------------------------------
# Data gathering
# ---------------------------------------------------------------------------

POAM_SQL = """
SELECT p.poam_id, c.control_id AS control_code, p.weakness_title, p.risk_level,
       p.remediation_plan, p.responsible_party, p.scheduled_completion_date, p.status
FROM poam_items AS p
JOIN controls AS c ON c.id = p.control_id
ORDER BY p.poam_id ASC;
"""


def _controls_for(conn: sqlite3.Connection, kind: str) -> list[ControlEvaluation]:
    report = evaluate_compliance(conn)
    if kind == "wisp":
        return [c for c in report.controls if c.framework == "WISP"]
    order = {ref: i for i, ref in enumerate(CMMC_L1_NIST_REFS)}
    items = [
        c for c in report.controls
        if c.framework == "CMMC Level 1" and c.nist_800_171_ref in order
    ]
    return sorted(items, key=lambda c: order[str(c.nist_800_171_ref)])


def _counts(controls: Sequence[ControlEvaluation]) -> dict[str, int]:
    counts = {k: 0 for k in STATUS_LABELS}
    for c in controls:
        counts[c.assessment_result] = counts.get(c.assessment_result, 0) + 1
    return counts


def _badge(result: str) -> str:
    label = STATUS_LABELS.get(result, result)
    return f'<span class="badge b-{_esc(result)}">{_esc(label)}</span>'


def _load_poams(conn: sqlite3.Connection) -> dict[str, list[sqlite3.Row]]:
    grouped: dict[str, list[sqlite3.Row]] = {}
    for row in conn.execute(POAM_SQL).fetchall():
        grouped.setdefault(str(row["control_code"]), []).append(row)
    return grouped


def _open_poams(control_id: str, poams: dict[str, list[sqlite3.Row]]) -> list[sqlite3.Row]:
    return [p for p in poams.get(control_id, []) if p["status"] in ("open", "in_progress")]


def _priority_for(control: ControlEvaluation, poams: dict[str, list[sqlite3.Row]]) -> str:
    linked = _open_poams(control.control_id, poams)
    if linked:
        labels = [RISK_TO_PRIORITY.get(str(p["risk_level"]), "Medium") for p in linked]
        return min(labels, key=lambda x: PRIORITY_ORDER.get(x, 2))
    return PRIORITY_BY_RESULT.get(control.assessment_result, "Low")


def _remediation_rows(
    controls: Sequence[ControlEvaluation],
    poams: dict[str, list[sqlite3.Row]],
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for c in controls:
        if c.assessment_result in ("pass", "not_applicable"):
            continue
        linked = _open_poams(c.control_id, poams)
        if linked:
            action = str(linked[0]["remediation_plan"])
            owner = str(linked[0]["responsible_party"] or "Client")
            target = str(linked[0]["scheduled_completion_date"] or "To be scheduled")
            ref = str(linked[0]["poam_id"])
        else:
            action = REMEDIATION.get(c.control_id, "Document the safeguard and collect evidence.")
            owner = "Client"
            target = "To be scheduled"
            ref = "Recommended"
        if c.evidence_count == 0:
            finding = "No evidence collected yet; control not assessed."
            if c.status == "partially_implemented":
                finding = "Recorded as partially implemented; evidence not yet linked."
        else:
            finding = c.evidence_detail or "Evidence collected but not yet assessed."
        if linked and c.evidence_result not in ("fail", "partial"):
            finding = f"{linked[0]['weakness_title']}. {finding}".strip()
        rows.append({
            "ref": ref,
            "control": c.control_id,
            "title": c.title,
            "priority": _priority_for(c, poams),
            "finding": finding,
            "action": action,
            "owner": owner,
            "target": target,
        })
    rows.sort(key=lambda r: (PRIORITY_ORDER.get(r["priority"], 2), r["control"]))
    return rows


# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------

CSS = """
:root{--navy-950:#050f1f;--navy-900:#081a33;--navy-800:#0b1f3a;--navy-700:#14325c;--navy-600:#1d4278;
--gold-400:#e2bb4a;--gold-500:#d4a72c;--gold-700:#7a5c0c;--red-600:#b22234;--ink:#152033;--ink-soft:#3d4a5f;
--line:#dde3ec;--bg-alt:#f4f6fa;}
*{box-sizing:border-box;}
@page{size:Letter;margin:0.62in 0.62in 0.72in 0.62in;}
@page:first{margin:0;}
html,body{margin:0;padding:0;}
body{font-family:Inter,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:var(--ink);font-size:9.6pt;line-height:1.45;
-webkit-print-color-adjust:exact;print-color-adjust:exact;}
.stripe{height:6px;background:linear-gradient(90deg,var(--red-600) 0 33.3%,#ffffff 33.3% 66.6%,var(--gold-500) 66.6% 100%);}
.cover{height:11in;background:var(--navy-900);color:#fff;position:relative;overflow:hidden;page-break-after:always;display:flex;flex-direction:column;}
.cover-inner{padding:0.85in 0.8in 0;flex:1;display:flex;flex-direction:column;}
.brand-row{display:flex;align-items:center;gap:14px;}
.mark{width:58px;height:58px;flex:none;}
.brand-name{font-weight:800;font-size:15pt;letter-spacing:.005em;color:#fff;}
.brand-sub{font-size:8pt;color:var(--gold-400);letter-spacing:.14em;text-transform:uppercase;font-weight:700;margin-top:3px;}
.cover-kicker{margin-top:1.55in;color:var(--gold-400);font-weight:700;letter-spacing:.16em;text-transform:uppercase;font-size:9.5pt;}
.cover h1{color:#fff;font-size:34pt;line-height:1.08;font-weight:800;letter-spacing:-.02em;margin:10px 0 12px;}
.cover .cover-sub{font-size:12.5pt;color:#d5deeb;max-width:6.2in;margin:0;}
.gold-rule{width:96px;height:4px;background:var(--gold-500);margin:26px 0 26px;border-radius:2px;}
.prepared-label{font-size:8.5pt;letter-spacing:.14em;text-transform:uppercase;color:#9fb0c8;font-weight:700;}
.prepared-client{font-size:20pt;font-weight:800;color:#fff;margin-top:4px;}
.prepared-loc{color:#d5deeb;font-size:11pt;margin-top:2px;}
.cover-meta{margin-top:auto;display:grid;grid-template-columns:1fr 1fr;gap:10px 28px;padding-bottom:0.35in;}
.cover-meta div span{display:block;}
.cover-meta .k{font-size:7.8pt;letter-spacing:.12em;text-transform:uppercase;color:#9fb0c8;font-weight:700;}
.cover-meta .v{font-size:10.5pt;color:#fff;font-weight:600;margin-top:2px;}
.sample-tag{display:inline-block;border:1.5px solid var(--gold-500);color:var(--gold-400);font-weight:800;letter-spacing:.14em;
font-size:8.5pt;padding:4px 10px;border-radius:999px;text-transform:uppercase;margin-top:18px;}
.cover-foot{background:var(--navy-950);padding:0.28in 0.8in;color:#9fb0c8;font-size:8.6pt;display:flex;justify-content:space-between;gap:16px;align-items:center;}
.cover-foot strong{color:#fff;}
.cover-foot div{white-space:nowrap;}
.pill{display:inline-block;font-size:7.8pt;font-weight:700;padding:3px 9px;border-radius:999px;border:1px solid rgba(255,255,255,.22);color:#d5deeb;}
.runhead{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid var(--navy-800);padding-bottom:6px;margin-bottom:16px;}
.runhead .l{display:flex;align-items:center;gap:8px;font-weight:800;color:var(--navy-900);font-size:9.5pt;}
.runhead .l .mark{width:22px;height:22px;}
.runhead .r{color:var(--ink-soft);font-size:8.4pt;}
h2{font-size:15.5pt;color:var(--navy-900);font-weight:800;margin:0 0 8px;letter-spacing:-.01em;page-break-after:avoid;}
h2 .num{color:var(--gold-700);margin-right:6px;}
h3{font-size:11pt;color:var(--navy-800);margin:14px 0 6px;font-weight:700;page-break-after:avoid;}
p{margin:0 0 8px;}
.section{margin-bottom:18px;}
.lead{font-size:10.2pt;color:var(--ink-soft);}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin:10px 0 12px;}
.card{border:1px solid var(--line);border-radius:10px;padding:9px 10px;background:#fff;border-top:4px solid var(--navy-700);}
.card .n{font-size:19pt;font-weight:800;color:var(--navy-900);line-height:1.05;}
.card .t{font-size:7.8pt;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--ink-soft);margin-top:3px;}
.card.c-pass{border-top-color:#1f8a4c;} .card.c-gap{border-top-color:var(--red-600);} .card.c-partial{border-top-color:var(--gold-500);}
.card.c-not_assessed{border-top-color:#8a96a8;} .card.c-score{border-top-color:var(--gold-500);background:var(--navy-900);}
.card.c-score .n{color:#fff;} .card.c-score .t{color:var(--gold-400);}
.bar{display:flex;height:12px;border-radius:999px;overflow:hidden;background:var(--bg-alt);border:1px solid var(--line);margin:4px 0 6px;}
.bar span{display:block;height:100%;}
.s-pass{background:#1f8a4c;} .s-gap{background:var(--red-600);} .s-partial{background:var(--gold-500);} .s-not_assessed{background:#b8c1cf;} .s-not_applicable{background:#e6eaf0;}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:8.2pt;color:var(--ink-soft);margin-bottom:8px;}
.legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px;vertical-align:-1px;}
.legend i.s-not_assessed{background:#b8c1cf;}
table{width:100%;border-collapse:collapse;margin:6px 0 10px;font-size:8.6pt;}
thead{display:table-header-group;}
th{background:var(--navy-800);color:#fff;text-align:left;font-weight:700;padding:6px 7px;font-size:8pt;letter-spacing:.02em;}
td{padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top;}
tbody tr:nth-child(even) td{background:var(--bg-alt);}
tr{page-break-inside:avoid;}
.dom-row{page-break-after:avoid;break-after:avoid;}
.dom-row td{page-break-after:avoid;}
td.id{font-weight:700;color:var(--navy-800);white-space:nowrap;}
.dom-row td{background:#e9eef6 !important;color:var(--navy-900);font-weight:800;font-size:8.6pt;letter-spacing:.03em;text-transform:uppercase;border-bottom:1px solid #cfd8e6;}
.small{font-size:8pt;color:var(--ink-soft);}
.poam-note{color:#9b1b2a;font-weight:700;margin-top:2px;}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-weight:700;font-size:7.6pt;white-space:nowrap;border:1px solid transparent;}
.b-pass{background:#e3f4ea;color:#146c39;border-color:#b7e2c7;}
.b-gap{background:#fbe6e8;color:#9b1b2a;border-color:#f1bfc5;}
.b-partial{background:#fdf3d8;color:#7a5c0c;border-color:#efd98f;}
.b-not_assessed{background:#eef1f5;color:#46536a;border-color:#d5dbe4;}
.b-not_applicable{background:#fff;color:#46536a;border-color:#c9d1dc;}
.prio{font-weight:700;white-space:nowrap;}
.p-Critical,.p-High{color:#9b1b2a;} .p-Medium{color:#7a5c0c;} .p-Low{color:#146c39;}
.callout{border-left:4px solid var(--gold-500);background:#fff8e6;color:var(--navy-900);padding:9px 12px;border-radius:8px;margin:8px 0 10px;font-size:9pt;}
.domains{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:6px 0 10px;}
.domain{border:1px solid var(--line);border-radius:10px;padding:8px 10px;page-break-inside:avoid;}
.domain .h{display:flex;justify-content:space-between;font-weight:700;color:var(--navy-900);font-size:9pt;}
.steps{margin:4px 0 8px;padding-left:18px;} .steps li{margin-bottom:5px;}
.signoff{display:grid;grid-template-columns:1fr 1fr;gap:18px 30px;margin-top:10px;}
.sig{page-break-inside:avoid;}
.sig .line{border-bottom:1.2px solid var(--navy-800);height:30px;margin-bottom:5px;}
.sig .lbl{font-size:8pt;color:var(--ink-soft);margin-top:9px;}
.sig .role{font-weight:700;color:var(--navy-900);font-size:9pt;margin-bottom:2px;}
.disclaimer{border:1px solid var(--line);background:var(--bg-alt);border-radius:8px;padding:9px 12px;font-size:8.3pt;color:var(--ink-soft);margin-top:14px;page-break-inside:avoid;}
.disclaimer strong{color:var(--navy-900);}
.endfoot{margin-top:14px;background:var(--navy-950);color:#9fb0c8;border-radius:10px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;gap:14px;page-break-inside:avoid;}
.endfoot .l{display:flex;gap:10px;align-items:center;}
.endfoot .mark{width:34px;height:34px;}
.endfoot strong{color:#fff;display:block;font-size:9.5pt;}
.endfoot .gold{color:var(--gold-400);font-weight:700;}
.pagebreak{page-break-before:always;}
.keep{page-break-inside:avoid;}
h2.sub{margin-top:18px;}
"""


def _cover(meta: ReportMeta, kicker: str, title: str, subtitle: str) -> str:
    sample = '<div><span class="sample-tag">Sample report - fictional client</span></div>' if meta.sample else ""
    location = f'<div class="prepared-loc">{_esc(meta.client_location)}</div>' if meta.client_location else ""
    return f"""
<section class="cover">
  <div class="stripe"></div>
  <div class="cover-inner">
    <div class="brand-row">{BRAND_MARK_SVG}<div><div class="brand-name">{BRAND_NAME}</div><div class="brand-sub">Veteran-owned &middot; Phoenix, AZ</div></div></div>
    <div class="cover-kicker">{_esc(kicker)}</div>
    <h1>{_esc(title)}</h1>
    <p class="cover-sub">{_esc(subtitle)}</p>
    {sample}
    <div class="gold-rule"></div>
    <div class="prepared-label">Prepared for</div>
    <div class="prepared-client">{_esc(meta.client_name)}</div>
    {location}
    <div class="cover-meta">
      <div><span class="k">Assessment date</span><span class="v">{_esc(format_display_date(meta.assessment_date))}</span></div>
      <div><span class="k">Prepared by</span><span class="v">{_esc(meta.assessor)}</span></div>
      <div><span class="k">Firm</span><span class="v">{BRAND_NAME} &middot; {BRAND_LOCATION}</span></div>
      <div><span class="k">Certification</span><span class="v">{BRAND_CERT}</span></div>
    </div>
  </div>
  <div class="cover-foot"><div><strong>{BRAND_PHONE}</strong> &nbsp;&middot;&nbsp; {BRAND_EMAIL} &nbsp;&middot;&nbsp; {BRAND_WEB}</div><div><span class="pill">{BRAND_CERT}</span></div></div>
</section>
"""


def _runhead(meta: ReportMeta, label: str) -> str:
    return (
        f'<div class="runhead"><div class="l">{BRAND_MARK_SVG}<span>{BRAND_NAME}</span></div>'
        f'<div class="r">{_esc(label)} &middot; {_esc(meta.client_name)}</div></div>'
    )


def _summary_cards(counts: dict[str, int], total: int, score_label: str, score_value: str) -> str:
    cards = [f'<div class="card c-score"><div class="n">{_esc(score_value)}</div><div class="t">{_esc(score_label)}</div></div>']
    for key in ("pass", "gap", "partial", "not_assessed"):
        cards.append(f'<div class="card c-{key}"><div class="n">{counts.get(key, 0)}</div><div class="t">{STATUS_LABELS[key]}</div></div>')
    cards_html = "".join(cards)
    bar = "".join(
        f'<span class="s-{key}" style="width:{(counts.get(key, 0) / total * 100) if total else 0:.2f}%"></span>'
        for key in ("pass", "partial", "gap", "not_assessed", "not_applicable")
    )
    legend = "".join(
        f'<span><i class="s-{key}"></i>{STATUS_LABELS[key]} ({counts.get(key, 0)})</span>'
        for key in ("pass", "partial", "gap", "not_assessed")
    )
    return f'<div class="cards">{cards_html}</div><div class="bar">{bar}</div><div class="legend">{legend}</div>'


def _evidence_cell(c: ControlEvaluation) -> str:
    if c.evidence_count == 0:
        return '<span class="small">None linked</span>'
    label = EVIDENCE_LABELS.get(c.evidence_result or "", "Needs review")
    if c.evidence_result == "collected_not_assessed" and c.assessment_result == "pass" and c.status == "implemented":
        label = "Reviewed"
    plural = "s" if c.evidence_count != 1 else ""
    return f'{_esc(label)}<div class="small">{c.evidence_count} item{plural}</div>'


def _finding_cell(c: ControlEvaluation) -> str:
    note = ""
    if c.open_poam_ids:
        note = f'<div class="small poam-note">Open POA&amp;M: {_esc(", ".join(c.open_poam_ids))}</div>'
    if c.assessment_result == "not_applicable":
        return '<span class="small">Marked not applicable.</span>' + note
    if c.evidence_count == 0:
        if c.status == "implemented":
            return '<span class="small">Recorded as implemented by assessor; evidence not yet linked.</span>' + note
        if c.status == "partially_implemented":
            return '<span class="small">Recorded as partially implemented; evidence not yet linked.</span>' + note
        return '<span class="small">No evidence collected yet.</span>' + note
    detail = _esc(_clean_copy(c.evidence_detail))
    if c.assessment_result == "pass" and c.evidence_result == "collected_not_assessed" and c.status == "implemented":
        detail = "Document reviewed and accepted by the assessor; no unresolved placeholders."
    return detail + note


def _status_table(controls: Sequence[ControlEvaluation], group_by_domain: bool, first_col: str) -> str:
    rows: list[str] = []
    current_domain = None
    for c in controls:
        if group_by_domain and c.domain != current_domain:
            current_domain = c.domain
            rows.append(f'<tr class="dom-row"><td colspan="5">{_esc(current_domain)}</td></tr>')
        section = c.wisp_section or ""
        section_html = (
            f'<div class="small">{_esc(section)}</div>' if section and c.framework == "WISP" else ""
        )
        rows.append(
            f'<tr><td class="id">{_esc(c.control_id)}</td>'
            f'<td><strong>{_esc(c.title)}</strong>{section_html}</td>'
            f'<td>{_evidence_cell(c)}</td><td>{_badge(c.assessment_result)}</td>'
            f'<td>{_finding_cell(c)}</td></tr>'
        )
    return (
        f'<table><thead><tr><th style="width:15%">{_esc(first_col)}</th><th style="width:27%">Control</th>'
        '<th style="width:12%">Evidence</th><th style="width:12%">Status</th><th>Finding</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def _poam_table(rows: Sequence[dict[str, str]]) -> str:
    if not rows:
        return "<p>No open gaps were identified. Continue monitoring and keep evidence current.</p>"
    body = "".join(
        f'<tr><td class="id">{_esc(r["control"])}<div class="small">{_esc(r["ref"])}</div></td>'
        f'<td class="prio p-{_esc(r["priority"])}">{_esc(r["priority"])}</td>'
        f'<td>{_esc(_clean_copy(r["finding"]))}</td>'
        f'<td>{_esc(_clean_copy(r["action"]))}</td>'
        f'<td>{_esc(r["owner"])}<div class="small">{_esc(r["target"])}</div></td></tr>'
        for r in rows
    )
    return (
        '<table><thead><tr><th style="width:15%">Control</th><th style="width:9%">Priority</th><th style="width:27%">Finding</th>'
        '<th>Recommended remediation</th><th style="width:15%">Owner / target</th></tr></thead>'
        f'<tbody>{body}</tbody></table>'
    )


def _signoff(meta: ReportMeta, client_role: str) -> str:
    return f"""
<div class="signoff">
  <div class="sig"><div class="role">Prepared by</div><div class="line"></div><div class="lbl">{_esc(meta.assessor)} &middot; Signature / Date</div></div>
  <div class="sig"><div class="role">Reviewed and acknowledged by client</div><div class="line"></div><div class="lbl">{_esc(client_role)}, {_esc(meta.client_name)} &middot; Signature / Date</div></div>
  <div class="sig"><div class="role">Client printed name and title</div><div class="line"></div><div class="lbl">Name / Title</div></div>
  <div class="sig"><div class="role">Target date for remediation review</div><div class="line"></div><div class="lbl">Date</div></div>
</div>
"""


def _closing() -> str:
    return f"""
<div class="disclaimer"><strong>Disclaimer.</strong> {_esc(DISCLAIMER)} Findings reflect the evidence made available and interviews conducted as of the assessment date. Safeguard status can change as systems, staff, and threats change.</div>
<div class="endfoot"><div class="l">{BRAND_MARK_SVG}<div><strong>{BRAND_NAME}</strong>{BRAND_LOCATION} &middot; <span class="gold">{BRAND_CERT}</span></div></div>
<div style="text-align:right;white-space:nowrap">{BRAND_PHONE}<br>{BRAND_EMAIL}<br>{BRAND_WEB}</div></div>
"""


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f"<title>{_esc(title)}</title><style>{CSS}</style></head><body>{body}</body></html>"
    )


def build_wisp_report_html(conn: sqlite3.Connection, meta: ReportMeta) -> str:
    controls = _controls_for(conn, "wisp")
    if not controls:
        raise ValueError("No WISP controls found. Run the seed command first.")
    counts = _counts(controls)
    applicable = len(controls) - counts.get("not_applicable", 0)
    score = round(counts.get("pass", 0) / applicable * 100) if applicable else 0
    poams = _load_poams(conn)
    rem = _remediation_rows(controls, poams)

    top_list = "".join(
        f"<li><strong>{_esc(r['control'])} {_esc(r['title'])}:</strong> {_esc(_clean_copy(r['action']))}</li>"
        for r in rem[:3]
    )
    priorities = f'<h3>Top priorities</h3><ol class="steps">{top_list}</ol>' if top_list else ""

    body = _cover(
        meta,
        "Written Information Security Program",
        "WISP Readiness Assessment",
        "A review of the firm's safeguards against IRS Publication 4557 and the FTC Safeguards Rule.",
    )
    body += _runhead(meta, "WISP Readiness Assessment")
    body += f"""
<section class="section">
  <h2><span class="num">1.</span>Executive Summary</h2>
  <p class="lead">{_esc(meta.client_name)} was assessed against {len(controls)} safeguards drawn from IRS Publication 4557,
  <em>Safeguarding Taxpayer Data</em>, and the FTC Safeguards Rule. Each safeguard is rated Pass, Partial, Gap, or Not Assessed
  based on the evidence reviewed. Evidence is evaluated on its content, so a linked document or scan counts toward a Pass only
  when it shows the safeguard is in place.</p>
  {_summary_cards(counts, len(controls), "Safeguards passing", f"{score}%")}
  <p>Of {len(controls)} safeguards, <strong>{counts.get('pass', 0)}</strong> passed, <strong>{counts.get('gap', 0)}</strong> are gaps,
  <strong>{counts.get('partial', 0)}</strong> are partially in place, and <strong>{counts.get('not_assessed', 0)}</strong> still need evidence or review.</p>
  {priorities}
</section>
<section class="section">
  <h2><span class="num">2.</span>Scope and Method</h2>
  <p>The review covered the administrative, technical, and physical safeguards the firm uses to protect customer information,
  including the designated security coordinator, risk assessment, employee management and training, information systems
  (access control, multi-factor authentication, encryption, patching, malware protection, network safeguards, backups, disposal,
  and physical safeguards), incident response, service provider oversight, monitoring and testing, and keeping the program current.</p>
  <p>Sources included client-provided policies and records, interviews with firm staff, and read-only technical checks where the
  client made systems available. Items without enough evidence are marked Not Assessed rather than assumed to pass.</p>
  <div class="callout">Tax and accounting firms that handle customer information are treated as financial institutions under the
  FTC Safeguards Rule and are expected to maintain a written information security plan. This report helps the firm plan that work.</div>
</section>
<section class="section pagebreak">
  <h2><span class="num">3.</span>Safeguard Status by Control</h2>
  {_status_table(controls, False, "WISP ID")}
</section>
<section class="section">
  <h2><span class="num">4.</span>Prioritized Remediation Plan</h2>
  <p>Recommended actions are ordered by priority. Target dates are proposals for the firm to confirm.</p>
  {_poam_table(rem)}
</section>
<section class="section keep">
  <h2><span class="num">5.</span>Client Sign-Off</h2>
  <p>By signing, the client acknowledges receipt of this assessment and the recommended remediation plan. Sign-off does not
  represent a certification or attestation of compliance.</p>
  {_signoff(meta, "Authorized representative")}
  {_closing()}
</section>
"""
    return _page(f"WISP Readiness Assessment - {meta.client_name}", body)


def build_cmmc_l1_report_html(conn: sqlite3.Connection, meta: ReportMeta) -> str:
    controls = _controls_for(conn, "cmmc-l1")
    refs = {c.nist_800_171_ref for c in controls}
    missing = [r for r in CMMC_L1_NIST_REFS if r not in refs]
    if missing:
        raise ValueError(f"CMMC Level 1 catalog incomplete; missing {', '.join(missing)}. Run the seed command.")
    counts = _counts(controls)
    applicable = len(controls) - counts.get("not_applicable", 0)
    score = round(counts.get("pass", 0) / applicable * 100) if applicable else 0
    poams = _load_poams(conn)
    rem = _remediation_rows(controls, poams)

    domain_cards = []
    for domain in CMMC_L1_DOMAINS:
        items = [c for c in controls if c.domain == domain]
        dc = _counts(items)
        app = len(items) - dc.get("not_applicable", 0)
        pct = round(dc.get("pass", 0) / app * 100) if app else 0
        bar = "".join(
            f'<span class="s-{key}" style="width:{(dc.get(key, 0) / len(items) * 100) if items else 0:.2f}%"></span>'
            for key in ("pass", "partial", "gap", "not_assessed", "not_applicable")
        )
        domain_cards.append(
            f'<div class="domain"><div class="h"><span>{_esc(domain)}</span><span>{dc.get("pass", 0)}/{app} met</span></div>'
            f'<div class="bar">{bar}</div><div class="small">{pct}% of practices passing</div></div>'
        )

    body = _cover(
        meta,
        "CMMC Level 1 Readiness",
        "CMMC Level 1 Readiness Report",
        "A readiness review of the 17 practices (15 requirements) in FAR 52.204-21 for protecting Federal Contract Information.",
    )
    body += _runhead(meta, "CMMC Level 1 Readiness Report")
    body += f"""
<section class="section">
  <h2><span class="num">1.</span>Readiness Summary</h2>
  <p class="lead">{_esc(meta.client_name)} was reviewed against all 17 NIST SP 800-171 Rev 2 practices that make up CMMC Level 1,
  across six domains. Practices are rated Pass, Partial, Gap, or Not Assessed based on the content of the evidence reviewed,
  not simply on whether a file was provided. CMMC Level 1 also calls for an annual self-assessment and affirmation by a senior
  official of the organization; this report helps prepare for that step.</p>
  {_summary_cards(counts, len(controls), "Readiness score", f"{score}%")}
  <h3>Readiness by domain</h3>
  <div class="domains">{"".join(domain_cards)}</div>
</section>
<section class="section">
  <h2><span class="num">2.</span>Scope</h2>
  <p>The review focused on the people, technology, facilities, and external service providers within the contractor's Level 1
  self-assessment scope: assets that process, store, or transmit Federal Contract Information (FCI). Evidence sources included
  policies and procedures, interviews, and read-only technical checks of in-scope systems where access was provided.</p>
</section>
<section class="section pagebreak">
  <h2><span class="num">3.</span>Practice Matrix</h2>
  {_status_table(controls, True, "Practice")}
</section>
<section class="section">
  <h2><span class="num">4.</span>Prioritized Gap and POA&amp;M Plan</h2>
  <p>CMMC Level 1 does not permit Plans of Action and Milestones in lieu of implemented practices. The items below are a
  prioritized remediation plan to close gaps before the annual self-assessment and affirmation.</p>
  {_poam_table(rem)}
</section>
<section class="section keep">
  <h2><span class="num">5.</span>Next Steps</h2>
  <ol class="steps">
    <li>Assign an owner and target date to each remediation item above, starting with High priority gaps.</li>
    <li>Collect or refresh evidence for every practice, including practices currently marked Not Assessed.</li>
    <li>Hold a remediation review with {BRAND_NAME} to confirm fixes and update practice status.</li>
    <li>Complete the annual Level 1 self-assessment and submit results and affirmation in SPRS through the organization's senior official.</li>
  </ol>
  <h3>Acknowledgment</h3>
  {_signoff(meta, "Senior official / authorized representative")}
  {_closing()}
</section>
"""
    return _page(f"CMMC Level 1 Readiness Report - {meta.client_name}", body)


def generate_pdf_report(
    *,
    kind: str,
    db_path: Path,
    output_path: Path | None,
    meta: ReportMeta,
    html_output: Path | None = None,
) -> tuple[str, Path | None]:
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    conn = get_connection(db_path)
    try:
        if kind == "wisp":
            html_text = build_wisp_report_html(conn, meta)
        elif kind == "cmmc-l1":
            html_text = build_cmmc_l1_report_html(conn, meta)
        else:
            raise ValueError(f"Unknown report type: {kind}")
    finally:
        conn.close()
    html_text = html_text.replace("\u2014", " - ")
    if html_output is not None:
        html_output.parent.mkdir(parents=True, exist_ok=True)
        html_output.write_text(html_text, encoding="utf-8")
    written = None
    if output_path is not None:
        written = render_pdf_from_html(html_text, Path(output_path))
    return html_text, written


SAMPLE_CLIENTS = {
    "wisp": ("Sample Tax & Accounting Group (Fictional)", "Phoenix, Arizona"),
    "cmmc-l1": ("Sample Precision Manufacturing (Fictional)", "Mesa, Arizona"),
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate branded Veteran Pushing Forward LLC client PDF reports (WISP or CMMC Level 1)."
    )
    parser.add_argument("kind", choices=("wisp", "cmmc-l1"), help="Report template to generate.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help=f"SQLite database (default: {DEFAULT_DB_PATH})")
    parser.add_argument("--output", type=Path, default=None, help="Output PDF path.")
    parser.add_argument("--html-output", type=Path, default=None, help="Optional path to also save the report HTML.")
    parser.add_argument("--client-name", type=str, default=None, help="Client organization name (required unless --sample).")
    parser.add_argument("--client-location", type=str, default=None, help="Optional client city/state or address line.")
    parser.add_argument("--assessor", type=str, default=DEFAULT_ASSESSOR, help="Assessor name and title.")
    parser.add_argument("--assessment-date", type=str, default=None, help="Assessment date YYYY-MM-DD (default: today).")
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Mark the report as a sample and use a fictional client name if --client-name is omitted.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    client_name = args.client_name
    client_location = args.client_location
    if not client_name:
        if not args.sample:
            print("Error: --client-name is required (or pass --sample to use a fictional sample client).")
            return 2
        client_name, sample_location = SAMPLE_CLIENTS[args.kind]
        client_location = client_location or sample_location
    assessment_date = args.assessment_date or date.today().isoformat()
    try:
        datetime.strptime(assessment_date, "%Y-%m-%d")
    except ValueError:
        print(f"Error: --assessment-date must be YYYY-MM-DD, got '{assessment_date}'.")
        return 2
    output = args.output
    if output is None and args.html_output is None:
        slug = "wisp" if args.kind == "wisp" else "cmmc_l1"
        output = Path("reports") / f"{slug}_report.pdf"
    meta = ReportMeta(
        client_name=client_name,
        client_location=client_location,
        assessor=args.assessor,
        assessment_date=assessment_date,
        sample=args.sample,
    )
    try:
        _, written = generate_pdf_report(
            kind=args.kind,
            db_path=args.db,
            output_path=output,
            meta=meta,
            html_output=args.html_output,
        )
    except (FileNotFoundError, ValueError, PdfRenderError) as exc:
        print(f"Error: {exc}")
        return 1
    if written is not None:
        print(f"PDF report saved: {written}")
    if args.html_output is not None:
        print(f"HTML report saved: {args.html_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
