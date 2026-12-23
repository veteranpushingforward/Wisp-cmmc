# WISP & CMMC Compliance Tool

Lightweight Python project for tracking Written Information Security Program (WISP) and NIST SP 800-171 / CMMC compliance controls, CUI boundaries, assets, evidence artifacts, and POA&M items in SQLite, paired with read-only local collectors and branded client PDF reports.

## Directory Layout

- `schemas/init.sql`: SQLite schema (`controls`, `cui_boundaries`, `assets`, `evidence_artifacts`, `poam_items`).
- `src/wisp_cmmc/`: Database helpers, control catalog, control & scope seeders, ingestion, evidence assessment, gap evaluation, WISP/SSP Markdown generator, and branded PDF report generator.
- `collectors/`: Read-only host posture and network/services collectors generating timestamped JSON artifacts with `.sha256` sidecars.
- `policies/`: Internal policy drafts.
- `policy_templates/`: Client-ready policy templates using `[Client Organization]` style placeholders (no internal hostnames or paths).
- `samples/`: Script that builds fictional sample client databases for the PDF reports.
- `tests/`: Automated unit and integration tests.
- `reports/`: Generated WISP/SSP Markdown drafts and PDF reports.

## Control Catalog

- **WISP** (17 controls): IRS Publication 4557 / FTC Safeguards Rule elements, tagged `framework = 'WISP'` with no CMMC level.
- **CMMC Level 1** (17 practices): all NIST SP 800-171 Rev 2 requirements behind the 15 FAR 52.204-21 basic safeguarding requirements, across 6 domains.
- **CMMC Level 2** (9 practices): tagged `framework = 'CMMC Level 2'`.

## Evidence Assessment

Linking an evidence file does not make a control pass. Collector JSON snapshots are parsed per control (MFA, disk encryption, antivirus, firewall, sudoers, patching, logging, listening services) and rated `pass`, `fail`, `partial`, or `collected_not_assessed`. Policy documents with unresolved placeholders such as `Pending Sign-Off` are rated `partial` and flagged. Controls marked `not_applicable` are not flagged for missing evidence.

## Quick Start

1. Seed WISP and NIST SP 800-171 / CMMC controls:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.seed --db data/wisp_cmmc.db
```

2. Seed sample CUI boundaries, in-scope assets (including the local Linux host), and POA&M items. Re-running this never resets POA&M statuses that were updated later:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.seed_scope --db data/wisp_cmmc.db
```

3. Run the read-only collectors and register evidence in SQLite. `--controls` fails with exit code 2 if any control ID is unknown or mistyped:

```bash
PYTHONPATH=src:. python3 -m wisp_cmmc.ingest --db data/wisp_cmmc.db --output-dir artifacts
PYTHONPATH=src:. python3 -m collectors.network_and_services --db data/wisp_cmmc.db --output-dir artifacts
```

4. Link manual policy evidence (a `.sha256` sidecar is written by default; use `--no-sidecar` to skip):

```bash
PYTHONPATH=src python3 -m wisp_cmmc.manage --db data/wisp_cmmc.db link-evidence --controls WISP-01 --file policy_templates/wisp_01_security_program_governance.md
```

5. Evaluate compliance gaps or generate the structured WISP/SSP Markdown draft (`--client-name` personalizes it and omits internal paths):

```bash
PYTHONPATH=src python3 -m wisp_cmmc.evaluator --db data/wisp_cmmc.db
PYTHONPATH=src python3 -m wisp_cmmc.report --db data/wisp_cmmc.db --output reports/wisp_ssp_draft.md --client-name "Client Name"
```

6. Generate branded client PDF reports:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.pdf_report wisp --db data/wisp_cmmc.db --client-name "Client Name" \
    --client-location "Phoenix, Arizona" --assessment-date 2026-12-18 --output reports/client_wisp_report.pdf
PYTHONPATH=src python3 -m wisp_cmmc.pdf_report cmmc-l1 --db data/wisp_cmmc.db --client-name "Client Name" \
    --output reports/client_cmmc_l1_report.pdf
```

Optional flags: `--assessor`, `--assessment-date`, `--client-location`, `--html-output` (also save the HTML), and `--sample` (marks the report as a sample and uses a fictional client name when `--client-name` is omitted).

Sample PDFs from fictional clients:

```bash
PYTHONPATH=src:. python3 samples/build_sample_data.py --kind wisp --db /tmp/sample_wisp.db
PYTHONPATH=src python3 -m wisp_cmmc.pdf_report wisp --db /tmp/sample_wisp.db --sample --output reports/VPF_WISP_Sample_Report.pdf
PYTHONPATH=src:. python3 samples/build_sample_data.py --kind cmmc-l1 --db /tmp/sample_cmmc.db
PYTHONPATH=src python3 -m wisp_cmmc.pdf_report cmmc-l1 --db /tmp/sample_cmmc.db --sample --output reports/VPF_CMMC_L1_Sample_Report.pdf
```

### PDF dependency

The Python package has no third-party dependencies. PDF rendering uses headless **Google Chrome or Chromium** installed on the system (`google-chrome`, `chromium`, or `chromium-browser`; override with `WISP_CMMC_BROWSER`). If no browser is available, use `--html-output` to save the branded HTML and print it to PDF from any browser.

The PDF reports are independent readiness assessments. They are not a formal CMMC certification, C3PAO assessment, or legal attestation.

7. Run tests:

```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -v
```
