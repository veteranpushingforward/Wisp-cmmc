# WISP & CMMC Compliance Tool

Lightweight Python project for tracking Written Information Security Program (WISP) and NIST SP 800-171 / CMMC compliance controls, CUI boundaries, assets, evidence artifacts, and POA&M items in SQLite, paired with read-only local collectors.

## Directory Layout

- `schemas/init.sql`: SQLite schema (`controls`, `cui_boundaries`, `assets`, `evidence_artifacts`, `poam_items`).
- `src/wisp_cmmc/`: Database helpers, control catalog, control & scope seeders, ingestion, gap evaluation, and WISP/SSP report generator.
- `collectors/`: Read-only host posture and network/services collectors generating timestamped JSON artifacts with `.sha256` sidecars.
- `tests/`: Automated unit and integration tests.
- `reports/`: Generated WISP/SSP Markdown drafts.

## Quick Start

1. Seed WISP and NIST SP 800-171 / CMMC controls:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.seed --db data/wisp_cmmc.db
```

2. Seed sample CUI boundaries, in-scope assets (including the local Linux host), and POA&M items:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.seed_scope --db data/wisp_cmmc.db
```

3. Run the read-only collectors and register evidence in SQLite:

```bash
PYTHONPATH=src:. python3 -m wisp_cmmc.ingest --db data/wisp_cmmc.db --output-dir artifacts
PYTHONPATH=src:. python3 -m collectors.network_and_services --db data/wisp_cmmc.db --output-dir artifacts
```

4. Evaluate compliance gaps or generate the structured WISP/SSP Markdown draft:

```bash
PYTHONPATH=src python3 -m wisp_cmmc.evaluator --db data/wisp_cmmc.db
PYTHONPATH=src python3 -m wisp_cmmc.report --db data/wisp_cmmc.db --output reports/wisp_ssp_draft.md
```

5. Run tests:

```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -v
```

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE) for the full license text.
