-- SQLite schema for WISP & NIST SP 800-171 / CMMC compliance tracking.
-- Foreign keys must be enabled per-connection in SQLite (PRAGMA foreign_keys = ON).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS controls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    control_id TEXT NOT NULL UNIQUE,
    framework TEXT NOT NULL,
    domain TEXT NOT NULL,
    nist_800_171_ref TEXT,
    cmmc_practice_id TEXT,
    wisp_section TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    cmmc_level INTEGER CHECK (cmmc_level IN (1, 2, 3)),
    status TEXT NOT NULL DEFAULT 'not_assessed'
        CHECK (status IN ('not_assessed', 'implemented', 'partially_implemented', 'planned', 'not_applicable')),
    owner TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS cui_boundaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    boundary_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT,
    environment_type TEXT NOT NULL
        CHECK (environment_type IN ('on_prem', 'cloud', 'hybrid', 'enclave')),
    cui_category TEXT NOT NULL DEFAULT 'CUI Basic',
    network_segment TEXT,
    data_flow_summary TEXT,
    owner TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    asset_type TEXT NOT NULL
        CHECK (asset_type IN ('workstation', 'server', 'network_device', 'cloud_service', 'application', 'other')),
    cmmc_asset_category TEXT NOT NULL DEFAULT 'CUI'
        CHECK (cmmc_asset_category IN ('CUI', 'Security Protection', 'Contractor Risk Managed', 'Specialized', 'Out of Scope')),
    os_name TEXT,
    os_version TEXT,
    ip_address TEXT,
    boundary_id INTEGER REFERENCES cui_boundaries(id) ON DELETE SET NULL,
    owner TEXT,
    in_scope INTEGER NOT NULL DEFAULT 1 CHECK (in_scope IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL UNIQUE,
    control_id INTEGER REFERENCES controls(id) ON DELETE SET NULL,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    collector_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    summary TEXT,
    metadata_json TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS poam_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    poam_id TEXT NOT NULL UNIQUE,
    control_id INTEGER NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    weakness_title TEXT NOT NULL,
    weakness_description TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'medium'
        CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    remediation_plan TEXT NOT NULL,
    milestones TEXT,
    responsible_party TEXT,
    scheduled_completion_date TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'completed', 'risk_accepted', 'closed')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_controls_domain ON controls(domain);
CREATE INDEX IF NOT EXISTS idx_controls_nist_ref ON controls(nist_800_171_ref);
CREATE INDEX IF NOT EXISTS idx_controls_cmmc_id ON controls(cmmc_practice_id);
CREATE INDEX IF NOT EXISTS idx_assets_boundary ON assets(boundary_id);
CREATE INDEX IF NOT EXISTS idx_evidence_control ON evidence_artifacts(control_id);
CREATE INDEX IF NOT EXISTS idx_evidence_timestamp ON evidence_artifacts(timestamp);
CREATE INDEX IF NOT EXISTS idx_poam_control ON poam_items(control_id);
CREATE INDEX IF NOT EXISTS idx_poam_status ON poam_items(status);
