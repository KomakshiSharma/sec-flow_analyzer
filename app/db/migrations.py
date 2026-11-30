"""Database schema initialization matching docs/database.md."""

from __future__ import annotations

from pathlib import Path

from app.db.session import db_session

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'developer', 'security_admin')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL DEFAULT '["scan:read","scan:write"]',
    expires_at TEXT,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'parsing', 'analyzing', 'completed', 'failed')),
    languages_json TEXT NOT NULL DEFAULT '[]',
    llm_provider TEXT NOT NULL DEFAULT 'none',
    total_files INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    error_message TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS scan_files (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    language TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    line_count INTEGER NOT NULL,
    byte_size INTEGER NOT NULL,
    content TEXT
);

CREATE TABLE IF NOT EXISTS program_models (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    entry_points_json TEXT NOT NULL,
    call_graph_json TEXT NOT NULL,
    data_flows_json TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dataset_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    format TEXT NOT NULL CHECK (format IN ('osv_json', 'nvd_json', 'custom_json', 'jsonl', 'csv')),
    checksum_sha256 TEXT NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_advisories (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES dataset_sources(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    affected_ranges_json TEXT NOT NULL,
    fixed_versions_json TEXT NOT NULL DEFAULT '[]',
    vulnerable_symbols_json TEXT NOT NULL DEFAULT '[]',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss_score REAL,
    summary TEXT NOT NULL,
    references_json TEXT NOT NULL DEFAULT '[]',
    raw_record_json TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    advisory_id TEXT REFERENCES vulnerability_advisories(id) ON DELETE SET NULL,
    source_engine TEXT NOT NULL CHECK (source_engine IN ('known_dataset', 'deterministic_taint', 'semantic_llm')),
    title TEXT NOT NULL,
    cwe_id TEXT,
    cve_id TEXT,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    reachability_status TEXT NOT NULL CHECK (reachability_status IN ('reachable', 'imported', 'declared_only', 'direct_code')),
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    affected_code TEXT NOT NULL,
    execution_path_json TEXT NOT NULL DEFAULT '[]',
    explanation TEXT NOT NULL,
    suggested_fix_code TEXT,
    suggested_diff TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_advisories_pkg
    ON vulnerability_advisories (ecosystem, package_name);

CREATE INDEX IF NOT EXISTS idx_advisories_external_id
    ON vulnerability_advisories (external_id);

CREATE INDEX IF NOT EXISTS idx_findings_scan_severity
    ON findings (scan_id, severity);

CREATE INDEX IF NOT EXISTS idx_scans_user_created
    ON scans (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_created
    ON audit_logs (created_at DESC);
"""


def init_db(db_path: Path | None = None) -> None:
    """Create all tables and indexes if they do not exist."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)


if __name__ == "__main__":
    init_db()
