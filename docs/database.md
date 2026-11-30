# Database Design — SecFlow Analyzer

## 1. Storage Strategy

- **Default Engine (v1)**: **SQLite 3** with `WAL` (Write-Ahead Logging) mode, `foreign_keys = ON`, and `busy_timeout = 5000`. Zero external service overhead while supporting concurrent reads during SSE streaming.
- **Scale-Up Engine**: **PostgreSQL 15+** via SQLAlchemy / async DB abstraction using standard ANSI-compatible types (`TEXT`, `INTEGER`, `REAL`, `TIMESTAMP`, JSON columns).
- **Privacy / Retention Modes**:
  - `RETENTION_MODE = "metadata_only"` (recommended default for sensitive code): Stores scan metadata, `ProgramModel` summaries, and `findings`, while keeping raw pasted source files in memory only during the active scan (`scan_files.content` stored as SHA-256 hash only).
  - `RETENTION_MODE = "full"`: Stores submitted file text in `scan_files` for historical diff viewing and re-scans.

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    users ||--o{ api_keys : owns
    users ||--o{ scans : initiates
    users ||--o{ audit_logs : generates
    scans ||--o{ scan_files : contains
    scans ||--o| program_models : produces
    scans ||--o{ findings : discovers
    dataset_sources ||--o{ vulnerability_advisories : provides
    vulnerability_advisories ||--o{ findings : references

    users {
        text id PK
        text email UK
        text password_hash
        text role
        integer is_active
        text created_at
    }

    api_keys {
        text id PK
        text user_id FK
        text name
        text key_prefix
        text key_hash UK
        text scopes_json
        text expires_at
        text last_used_at
        text revoked_at
        text created_at
    }

    scans {
        text id PK
        text user_id FK
        text status
        text languages_json
        text llm_provider
        integer total_files
        integer total_findings
        real risk_score
        text error_message
        text created_at
        text completed_at
    }

    scan_files {
        text id PK
        text scan_id FK
        text file_path
        text language
        text sha256_hash
        integer line_count
        integer byte_size
        text content
    }

    program_models {
        text scan_id PK, FK
        text entry_points_json
        text call_graph_json
        text data_flows_json
        text dependencies_json
        text summary_json
        text created_at
    }

    findings {
        text id PK
        text scan_id FK
        text advisory_id FK
        text source_engine
        text title
        text cwe_id
        text cve_id
        text severity
        real confidence
        text reachability_status
        text file_path
        integer line_start
        integer line_end
        text affected_code
        text execution_path_json
        text explanation
        text suggested_fix_code
        text suggested_diff
        text created_at
    }

    dataset_sources {
        text id PK
        text name
        text format
        text checksum_sha256
        integer record_count
        text imported_at
    }

    vulnerability_advisories {
        text id PK
        text source_id FK
        text external_id
        text ecosystem
        text package_name
        text affected_ranges_json
        text fixed_versions_json
        text vulnerable_symbols_json
        text cwe_ids_json
        text severity
        real cvss_score
        text summary
        text references_json
        text raw_record_json
        text updated_at
    }

    audit_logs {
        text id PK
        text user_id FK
        text action
        text resource_type
        text resource_id
        text metadata_json
        text ip_address
        text created_at
    }
```

---

## 3. Canonical SQL DDL (SQLite Reference)

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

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
    content TEXT -- NULL when RETENTION_MODE='metadata_only'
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
    external_id TEXT NOT NULL,          -- e.g. CVE-2024-XXXX or GHSA-XXXX
    ecosystem TEXT NOT NULL,            -- e.g. PyPI, npm
    package_name TEXT NOT NULL,         -- normalized lowercase package name
    affected_ranges_json TEXT NOT NULL, -- e.g. [{"introduced":"0","fixed":"2.32.0"}] or specifier string
    fixed_versions_json TEXT NOT NULL DEFAULT '[]',
    vulnerable_symbols_json TEXT NOT NULL DEFAULT '[]', -- optional function/module hints for reachability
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
```

---

## 4. Critical Indexes

```sql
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
```

---

## 5. Dataset-Agnostic Import Mapping Contract

Because your dataset format is still open, `vulnerability_advisories` is designed to ingest **any** vulnerability dataset (OSV, NVD, GitHub Advisory, CSV, or custom JSON) via a declarative **Field Mapping Config** supplied at import time:

```json
{
  "format": "csv",
  "field_map": {
    "external_id": "cve_id",
    "ecosystem": "ecosystem",
    "package_name": "package",
    "affected_ranges": "vulnerable_versions",
    "fixed_versions": "patched_version",
    "vulnerable_symbols": "affected_functions",
    "cwe_ids": "cwe",
    "severity": "severity",
    "summary": "description"
  },
  "defaults": {
    "ecosystem": "PyPI"
  }
}
```

- **Package Name Normalization**: PyPI names normalize `_` / `.` to `-` and lowercase (`PyYAML` $\rightarrow$ `pyyaml`); npm names lowercase while preserving `@scope/name`.
- **Optional `vulnerable_symbols`**: If your dataset includes affected function/method names (e.g., `yaml.load`, `lodash.merge`), `known_vuln_scanner.py` uses them for symbol-level reachability; if omitted, it falls back to package-import reachability from entry points.
