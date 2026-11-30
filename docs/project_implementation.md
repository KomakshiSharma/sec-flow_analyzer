# Project Implementation Roadmap — SecFlow Analyzer

This document defines the exact phased engineering sequence to build **SecFlow Analyzer** after the Phase 0 documentation suite is verified.

---

## Phase Overview

```mermaid
flowchart LR
    P0["Phase 0<br/>Docs & Review Gate"] --> P1["Phase 1<br/>Skeleton, DB & Auth"]
    P1 --> P2["Phase 2<br/>Understanding Engine<br/>(Python + JS/TS)"]
    P2 --> P3["Phase 3<br/>Dataset Store &<br/>Known/Taint Detection"]
    P3 --> P4["Phase 4<br/>Pluggable LLM &<br/>Diff Remediation"]
    P4 --> P5["Phase 5<br/>FastAPI SSE, Web UI<br/>& MCP Server"]
    P5 --> P6["Phase 6<br/>Benchmarks, Security<br/>& Docker Hardening"]
```

---

## Detailed Milestones & Exit Criteria

### Phase 0: Documentation & Design Gate (Current)
- **Deliverables**: `README.md` + 13 docs under `docs/`.
- **Exit Gate**: User reviews and confirms architecture, database schema, API contracts, auth/security model, and MCP design before code generation begins.

---

### Phase 1: Project Foundation, Database & Authentication
- **Target Modules**:
  - `pyproject.toml`, `.env.example`, `app/config.py`
  - `app/db/session.py`, `app/db/migrations.py` (DDL from `docs/database.md`)
  - `app/auth/security.py`, `app/api/routes_auth.py` (JWT, `X-API-Key` HMAC hashing, Argon2id, RBAC, `local_dev` vs `required` mode)
  - `app/main.py` (`/healthz`, `/readyz`, security headers, error envelope middleware)
- **Exit Criteria**:
  - SQLite WAL database initializes cleanly with all 9 tables and indexes.
  - Auth endpoints issue JWTs and scoped API keys; RBAC blocks unauthorized roles (`401`/`403`).

---

### Phase 2: Multi-Language Code Understanding Engine (`app/understanding/`)
- **Target Modules**:
  - `app/schemas/submission.py`, `app/schemas/program_model.py`
  - `app/understanding/parser.py` (`tree-sitter` for Python, JS, TS with size/depth/timeout limits)
  - `app/understanding/architecture.py` (FastAPI/Flask/Django & Express/Fastify route + auth decorator/middleware + sink discovery)
  - `app/understanding/flow_analyzer.py` (`networkx` call graph + intra/inter-procedural source-to-sink taint propagation + sanitizer detection)
  - `app/understanding/dependency_mapper.py` (`requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json` + import-to-call-site reachability linking)
- **Exit Criteria**:
  - Given a multi-file Python or JS/TS app, accurately produces `ProgramModel` showing entry points, call chains, taint paths, and which dependencies are reachable from which route.

---

### Phase 3: Dataset Adapter & Deterministic Detection (`app/detection/`)
- **Target Modules**:
  - `app/detection/dataset_store.py` (declarative JSON/JSONL/CSV/OSV/NVD field-mapping importer + SQLite indexing)
  - `app/api/routes_dataset.py` (`POST /v1/datasets/import`, `GET /v1/datasets/stats`, `GET /v1/datasets/advisories`)
  - `app/detection/known_vuln_scanner.py` (version spec matching + `reachable` / `imported` / `declared_only` classification)
  - `app/detection/taint_rules.py` (SQLi, CMDi, SSRF, Path Traversal, Deserialization, XSS/SSTI, missing route auth, weak crypto, hardcoded secrets)
- **Exit Criteria**:
  - Importing a test dataset immediately flags reachable CVEs above unused ones.
  - Deterministic taint rules catch multi-function vulnerabilities with zero alerts on properly sanitized fixtures.

---

### Phase 4: Pluggable LLM Semantic Analyzer & Remediation
- **Target Modules**:
  - `app/detection/semantic_analyzer.py` (`BaseLLMProvider`, `GeminiProvider`, `OpenAIProvider`, `AnthropicProvider`, `OllamaProvider`, `NoOpProvider`, prompt-injection delimiters, AST line-grounding validator)
  - `app/detection/remediation.py` (flow-grounded explanations + patched code + `difflib.unified_diff`)
- **Exit Criteria**:
  - `LLM_PROVIDER=none` completes scans 100% offline.
  - Mocked and live provider tests verify schema parsing, prompt-injection resilience, and rejection of hallucinated line numbers.

---

### Phase 5: Real-Time SSE Orchestrator, Built-in Web UI & MCP Server
- **Target Modules**:
  - `app/pipeline/orchestrator.py`, `app/api/routes_scan.py` (`POST /v1/scans`, `GET /v1/scans/{id}/stream` SSE)
  - `app/static/index.html`, `styles.css`, `app.js` (split-pane paste workspace, architecture/flow view, live findings & diff inspector)
  - `app/mcp_server.py` (5 MCP tools + 3 MCP resources over `stdio` and optional HTTP)
- **Exit Criteria**:
  - UI streams `architecture_ready`, `flows_mapped`, `finding_detected`, and `scan_completed` in real time.
  - MCP client can invoke `secflow_scan_code` and `secflow_explain_architecture` cleanly.

---

### Phase 6: Benchmarking, Security Hardening & Packaging
- **Target Modules**:
  - `Dockerfile` (non-root user), `docker-compose.yml`
  - Full benchmark suite in `tests/` + CI gates (`pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`).
- **Exit Criteria**:
  - All automated tests and security gates pass with zero high/critical self-findings.
