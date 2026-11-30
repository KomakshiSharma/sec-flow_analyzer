# System Architecture — SecFlow Analyzer

## 1. Architectural Philosophy

SecFlow Analyzer follows a **Model-First, Two-Tier Detection Architecture**:

1. **Understand Before Scanning**: Raw pasted files are converted into a language-neutral `ProgramModel` (architecture topology, call graph, taint paths, and dependency call sites) before any vulnerability engine runs.
2. **Evidence-Grounded Detection**:
   - **Known Vulnerabilities** combine dataset matching with call-graph reachability.
   - **Unknown Vulnerabilities** combine deterministic taint/structural rules with an optional, bounded LLM semantic analyzer whose outputs are verified against parsed AST locations.
3. **Streaming-First Pipeline**: Long-running stages emit incremental Server-Sent Events (`SSE`) so developers see architecture insights immediately rather than waiting for the entire scan to finish.

---

## 2. End-to-End Component Diagram

```mermaid
flowchart TB
    subgraph Clients["Client Surfaces"]
        UI["Built-in Web UI<br/>(app/static/)"]
        API_Client["REST / CI Client"]
        MCP_Client["AI IDE / Agent<br/>(MCP Client)"]
    end

    subgraph Gateway["FastAPI Application Layer"]
        Auth["Auth & Rate Limit Middleware<br/>(JWT / X-API-Key / RBAC)"]
        ScanAPI["Scan & SSE Routes<br/>(/v1/scans)"]
        DatasetAPI["Dataset Routes<br/>(/v1/datasets)"]
        MCPServer["MCP Server Adapter<br/>(stdio / HTTP)"]
    end

    subgraph Pipeline["Async Scan Orchestrator"]
        Orch["Staged Pipeline Runner"]
    end

    subgraph Understanding["Code Understanding Engine (Static Only)"]
        Parser["Tree-sitter CST Parser<br/>(Python, JS, TS)"]
        Arch["Architecture & Entry-Point Extractor"]
        Flow["Call Graph & Taint Flow Analyzer<br/>(networkx)"]
        DepMap["Manifest & Dependency Call-Site Mapper"]
    end

    subgraph Detection["Dual Detection & Remediation"]
        Known["Known Vuln Scanner<br/>(Dataset + Reachability)"]
        Taint["Deterministic Taint & Structural Rules"]
        Semantic["Pluggable LLM Semantic Analyzer<br/>(Gemini / OpenAI / Anthropic / Ollama / None)"]
        Rem["Remediation & Unified Diff Engine"]
    end

    subgraph Storage["Persistence Layer (SQLite / PostgreSQL)"]
        DB[("scans, program_models, findings,<br/>vulnerability_advisories, users, audit_logs")]
    end

    UI & API_Client --> Auth
    MCP_Client --> MCPServer --> Orch
    Auth --> ScanAPI & DatasetAPI
    ScanAPI --> Orch
    DatasetAPI --> DB

    Orch --> Parser --> Arch & Flow
    Orch --> DepMap
    Arch & Flow & DepMap --> Known & Taint & Semantic
    Known --> DB
    Known & Taint & Semantic --> Rem --> DB
    Orch -.->|"SSE Events"| ScanAPI
```

---

## 3. Pipeline Stages & Data Flow

Each scan executes five asynchronous stages under a strict `SCAN_TIMEOUT_SECONDS` budget:

### Stage 1: Ingestion & Safe CST Parsing (`app/understanding/parser.py`)
- Validates byte size (`MAX_PAYLOAD_BYTES`), file count (`MAX_FILES`), and UTF-8 integrity.
- Detects language per file (`.py`, `.js`, `.jsx`, `.ts`, `.tsx`) or manifest type (`requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`).
- Parses source text into Concrete Syntax Trees via `tree-sitter` with depth/node limits. **No code is ever executed or imported.**

### Stage 2: Architecture & Flow Understanding (`architecture.py`, `flow_analyzer.py`, `dependency_mapper.py`)
Produces the unified `ProgramModel`:
- **Components & Entry Points (`EntryPoint`)**: Detects HTTP route handlers (`@app.get`, `@router.post`, `app.use`, `router.post`), CLI entrypoints, exported handlers, and attached auth middlewares/decorators.
- **Call Graph (`networkx.DiGraph`)**: Maps caller $\rightarrow$ callee edges within files and across local module imports.
- **Taint & Data-Flow Paths (`DataFlowPath`)**: Identifies untrusted sources (request body, query/path params, headers, `sys.argv`), propagates taint across assignments and helper calls, records sanitizer calls (`shlex.quote`, parameterized SQL placeholders, `Path.resolve` checks), and links to security-sensitive sinks.
- **Dependency Usages (`DependencyUsage`)**: Merges manifest versions with actual `import` / `require` statements, resolving which imported symbols are reachable from which `EntryPoint`.

### Stage 3: Known Vulnerability Detection (`known_vuln_scanner.py`)
- Queries `vulnerability_advisories` in SQLite for each dependency in `ProgramModel.dependencies`.
- Evaluates ecosystem version ranges (`packaging.specifiers` for PyPI; semver range parser for npm).
- Computes `ReachabilityStatus`:
  - **`reachable`**: An execution path connects an `EntryPoint` to a call site using the vulnerable package/symbol.
  - **`imported`**: The package is imported in source code, but symbol-level path confirmation is indirect or missing.
  - **`declared_only`**: Listed in manifest only; no import or execution path exists.

### Stage 4: Unknown Vulnerability Detection (`taint_rules.py` + `semantic_analyzer.py`)
Runs two complementary engines in parallel:
1. **Deterministic Rules (`taint_rules.py`)**:
   - Unsanitized `DataFlowPath` $\rightarrow$ SQLi (`CWE-89`), Command Injection (`CWE-78`), SSRF (`CWE-918`), Path Traversal (`CWE-22`), Unsafe Deserialization (`CWE-502`), XSS/SSTI (`CWE-79`/`CWE-1336`).
   - Structural rules: Unauthenticated state-changing HTTP routes (`CWE-306`), weak hashing/PRNG (`CWE-327`/`CWE-338`), hardcoded secrets (`CWE-798`).
2. **Pluggable LLM Semantic Analyzer (`semantic_analyzer.py`)**:
   - Invoked only when `LLM_PROVIDER != "none"`.
   - Receives **bounded, sanitized context slices**: architecture overview, entry points, auth guards, and compact function/flow slices—wrapped inside explicit untrusted-data delimiters.
   - Instructed to inspect for logic bugs (IDOR/BOLA, workflow bypass, race conditions, subtle auth mistakes) not captured by standard CVE/taint rules.
   - **AST Grounding Gate**: Any LLM finding whose `file_path` or `line_start..line_end` does not exist in the parsed codebase, or duplicates an already confirmed deterministic finding, is discarded or merged.

### Stage 5: Remediation & Streaming (`remediation.py`, `orchestrator.py`)
- Enriches every finding with an execution-flow explanation, minimal patched code snippet, and unified diff (`difflib.unified_diff`).
- Emits SSE events (`scan_started`, `architecture_ready`, `flows_mapped`, `finding_detected`, `scan_completed`) and persists results according to the configured retention policy.

---

## 4. Provider & Deployment Topology

- **Single-Process Production Default**: FastAPI (`uvicorn`) + SQLite (WAL mode) + `app/static/` Web UI. Ideal for self-hosted teams, local workstations, and containerized single-node deployments.
- **Horizontal Scale Path**: Swap `DATABASE_URL` to PostgreSQL and back the SSE event bus with Redis Pub/Sub when running multiple API replicas behind a load balancer.
- **LLM Provider Abstraction**: Unified async interface (`BaseLLMProvider`) over `httpx` supporting `Gemini`, `OpenAI`, `Anthropic`, and local `Ollama` (for air-gapped or privacy-strict environments).
