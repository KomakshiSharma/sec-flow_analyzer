# Questions & Answers — SecFlow Analyzer

## 1. How is SecFlow Analyzer different from traditional vulnerability scanners (like Snyk, Trivy, or basic Bandit/Semgrep)?
Traditional SCA scanners compare your `requirements.txt` or `package.json` against a CVE list without knowing whether your code ever calls the vulnerable function. Traditional regex/pattern linters flag isolated lines without understanding your routes, authentication middleware, or multi-function data flows.

SecFlow Analyzer **first builds a `ProgramModel`** of your pasted application (entry points, auth guards, call graph, source-to-sink data flows, and dependency call sites), and then:
- Grades known CVEs by **actual execution reachability** (`reachable` vs `imported` vs `declared_only`).
- Detects undocumented vulnerabilities along **multi-step execution paths** using deterministic taint analysis + optional semantic LLM reasoning.

---

## 2. How can it detect "unknown" vulnerabilities not yet in a CVE database?
Unknown vulnerabilities fall into two categories handled by our two-tier engine:
1. **Structural & Taint Flaws (Tier 1 — Deterministic)**: Even if a flaw has no CVE ID, flowing untrusted HTTP input through 3 helper functions into raw SQL, `subprocess(..., shell=True)`, `eval()`, `pickle.loads()`, or an unauthenticated `DELETE` endpoint is objectively detectable from the program's control and data flow.
2. **Logic & Novel Multi-Step Flaws (Tier 2 — Pluggable LLM)**: Missing object-level authorization checks (IDOR/BOLA), broken multi-step workflows, or subtle race/crypto misuse require semantic reasoning. By feeding the LLM a compact **execution slice** (entry point + call chain + function bodies) rather than blind raw files, it can spot logic vulnerabilities that rules alone miss—while an **AST grounding check** eliminates hallucinated files or line numbers.

---

## 3. Why never execute the pasted code? Wouldn't dynamic testing catch more?
Executing arbitrary pasted code from developers or untrusted users creates a critical **Remote Code Execution (RCE)** vulnerability in the scanner itself (`setup.py` / `postinstall` scripts, malicious imports, SSRF, crypto miners). Keeping SecFlow Analyzer **100% static** (`tree-sitter` CST + graph analysis) ensures fast real-time analysis (< 2.5s) with zero sandbox-escape risk.

---

## 4. What happens if I don't have an OpenAI/Gemini/Anthropic API key (or can't send proprietary code to cloud LLMs)?
Set `SECFLOW_LLM_PROVIDER=none` for **100% offline deterministic analysis** (Tree-sitter + call-graph reachability + taint rules + dataset matching), or set `SECFLOW_LLM_PROVIDER=ollama` to run semantic analysis completely locally on your own hardware.

---

## 5. How will my vulnerability dataset fit into the system once I obtain or choose one?
`docs/database.md` defines a normalized `vulnerability_advisories` schema (`ecosystem`, `package_name`, `affected_ranges_json`, `fixed_versions_json`, `vulnerable_symbols_json`, `cwe_ids_json`, `severity`, `summary`). Whether you supply a **CSV**, **JSON**, **JSONL**, **OSV**, or **NVD** dataset, the import API (`POST /v1/datasets/import`) uses a declarative `field_map` to normalize it into SQLite without changing any scanner code. And if you later decide you want us to wire an open feed like OSV.dev, the schema is already natively compatible.

---

## 6. Can SecFlow Analyzer prevent storing proprietary code pasted by developers?
Yes. With the default `SECFLOW_RETENTION_MODE=metadata_only`, pasted source code is held strictly in memory during the scan and never written to `scan_files.content` (only a SHA-256 hash, file path, line count, and confirmed findings are persisted—or you can delete scans immediately via `DELETE /v1/scans/{scan_id}`).

---

## 7. Why build both a Web UI and an MCP Server?
- The **Built-in Web UI** solves the interactive "paste code, see architecture & real-time findings + fix diffs" workflow with zero external build tooling.
- The **MCP Server** lets AI coding assistants (Antigravity, Cursor, Claude) call the exact same understanding and taint engine automatically while generating or reviewing code inside the IDE.
