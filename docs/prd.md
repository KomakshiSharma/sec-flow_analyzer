# Product Requirements Document (PRD) — SecFlow Analyzer

## 1. Problem Statement

Traditional application security tooling suffers from two systemic gaps:

1. **Context-Blind Dependency Scanners (SCA)**: Traditional scanners only compare `requirements.txt` or `package.json` versions against a vulnerability database. They flood developers with alerts for vulnerabilities in functions or packages that are never invoked by the application, while missing how an active dependency is actually reached from user input.
2. **Shallow Pattern-Based Code Scanners**: Basic static scanners rely on regex or single-line AST patterns. They fail to understand multi-function execution flows, route authentication boundaries, or business-logic flaws, and cannot anticipate novel or undocumented vulnerability chains.

**SecFlow Analyzer** solves this by first constructing an internal model of the pasted application—**components, entry points, execution call graph, source-to-sink data flows, and dependency call sites**—and then running both **dataset-backed known vulnerability detection** and **unknown vulnerability detection** in real time.

---

## 2. Target Users & Personas

| Persona | Primary Need | Key Workflow |
| :--- | :--- | :--- |
| **Application Developer** | Fast, accurate feedback while writing or reviewing code without sifting through noise. | Pastes code/manifests in the built-in web UI; receives real-time findings with flow explanations and copy-paste diff fixes. |
| **AppSec / Security Engineer** | Verify whether a CVE is actually reachable from an exposed route and catch logic/taint bugs before merge. | Uploads/imports an internal or public vulnerability dataset, inspects call chains & trust boundaries, exports audit findings. |
| **AI Coding Agent / IDE** | Programmatically check generated code and architecture flows before committing. | Calls SecFlow Analyzer tools over the **MCP Server** (`secflow_scan_code`, `secflow_trace_dataflow`, `secflow_suggest_fix`). |

---

## 3. Scope & Supported Stack (v1)

- **Languages**: Python (`.py`), JavaScript (`.js`, `.mjs`, `.cjs`), TypeScript (`.ts`, `.tsx`).
- **Dependency Manifests**: `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json` (plus fallback import extraction when no manifest is pasted).
- **Frameworks Recognized for Entry-Point & Auth Discovery**:
  - Python: FastAPI, Flask, Django REST/views, CLI (`__main__` / `argparse` / `click`).
  - JS/TS: Express, Fastify, Koa, Next.js API routes / NestJS controllers.
- **Vulnerability Dataset**: Format-agnostic ingestion via a normalized schema (`dataset_sources` + `vulnerability_advisories`). Ready for user-provided datasets (JSON, JSONL, CSV, OSV, NVD) without hardcoding any single vendor feed.
- **Delivery Interfaces**: FastAPI REST + SSE API, Built-in Lightweight Web UI, and MCP Server.

---

## 4. Functional Requirements

| ID | Requirement | Priority |
| :--- | :--- | :--- |
| **FR-1** | **Flexible Code Ingestion**: Accept single pasted snippets, multi-file JSON payloads, or uploaded `.zip`/files along with optional dependency manifests. | P0 |
| **FR-2** | **Static Code Understanding**: Parse submitted code without executing it; extract entry points, auth guards, external sinks, call graphs, and source-to-sink `DataFlowPath` objects. | P0 |
| **FR-3** | **Dependency Call-Site Mapping**: Link declared/imported third-party packages and imported symbols to actual call sites and reachable entry points. | P0 |
| **FR-4** | **Dataset-Backed Known Vulnerability Detection**: Import custom/standard vulnerability datasets and match project dependencies by ecosystem, package name, and version range, assigning `ReachabilityStatus` (`reachable`, `imported`, `declared_only`). | P0 |
| **FR-5** | **Deterministic Unknown Vulnerability Detection**: Detect unsanitized taint flows (SQLi, CMDi, SSRF, Path Traversal, XSS/SSTI, Deserialization), missing auth on state-changing routes, weak crypto, and hardcoded secrets. | P0 |
| **FR-6** | **Pluggable LLM Semantic Analysis**: Allow configuring `gemini`, `openai`, `anthropic`, `ollama`, or `none` to analyze bounded execution slices for novel/logic vulnerabilities (IDOR, auth bypass, multi-step flaws) with AST line verification. | P1 |
| **FR-7** | **Actionable Remediation**: Return affected file + line span, plain-English flow explanation, patched code, and unified diff for every finding. | P0 |
| **FR-8** | **Real-Time Streaming**: Stream pipeline progress, architecture discovery, and findings incrementally via SSE as each stage completes. | P0 |
| **FR-9** | **Authentication & Ephemeral Retention**: Support API key / JWT authentication and a configurable zero-code-retention mode so pasted proprietary code is not stored on disk when disabled. | P1 |
| **FR-10** | **MCP Server Tools**: Expose scan, architecture, data-flow, reachability, and fix tools via Model Context Protocol. | P1 |

---

## 5. Non-Functional Requirements

| Category | Target / Constraint |
| :--- | :--- |
| **Safety Invariant** | **Zero execution** of user-submitted code (`eval`, `exec`, dynamic `import`, `pip install`, `npm install` are strictly forbidden on input). |
| **Real-Time Latency** | Architecture + deterministic findings `< 2.5s` for typical pasted bundles (<= 50 files / 500 KB); first SSE event `< 250ms`. |
| **Input Bounds** | Hard limits: `MAX_PAYLOAD_BYTES = 2 MB`, `MAX_FILES = 100`, `PARSE_TIMEOUT_SECONDS = 5`, `SCAN_TIMEOUT_SECONDS = 45`. |
| **LLM Safety** | Strict prompt-injection delimiters, zero tool/network access for the analyzed code context, and mandatory AST line-range grounding. |
| **Availability & Observability** | `/healthz` and `/readyz` probes, structured JSON logs (no sensitive secrets or raw code in logs), SQLite WAL concurrency. |

---

## 6. Out of Scope (v1)

- Dynamic runtime fuzzing, DAST, or executing pasted applications inside containers.
- Compiled binary / APK / bytecode decompilation (source code focus only).
- Full enterprise SAML/SSO (API keys + JWT RBAC suffice for v1).
- Automatic git repository cloning from external URLs without explicit user opt-in (prevents SSRF risks).

---

## 7. Success Criteria

1. **Reachability Differentiation**: Given a multi-file app with one reachable vulnerable dependency and one unused vulnerable dependency, the tool elevates the reachable one (`reachable`) and deprioritizes the unused one (`declared_only`) with exact call-chain proof.
2. **Unknown Multi-Step Detection**: Detects an undocumented multi-function taint flow (route $\rightarrow$ helper $\rightarrow$ sink) with accurate affected lines and working fix diff, while producing **zero** alert when proper parameterization/sanitization is present.
3. **Resilience**: Rejects oversized/malformed payloads cleanly (`413`/`422`) and completes scans reliably even when `LLM_PROVIDER=none` (offline mode).
