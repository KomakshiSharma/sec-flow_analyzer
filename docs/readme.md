# SecFlow Analyzer — Documentation Index

Welcome to the engineering documentation for **SecFlow Analyzer**. This directory serves as the single source of truth before and during implementation.

---

## Recommended Reading Order

### 1. Product & System Foundations
1. **[Product Requirements Document (`prd.md`)](prd.md)** — Why the tool exists, target personas, functional/non-functional requirements, and acceptance criteria.
2. **[System Architecture (`architecture.md`)](architecture.md)** — How code pasting, AST parsing, call-graph & taint analysis, known/unknown detection, LLM semantic analysis, and SSE streaming fit together.
3. **[Database Design (`database.md`)](database.md)** — Persistence model, SQLite/PostgreSQL DDL, retention modes, and the format-agnostic vulnerability dataset schema.

### 2. Interfaces & Security
4. **[API Specification (`api.md`)](api.md)** — Exact HTTP endpoints, request/response schemas, SSE event types, and error envelopes.
5. **[Authentication & Security (`authentication_and_security.md`)](authentication_and_security.md)** — API authentication (`JWT` + `X-API-Key`), RBAC scopes, STRIDE threat model, zero-execution invariants, and LLM prompt-injection defenses.
6. **[MCP Connection (`mcp_connection.md`)](mcp_connection.md)** — Model Context Protocol tools, resources, `stdio`/HTTP transports, and IDE/agent client configuration.

### 3. Build, Test & Operate
7. **[Project Implementation Plan (`project_implementation.md`)](project_implementation.md)** — Phased implementation milestones, module dependencies, and verification gates.
8. **[Setup Guide (`setup.md`)](setup.md)** — Local Python 3.12 setup, environment variables, optional LLM configuration, and Docker setup.
9. **[Feature Development (`feature_development.md`)](feature_development.md)** — Extension guides for adding languages, taint rules, dataset adapters, and LLM providers.
10. **[Integration Testing (`integration_test.md`)](integration_test.md)** — Test strategy, SSE/MCP test harnesses, static security checks, and precision/recall benchmarking.
11. **[Debugging Runbook (`debugging.md`)](debugging.md)** — Troubleshooting parser, taint, dataset, LLM, SSE, and MCP issues.
12. **[Questions & Answers (`question_answers.md`)](question_answers.md)** — Common engineering, security, and design questions answered.

---

## Core Domain Glossary

| Term | Definition |
| :--- | :--- |
| **`ProgramModel`** | Structured intermediate representation of a submitted codebase containing entry points, components, call graph edges, data-flow paths, and dependency usages. |
| **`EntryPoint`** | An externally or programmatically reachable start of execution (e.g., FastAPI/Flask/Express HTTP route, CLI `main`, exported API handler). |
| **`DataFlowPath`** | A traced path from an untrusted `Source` (request params, body, headers, CLI args) through variable assignments/calls and optional `Sanitizers` to a sensitive `Sink`. |
| **`Sink`** | A security-sensitive operation such as SQL query execution, shell/process spawning, outbound HTTP fetch (SSRF), file system access, deserialization, or HTML/template rendering. |
| **`ReachabilityStatus`** | Classification of a dependency vulnerability: `reachable` (call path exists from an entry point), `imported` (imported in code, path unconfirmed), or `declared_only` (present in manifest only). |
| **`SemanticAnalyzer`** | Optional Tier-2 LLM component (`Gemini`, `OpenAI`, `Anthropic`, `Ollama`) that inspects bounded program slices to detect logic flaws and novel vulnerabilities. |
| **`VulnerabilityAdvisory`** | Normalized vulnerability record imported from a dataset (CVE/GHSA/OSV/custom) stored in `vulnerability_advisories`. |
