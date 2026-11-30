# SecFlow Analyzer

**SecFlow Analyzer** is a real-time, architecture- and execution-flow-aware security vulnerability analysis platform built with **Python (FastAPI)** and **Tree-sitter**.

Unlike traditional Software Composition Analysis (SCA) tools that only match dependency names/versions against a vulnerability list, or basic SAST tools that rely on fragile regex patterns, SecFlow Analyzer first **understands how the pasted application works internally**—its entry points, component topology, call graph, source-to-sink data flows, and dependency call sites—before performing vulnerability detection.

---

## Core Capabilities

- **Multi-Language Static Understanding (`Python`, `JavaScript`, `TypeScript`)**: Parses pasted code or multi-file bundles via `tree-sitter` without ever executing untrusted code.
- **Architecture & Execution-Flow Mapping**: Automatically extracts HTTP routes/handlers, authentication guards, internal call chains, external sinks, and trust boundaries.
- **Reachability-Aware Known Vulnerability Detection**: Matches third-party dependencies against an imported vulnerability dataset and ranks findings by **actual reachability** (`reachable` from an entry point vs. `imported` vs. `declared_only`).
- **Dual Unknown Vulnerability Detection**:
  - **Tier 1 (Deterministic)**: Inter-procedural taint tracking & structural security rules (SQLi, Command Injection, SSRF, Path Traversal, Unsafe Deserialization, XSS/SSTI, missing route auth, weak cryptography, hardcoded secrets).
  - **Tier 2 (Pluggable LLM Semantic Analyzer)**: Supports **Gemini**, **OpenAI**, **Anthropic**, **Ollama**, or **`none`** (offline deterministic-only) over bounded, prompt-injection-isolated execution slices.
- **Real-Time Streaming UI & API**: Streams findings over Server-Sent Events (`SSE`) to a lightweight built-in web workspace with affected code highlights, flow explanations, and unified-diff fix suggestions.
- **MCP Server Integration**: Exposes code-understanding and security scanning tools over the Model Context Protocol (`stdio` and Streamable HTTP) for AI IDEs and coding agents.

---

## High-Level Flow

```mermaid
flowchart LR
    Dev["Developer / IDE / MCP Client"] -->|"Paste Code + Manifests"| API["FastAPI Ingestion & Auth"]
    API --> Parse["Tree-sitter CST Parser<br/>(Python, JS, TS)"]
    Parse --> Model["ProgramModel<br/>(Architecture, Call Graph, Taint Paths, Deps)"]
    Model --> Known["Known Vuln Scanner<br/>(Dataset + Reachability)"]
    Model --> Unknown["Unknown Vuln Engine<br/>(Taint Rules + Pluggable LLM)"]
    Known & Unknown --> Rem["Remediation Generator<br/>(Explanation + Unified Diff)"]
    Rem -->|"Real-Time SSE Stream"| Dev
```

---

## Documentation Suite

All engineering, architecture, security, database, API, and operational documentation lives in [`docs/`](docs/readme.md):

| Document | Purpose |
| :--- | :--- |
| [Documentation Index](docs/readme.md) | Reading order, ownership, and glossary |
| [Product Requirements (PRD)](docs/prd.md) | Problem, goals, user personas, functional & non-functional requirements |
| [System Architecture](docs/architecture.md) | End-to-end components, ProgramModel, detection engines, and SSE pipeline |
| [Database Design](docs/database.md) | ER diagram, SQLite/PostgreSQL schema, indexes, and dataset import mapping |
| [API Specification](docs/api.md) | REST endpoints, SSE event contracts, auth headers, and error formats |
| [Authentication & Security](docs/authentication_and_security.md) | JWT/API key auth, RBAC, STRIDE threat model, and non-execution guarantees |
| [MCP Connection](docs/mcp_connection.md) | Model Context Protocol server tools, resources, transports, and client config |
| [Project Implementation Plan](docs/project_implementation.md) | Phased build milestones and phase exit criteria |
| [Setup Guide](docs/setup.md) | Environment setup, LLM provider config, DB init, and Docker deployment |
| [Feature Development Guide](docs/feature_development.md) | Adding new languages, taint rules, LLM adapters, and dataset adapters |
| [Integration Testing & Benchmarks](docs/integration_test.md) | Test pyramid, SSE/MCP verification, security gates, and accuracy metrics |
| [Debugging Runbook](docs/debugging.md) | Common failure modes, parser/taint/LLM diagnostics, and SSE/MCP troubleshooting |
| [Questions & Answers](docs/question_answers.md) | Design rationale, trade-offs, and technical FAQ |

---

## Quick Status

> **Current Phase:** Phase 0 — Documentation & Architecture Verification (no application source code generated until documentation is reviewed and approved).
