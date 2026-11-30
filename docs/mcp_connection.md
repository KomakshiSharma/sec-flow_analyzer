# MCP Connection Design — SecFlow Analyzer

SecFlow Analyzer exposes its **Code Understanding** and **Security Analysis** engine over the **Model Context Protocol (MCP)** so AI IDEs and coding agents (Antigravity CLI, Claude Desktop, Cursor, VS Code Copilot) can analyze code architecture, trace data flows, check dependency reachability, and inspect fixes natively inside a developer's workflow.

---

## 1. Integration Topology

- **Primary Role — MCP Server**: SecFlow Analyzer runs an MCP server (`python -m app.mcp_server`) wrapping the same `understanding/`, `detection/`, and `pipeline/` modules used by the FastAPI service.
- **Optional Future Hook — MCP Client**: Can optionally query external read-only MCP servers (e.g., an internal organization advisory registry) only when explicitly enabled by a `security_admin`.

```mermaid
flowchart LR
    IDE["AI IDE / CLI Agent<br/>(Antigravity, Cursor, Claude)"] <-->|"MCP (stdio or Streamable HTTP)"| MCP["SecFlow MCP Server<br/>(app/mcp_server.py)"]
    MCP --> Engine["Code Understanding & Detection Core"]
    Engine --> DB[("SQLite / PostgreSQL<br/>(vulnerability_advisories)")]
```

---

## 2. Transports & Authentication

| Transport | Use Case | Auth & Safety Rules |
| :--- | :--- | :--- |
| **`stdio`** | Local developer machine / IDE spawning SecFlow as a subprocess | Runs with local user permissions; **all debug logs MUST go to `stderr`**, keeping `stdout` strictly reserved for JSON-RPC MCP frames. |
| **Streamable HTTP / SSE (`/mcp`)** | Shared team server or containerized deployment | Requires `X-API-Key` header (`scan:write` / `scan:read` scope); enforces `MAX_PAYLOAD_BYTES` and per-key rate limits. |

---

## 3. Exposed MCP Tools

| Tool Name | Input Schema | Output |
| :--- | :--- | :--- |
| **`secflow_scan_code`** | `files: [{path, content}]`, `llm_provider?: string`, `include_declared_only?: bool` | `scan_id`, `summary`, `architecture` overview, and full `findings` list with affected lines & suggested diffs. |
| **`secflow_explain_architecture`** | `files: [{path, content}]` | Fast static-only `ProgramModel` summary: detected frameworks, HTTP routes/CLI entry points, auth guards, external sinks, and component call graph. |
| **`secflow_trace_dataflow`** | `files: [{path, content}]`, `sink_kind?: string` | All source-to-sink `DataFlowPath` chains showing untrusted inputs, intermediate calls, sanitizers observed, and sinks. |
| **`secflow_check_dependency_reachability`** | `files: [{path, content}]`, `package_name?: string` | Maps manifest dependencies + imports to exact entry points and call sites (`reachable`, `imported`, `declared_only`) plus matching dataset advisories. |
| **`secflow_suggest_fix`** | `file_path: string`, `content: string`, `finding_id?: string` or `cwe_id?: string` | Minimal patched code and unified diff for a confirmed vulnerability. |

---

## 4. Exposed MCP Resources

| Resource URI | Purpose |
| :--- | :--- |
| `secflow://scans/{scan_id}/model` | JSON representation of the extracted `ProgramModel` (entry points, call graph, data flows, dependency map). |
| `secflow://scans/{scan_id}/findings` | JSON array of all confirmed findings, reachability traces, and diffs for a completed scan. |
| `secflow://datasets/stats` | Summary of loaded vulnerability dataset sources and advisory counts. |

---

## 5. Client Configuration Example (`stdio`)

Developers or AI agents connect locally with a standard MCP configuration block:

```json
{
  "mcpServers": {
    "secflow-analyzer": {
      "command": "/home/komakshi/secflow-analyzer/.venv/bin/python",
      "args": ["-m", "app.mcp_server"],
      "env": {
        "SECFLOW_DATABASE_URL": "sqlite:///./data/vulns.db",
        "SECFLOW_AUTH_MODE": "local_dev",
        "SECFLOW_LLM_PROVIDER": "none"
      }
    }
  }
}
```

### MCP Security Guardrails
1. **Read-Only Workspace Guarantee**: MCP tools accept pasted/passed code strings and return structured JSON; they never shell out, execute analyzed code, or modify user files on disk.
2. **Bounded Execution**: Each MCP tool call enforces `SCAN_TIMEOUT_SECONDS` and `MAX_PAYLOAD_BYTES` identical to `POST /v1/scans`.
3. **Structured Error Responses**: Validation errors or missing dataset entries return clean MCP tool error messages without stack traces.
