# Debugging & Troubleshooting Runbook — SecFlow Analyzer

This runbook lists common failure modes across parsing, taint flow analysis, datasets, LLM semantic providers, SSE streaming, and MCP connections, along with exact diagnostic steps.

---

## 1. Tree-sitter Parsing Issues

### Symptom: Missing routes or partial AST on pasted snippets
- **Likely Cause**: Developer pasted an incomplete snippet (e.g., an indented function body without enclosing class or malformed syntax) or omitted file extension so language auto-detection guessed wrong.
- **Diagnosis & Fix**:
  1. Check `parse_warnings` inside `program_models.summary_json`.
  2. Explicitly set `path` extension (e.g., `snippet.ts` instead of `snippet.txt` for TypeScript syntax).
  3. Tree-sitter produces `ERROR` nodes on partial snippets while still parsing valid sibling functions; verify whether the route decorator itself had a syntax error.

### Symptom: `413 Payload Too Large` or `SCAN_TIMEOUT`
- **Likely Cause**: Pasted bundle includes `node_modules/`, `.venv/`, or minified JS bundles (`*.min.js`).
- **Fix**: Filter out `node_modules`, `.venv`, `dist`, `build`, and `*.min.js` before submission, or adjust `SECFLOW_MAX_PAYLOAD_BYTES` if scanning large monorepos intentionally.

---

## 2. Missing Execution Flow or Taint Paths

### Symptom: Known vulnerable flow across two files was not flagged
- **Likely Cause**: Dynamic import, aliased re-export (`from helpers import fn as h`), or unsupported sink wrapper.
- **Diagnosis**:
  1. Inspect `program_models.call_graph_json` via `GET /v1/scans/{scan_id}` or MCP `secflow_explain_architecture`.
  2. Check whether the edge `route_handler -> helper_fn` exists in `call_graph_json`.
  3. If missing, inspect `dependency_mapper.py` module resolution for relative imports (e.g., `./utils` vs `utils.js` / `utils/index.ts`).

### Symptom: False positive on sanitized input
- **Likely Cause**: Custom sanitization function (e.g., `sanitize_sql_id(val)`) is not recognized in the default sanitizer registry.
- **Fix**: Register project-specific sanitizers in `LanguageProfile.sanitizers` (see `docs/feature_development.md`).

---

## 3. Dataset Import & Matching Issues

### Symptom: Imported dataset returns `0` matches for a known vulnerable package
- **Checklist**:
  1. Verify `GET /v1/datasets/stats` shows `record_count > 0`.
  2. Check `ecosystem` normalization (`PyPI` vs `pypi`, `npm` vs `NPM`) and package name normalization (`PyYAML` $\rightarrow$ `pyyaml`).
  3. Inspect `affected_ranges_json` syntax—ensure ranges follow PEP 440 (`<5.4`) for Python or valid semver (`<4.17.21`) for npm, or verify your `field_map` in `POST /v1/datasets/import`.

---

## 4. LLM Semantic Analyzer Issues

### Symptom: LLM findings rejected or empty when `LLM_PROVIDER` is configured
- **Likely Causes**:
  1. Invalid/missing `SECFLOW_LLM_API_KEY` or Ollama daemon not running (`127.0.0.1:11434`).
  2. Model returned non-JSON prose or cited line numbers outside the file (rejected by the **AST Line-Grounding Filter**).
- **Diagnosis**: Check structured logs for `event="semantic_candidate_rejected"` (logs reason: `invalid_schema`, `ungrounded_line_range`, or `provider_timeout`) without logging raw user code.

---

## 5. SSE Streaming Issues

### Symptom: Browser UI receives all events at once at the end instead of streaming live
- **Likely Cause**: Reverse proxy (Nginx/Caddy) buffering `text/event-stream` responses.
- **Fix**: Ensure FastAPI response includes `X-Accel-Buffering: no` and `Cache-Control: no-cache`, and disable `proxy_buffering off;` in Nginx for `/v1/scans/*/stream`.

---

## 6. MCP `stdio` Connection Issues

### Symptom: MCP client fails with `JSON parse error` on startup
- **Likely Cause**: A library or `print()` statement wrote text to `stdout`, corrupting the JSON-RPC stream.
- **Fix**: Verify `SECFLOW_LOG_TO_STDERR=true` is set in `mcp_server.py` before any imports that configure logging, and never use `print()` anywhere in `app/`.
