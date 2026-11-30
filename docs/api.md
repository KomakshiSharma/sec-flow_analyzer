# API Specification — SecFlow Analyzer

- **Base URL**: `http://127.0.0.1:8000`
- **API Prefix**: `/v1`
- **Content-Type**: `application/json` (except multipart dataset/zip uploads and `text/event-stream` for SSE)
- **Authentication**: `Authorization: Bearer <jwt>` or `X-API-Key: sf_<prefix>.<secret>` (optional when `AUTH_MODE=local_dev`)

---

## 1. Health & Readiness Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness probe (`{"status": "ok"}`) |
| `GET` | `/readyz` | Public | Readiness probe verifying SQLite connection & Tree-sitter grammars |

---

## 2. Authentication & API Key Endpoints

| Method | Path | Role Required | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/auth/register` | Public (or Admin if `REGISTRATION_OPEN=false`) | Create user account |
| `POST` | `/v1/auth/token` | Public | Issue short-lived JWT access token |
| `POST` | `/v1/auth/api-keys` | Authenticated | Mint scoped `X-API-Key` token (returned once) |
| `DELETE` | `/v1/auth/api-keys/{key_id}` | Owner or `security_admin` | Revoke API key |

---

## 3. Scan & Real-Time Streaming Endpoints

### 3.1 Create Scan (`POST /v1/scans`)

Starts an asynchronous static + semantic security analysis and returns `202 Accepted` with `scan_id` and `stream_url`.

**Request Body:**
```json
{
  "files": [
    {
      "path": "app.py",
      "content": "from fastapi import FastAPI\nimport sqlite3\n..."
    },
    {
      "path": "requirements.txt",
      "content": "fastapi==0.115.0\npyyaml==5.3.1\n"
    }
  ],
  "options": {
    "llm_provider": "none",
    "include_declared_only_deps": true,
    "retention_mode": "metadata_only"
  }
}
```

**Response (`202 Accepted`):**
```json
{
  "scan_id": "scn_01J...",
  "status": "queued",
  "stream_url": "/v1/scans/scn_01J.../stream",
  "result_url": "/v1/scans/scn_01J..."
}
```

### 3.2 Real-Time Scan Stream (`GET /v1/scans/{scan_id}/stream`)

Returns `Content-Type: text/event-stream` with `Cache-Control: no-cache` and `X-Accel-Buffering: no`.

**Emitted SSE Events (in order):**
1. `event: scan_started`
   ```json
   {"scan_id": "scn_01J...", "total_files": 2, "languages": ["python"]}
   ```
2. `event: stage_progress`
   ```json
   {"stage": "parsing", "percent": 20, "message": "Parsed 2 files via Tree-sitter"}
   ```
3. `event: architecture_ready`
   ```json
   {
     "entry_points": [
       {"name": "get_user", "kind": "http_route", "method": "GET", "route": "/users", "file_path": "app.py", "line": 8, "auth_decorators": []}
     ],
     "sinks_count": 3,
     "dependencies_count": 2
   }
   ```
4. `event: flows_mapped`
   ```json
   {
     "call_edges_count": 4,
     "data_flows_count": 2,
     "reachable_dependencies": ["pyyaml"]
   }
   ```
5. `event: finding_detected` (streamed immediately as each known or unknown finding is confirmed)
   ```json
   {
     "id": "fnd_01J...",
     "source_engine": "deterministic_taint",
     "title": "SQL Injection via unsanitized query parameter",
     "cwe_id": "CWE-89",
     "cve_id": null,
     "severity": "critical",
     "confidence": 0.95,
     "reachability_status": "direct_code",
     "file_path": "app.py",
     "line_start": 10,
     "line_end": 12,
     "affected_code": "cursor.execute(f\"SELECT * FROM users WHERE name = '{user}'\")",
     "execution_path": ["GET /users (app.py:8)", "fetch_user (app.py:10)", "cursor.execute (app.py:11)"],
     "explanation": "User-controlled query parameter 'user' flows directly into sqlite3 cursor.execute without parameterization.",
     "suggested_fix_code": "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (user,))",
     "suggested_diff": "--- a/app.py\n+++ b/app.py\n@@ -11 +11 @@\n-    cursor.execute(f\"SELECT * FROM users WHERE name = '{user}'\")\n+    cursor.execute(\"SELECT * FROM users WHERE name = ?\", (user,))"
   }
   ```
6. `event: scan_completed`
   ```json
   {"scan_id": "scn_01J...", "total_findings": 2, "risk_score": 8.7, "duration_ms": 412}
   ```
   *(If a fatal error or timeout occurs, emits `event: scan_failed` with structured error details.)*

### 3.3 Retrieve Scan Summary & ProgramModel (`GET /v1/scans/{scan_id}`)

Returns complete `scan` metadata, `program_model` (entry points, call graph, data flows, dependency reachability), and sorted `findings`.

### 3.4 Delete Scan (`DELETE /v1/scans/{scan_id}`)

Deletes scan metadata, program model, and findings (`204 No Content`).

---

## 4. Dataset Management Endpoints

| Method | Path | Role Required | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/datasets/import` | `security_admin` | Upload or point to JSON / JSONL / CSV / OSV / NVD file with optional `field_map` |
| `GET` | `/v1/datasets/stats` | `viewer`+ | Return total advisory count, ecosystems covered, and imported `dataset_sources` |
| `GET` | `/v1/datasets/advisories` | `viewer`+ | Search/filter advisories by `ecosystem`, `package_name`, or `external_id` |
| `DELETE` | `/v1/datasets/{source_id}` | `security_admin` | Remove a dataset source and its advisories |

---

## 5. Error Envelope & HTTP Status Codes

All errors return a uniform JSON body (never raw Python stack traces):

```json
{
  "error": {
    "code": "PAYLOAD_TOO_LARGE",
    "message": "Submitted codebase exceeds MAX_PAYLOAD_BYTES (2097152 bytes).",
    "request_id": "req_9f21c8..."
  }
}
```

| Status | Meaning |
| :--- | :--- |
| `400` | Invalid dataset format or malformed path (e.g., path traversal in submitted filename) |
| `401` | Missing, expired, or invalid JWT / `X-API-Key` |
| `403` | Insufficient role/scope (e.g., non-admin calling `POST /v1/datasets/import`) |
| `404` | Scan ID or Dataset Source ID not found |
| `413` | Payload exceeds `MAX_PAYLOAD_BYTES` or `MAX_FILES` |
| `422` | Schema validation failure |
| `429` | Per-key/IP rate limit exceeded (`Retry-After` header included) |
| `504` | Scan exceeded `SCAN_TIMEOUT_SECONDS` |
