# Setup & Deployment Guide — SecFlow Analyzer

> **Note:** This guide documents the target environment and commands that will become active once Phase 1–5 implementation is completed.

---

## 1. Prerequisites

- **OS**: Linux / macOS / WSL2
- **Python**: `3.12+` (`python3 --version`)
- **Tools**: `git`, `docker` & `docker compose` (optional for containerized deployment)
- **Optional LLM Access**: API key for **Gemini**, **OpenAI**, or **Anthropic**, OR a local **Ollama** runtime (`http://127.0.0.1:11434`). Works 100% offline with `LLM_PROVIDER=none`.

---

## 2. Local Development Setup

```bash
cd /home/komakshi/secflow-analyzer

# 1. Create and activate virtual environment
python3.12 -m venv .venv
source .venv/bin/activate

# 2. Install package + development/security dependencies
pip install --upgrade pip
pip install -e ".[dev]"

# 3. Configure environment
cp .env.example .env
```

---

## 3. Environment Variables (`.env`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECFLOW_ENV` | `development` | `development` or `production` |
| `SECFLOW_HOST` | `127.0.0.1` | Bind host (`127.0.0.1` recommended for local dev) |
| `SECFLOW_PORT` | `8000` | HTTP port |
| `SECFLOW_AUTH_MODE` | `local_dev` | `local_dev` (local only) or `required` (enforces JWT/`X-API-Key`) |
| `SECFLOW_JWT_SECRET_KEY` | *(generate 32+ bytes)* | Secret for signing JWTs (`openssl rand -hex 32`) |
| `SECFLOW_API_KEY_PEPPER` | *(generate 32+ bytes)* | Server-side HMAC pepper for hashing API keys |
| `SECFLOW_DATABASE_URL` | `sqlite:///./data/vulns.db` | SQLite path or PostgreSQL connection URI |
| `SECFLOW_RETENTION_MODE` | `metadata_only` | `metadata_only` (no raw code stored) or `full` |
| `SECFLOW_MAX_PAYLOAD_BYTES` | `2097152` | Max total pasted bytes per scan (2 MB) |
| `SECFLOW_MAX_FILES` | `100` | Max files per scan |
| `SECFLOW_SCAN_TIMEOUT_SECONDS` | `45` | Hard timeout per scan |
| `SECFLOW_LLM_PROVIDER` | `none` | `none`, `gemini`, `openai`, `anthropic`, or `ollama` |
| `SECFLOW_LLM_MODEL` | *(provider default)* | e.g. `gemini-2.5-flash`, `gpt-4o-mini`, `claude-sonnet-4-20250514`, `qwen2.5-coder:14b` |
| `SECFLOW_LLM_API_KEY` | *(empty)* | Provider API key (not needed for `none` or `ollama`) |
| `SECFLOW_LLM_BASE_URL` | *(provider default)* | Custom endpoint, e.g. `http://127.0.0.1:11434` for Ollama |

---

## 4. Initialize Database & Run Services

```bash
# Initialize SQLite schema & indexes
python -m app.db.migrations

# Start FastAPI + Built-in Web UI
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open **`http://127.0.0.1:8000`** in your browser to access the built-in Web UI, or **`http://127.0.0.1:8000/docs`** for OpenAPI Swagger docs.

### Running the MCP Server (`stdio`)

```bash
python -m app.mcp_server
```

*(Ensure `SECFLOW_LOG_TO_STDERR=true` when running via `stdio` so stdout carries only MCP JSON-RPC frames.)*

---

## 5. Importing Your Vulnerability Dataset

Once you have a vulnerability dataset ready (JSON, JSONL, CSV, OSV, or NVD), import it either via the Web UI **Dataset Manager** or `curl`:

```bash
curl -X POST http://127.0.0.1:8000/v1/datasets/import \
  -H "X-API-Key: sf_yourprefix.yoursecret" \
  -F "file=@/path/to/your_dataset.json" \
  -F "name=my-vuln-dataset" \
  -F "format=custom_json"
```

---

## 6. Docker Deployment

```bash
docker compose up --build -d
```

Container security defaults:
- Runs as non-root `appuser`
- Mounts `./data` volume for persistent SQLite storage
- Enforces `no-new-privileges:true` and memory/CPU resource caps
- Built-in `HEALTHCHECK` against `/healthz`
