"""Integration tests for FastAPI routes, Auth/RBAC, SSE streaming, and retention."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.db.session import db_session
from app.main import app


def test_health_and_scan_sse_streaming(temp_db: Path) -> None:
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").json() == {"status": "ready"}

        res = client.post(
            "/v1/scans",
            json={
                "files": [
                    {
                        "path": "app.py",
                        "content": (
                            "from fastapi import FastAPI\n"
                            "import sqlite3\n"
                            "app = FastAPI()\n"
                            "@app.get('/q')\n"
                            "def q(term: str):\n"
                            "    sqlite3.connect('x.db').cursor().execute(f'SELECT {term}')\n"
                        ),
                    }
                ],
                "options": {"llm_provider": "none"},
            },
        )
        assert res.status_code == 202
        data = res.json()
        scan_id = data["scan_id"]

        events: list[str] = []
        with client.stream("GET", data["stream_url"]) as stream:
            assert stream.status_code == 200
            for line in stream.iter_lines():
                if line.startswith("event: "):
                    events.append(line.split("event: ", 1)[1].strip())

        assert "scan_started" in events
        assert "architecture_ready" in events
        assert "flows_mapped" in events
        assert "finding_detected" in events
        assert events[-1] == "scan_completed"

        summary = client.get(f"/v1/scans/{scan_id}")
        assert summary.status_code == 200
        body = summary.json()
        assert body["status"] == "completed"
        assert body["total_findings"] >= 1

        # Verify metadata_only retention did NOT persist raw source code
        with db_session(temp_db) as conn:
            row = conn.execute("SELECT content FROM scan_files WHERE scan_id = ?", (scan_id,)).fetchone()
            assert row is not None
            assert row["content"] is None

        del_res = client.delete(f"/v1/scans/{scan_id}")
        assert del_res.status_code == 204
        assert client.get(f"/v1/scans/{scan_id}").status_code == 404


def test_auth_required_jwt_api_key_and_rbac(
    temp_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECFLOW_AUTH_MODE", "required")
    get_settings.cache_clear()

    with TestClient(app) as client:
        # Unauthenticated scan rejected
        unauth = client.post(
            "/v1/scans",
            json={"files": [{"path": "a.py", "content": "x = 1"}]},
        )
        assert unauth.status_code == 401

        # Register developer user & get JWT
        reg = client.post(
            "/v1/auth/register",
            json={"email": "dev@example.com", "password": "SuperStrongPassword123!", "role": "developer"},
        )
        assert reg.status_code == 201

        tok = client.post(
            "/v1/auth/token",
            json={"email": "dev@example.com", "password": "SuperStrongPassword123!"},
        )
        assert tok.status_code == 200
        jwt_token = tok.json()["access_token"]

        # Developer cannot import datasets (requires security_admin)
        imp_denied = client.post(
            "/v1/datasets/import",
            headers={"Authorization": f"Bearer {jwt_token}"},
            files={"file": ("ds.json", b"[]", "application/json")},
            data={"name": "denied", "format": "custom_json"},
        )
        assert imp_denied.status_code == 403

        # Mint API key and submit scan
        key_res = client.post(
            "/v1/auth/api-keys",
            headers={"Authorization": f"Bearer {jwt_token}"},
            json={"name": "ci-key"},
        )
        assert key_res.status_code == 201
        api_key = key_res.json()["api_key"]
        key_id = key_res.json()["id"]

        scan_ok = client.post(
            "/v1/scans",
            headers={"X-API-Key": api_key},
            json={"files": [{"path": "a.py", "content": "x = 1"}]},
        )
        assert scan_ok.status_code == 202

        # Revoke API key -> rejected
        rev = client.delete(
            f"/v1/auth/api-keys/{key_id}",
            headers={"Authorization": f"Bearer {jwt_token}"},
        )
        assert rev.status_code == 204
        rejected = client.post(
            "/v1/scans",
            headers={"X-API-Key": api_key},
            json={"files": [{"path": "a.py", "content": "x = 1"}]},
        )
        assert rejected.status_code == 401


def test_oversized_payload_rejected_with_413(
    temp_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECFLOW_MAX_PAYLOAD_BYTES", "128")
    get_settings.cache_clear()
    with TestClient(app) as client:
        res = client.post(
            "/v1/scans",
            json={"files": [{"path": "big.py", "content": "x = '" + ("a" * 300) + "'"}]},
        )
        assert res.status_code == 413
        err = json.loads(res.text)
        assert err["error"]["code"] == "PAYLOAD_TOO_LARGE"
