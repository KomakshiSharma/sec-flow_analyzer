"""Unit tests for the Tree-sitter Code Understanding Engine."""

from __future__ import annotations

import pytest

from app.schemas.submission import SubmittedFile
from app.understanding.architecture import extract_architecture
from app.understanding.dependency_mapper import map_dependencies
from app.understanding.flow_analyzer import analyze_data_flows
from app.understanding.parser import parse_submitted_files


def test_path_traversal_rejected() -> None:
    with pytest.raises(ValueError, match="Path traversal"):
        SubmittedFile(path="../etc/passwd", content="print('x')")
    with pytest.raises(ValueError, match="Absolute"):
        SubmittedFile(path="/etc/passwd", content="print('x')")


def test_python_multifile_understanding_and_taint() -> None:
    files = [
        SubmittedFile(
            path="app.py",
            content=(
                "from fastapi import FastAPI\n"
                "import yaml\n"
                "from helpers import run_query\n\n"
                "app = FastAPI()\n\n"
                "@app.get('/users')\n"
                "def get_user(username: str):\n"
                "    return run_query(username)\n\n"
                "@app.post('/import')\n"
                "def import_cfg(payload: str):\n"
                "    return yaml.load(payload, Loader=yaml.Loader)\n"
            ),
        ),
        SubmittedFile(
            path="helpers.py",
            content=(
                "import sqlite3\n\n"
                "def run_query(name: str):\n"
                "    conn = sqlite3.connect('db.sqlite')\n"
                "    cur = conn.cursor()\n"
                "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
                "    return cur.fetchall()\n"
            ),
        ),
        SubmittedFile(
            path="requirements.txt",
            content="fastapi==0.115.0\npyyaml==5.3.1\njinja2==2.11.2\n",
        ),
    ]

    artifacts, warnings = parse_submitted_files(files)
    assert warnings == []

    arch = extract_architecture(artifacts)
    assert len(arch.entry_points) == 2
    assert {ep.route for ep in arch.entry_points} == {"/users", "/import"}

    call_graph, call_edges, flows = analyze_data_flows(arch)
    assert any(edge.callee == "helpers.py::run_query" for edge in call_edges)
    assert any(f.sink_kind == "sql" and "app.py::get_user -> helpers.py::run_query" in f.call_chain for f in flows)
    assert any(f.sink_kind == "deserialization" for f in flows)

    deps = {d.package_name: d for d in map_dependencies(artifacts, arch, call_graph)}
    assert "pyyaml" in deps
    assert "app.py::import_cfg" in deps["pyyaml"].reachable_from_entrypoints
    assert "jinja2" in deps
    assert deps["jinja2"].reachable_from_entrypoints == []


def test_sanitized_python_flows_produce_zero_unsanitized_taint() -> None:
    files = [
        SubmittedFile(
            path="safe.py",
            content=(
                "from fastapi import FastAPI, Depends\n"
                "import shlex, subprocess, sqlite3\n\n"
                "def get_current_user():\n"
                "    return 'alice'\n\n"
                "app = FastAPI()\n\n"
                "@app.post('/run')\n"
                "def safe_run(cmd_arg: str, user=Depends(get_current_user)):\n"
                "    clean = shlex.quote(cmd_arg)\n"
                "    subprocess.run(['echo', clean], shell=False)\n"
                "    cur = sqlite3.connect('db.sqlite').cursor()\n"
                "    cur.execute('SELECT * FROM items WHERE owner = ?', (cmd_arg,))\n"
            ),
        )
    ]
    artifacts, _ = parse_submitted_files(files)
    arch = extract_architecture(artifacts)
    assert len(arch.entry_points) == 1
    assert "Depends" in arch.entry_points[0].auth_decorators
    _, _, flows = analyze_data_flows(arch)
    assert flows == []


def test_javascript_typescript_understanding() -> None:
    files = [
        SubmittedFile(
            path="server.ts",
            content=(
                "import express from 'express';\n"
                "import { exec } from 'child_process';\n\n"
                "const app = express();\n\n"
                "app.post('/ping', (req, res) => {\n"
                "  const host = req.body.host;\n"
                "  exec(`ping -c 1 ${host}`);\n"
                "});\n"
            ),
        ),
        SubmittedFile(
            path="package.json",
            content='{"dependencies": {"express": "^4.18.2", "lodash": "^4.17.20"}}',
        ),
    ]
    artifacts, warnings = parse_submitted_files(files)
    assert warnings == []
    arch = extract_architecture(artifacts)
    assert len(arch.entry_points) == 1
    assert arch.entry_points[0].method == "POST"
    assert arch.entry_points[0].route == "/ping"
    call_graph, _, flows = analyze_data_flows(arch)
    assert any(f.sink_kind == "command" for f in flows)
    deps = {d.package_name: d for d in map_dependencies(artifacts, arch, call_graph)}
    assert "express" in deps
    assert "lodash" in deps
    assert deps["lodash"].reachable_from_entrypoints == []
