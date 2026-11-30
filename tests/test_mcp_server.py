"""Tests for MCP Server tools and resources."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.mcp_server import (
    resource_dataset_stats,
    resource_scan_findings,
    resource_scan_model,
    secflow_check_dependency_reachability,
    secflow_explain_architecture,
    secflow_scan_code,
    secflow_suggest_fix,
    secflow_trace_dataflow,
)


@pytest.mark.asyncio
async def test_mcp_tools_and_resources_end_to_end(temp_db: Path) -> None:
    sample_files = [
        {
            "path": "app.py",
            "content": (
                "from fastapi import FastAPI\n"
                "import os\n\n"
                "app = FastAPI()\n\n"
                "@app.get('/diag')\n"
                "def run_diag(host: str):\n"
                "    os.system(f'ping -c 1 {host}')\n"
            ),
        },
        {"path": "requirements.txt", "content": "fastapi==0.115.0\n"},
    ]

    arch_out = secflow_explain_architecture(sample_files)
    assert len(arch_out["entry_points"]) == 1

    flow_out = secflow_trace_dataflow(sample_files, sink_kind="command")
    assert len(flow_out["data_flows"]) == 1

    dep_out = secflow_check_dependency_reachability(sample_files)
    assert any(d["package_name"] == "fastapi" for d in dep_out["dependencies"])

    fix_out = secflow_suggest_fix(
        file_path="app.py",
        content=sample_files[0]["content"],
    )
    assert len(fix_out["suggestions"]) >= 1

    scan_out = await secflow_scan_code(sample_files)
    scan_id = scan_out["scan_id"]
    assert scan_out["total_findings"] >= 1

    assert "entry_points" in resource_scan_model(scan_id)
    assert "CWE-78" in resource_scan_findings(scan_id)
    assert "total_advisories" in resource_dataset_stats()
