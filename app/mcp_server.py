"""Model Context Protocol (MCP) server exposing SecFlow Analyzer tools and resources."""

from __future__ import annotations

import json
import logging
import sys
import uuid
from typing import Any

# Ensure all logging goes strictly to stderr so stdout remains clean for MCP stdio frames.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stderr,
    force=True,
)

from mcp.server.fastmcp import FastMCP

from app.db.migrations import init_db
from app.db.repository import (
    create_scan_record,
    get_scan_summary,
    save_findings,
    save_program_model,
    save_scan_files,
    update_scan_status,
)
from app.detection.dataset_store import get_dataset_stats
from app.detection.known_vuln_scanner import scan_known_vulnerabilities
from app.detection.remediation import build_unified_diff, suggest_taint_fix
from app.pipeline.orchestrator import compute_risk_score, run_analysis_core
from app.schemas.submission import ScanCreateRequest, ScanOptions, SubmittedFile
from app.understanding.architecture import extract_architecture
from app.understanding.dependency_mapper import map_dependencies
from app.understanding.flow_analyzer import analyze_data_flows
from app.understanding.parser import parse_submitted_files

mcp = FastMCP("secflow-analyzer")


def _to_submitted_files(files: list[dict[str, str]]) -> list[SubmittedFile]:
    return [SubmittedFile(path=item["path"], content=item["content"]) for item in files]


@mcp.tool()
async def secflow_scan_code(
    files: list[dict[str, str]],
    llm_provider: str = "none",
    include_declared_only: bool = True,
) -> dict[str, Any]:
    """Analyze pasted source files + manifests for architecture, flows, known CVEs, and unknown vulnerabilities."""
    init_db()
    submitted = _to_submitted_files(files)
    req = ScanCreateRequest(
        files=submitted,
        options=ScanOptions(
            llm_provider=llm_provider,  # type: ignore[arg-type]
            include_declared_only_deps=include_declared_only,
        ),
    )
    scan_id = f"scn_{uuid.uuid4().hex[:16]}"
    create_scan_record(scan_id=scan_id, user_id=None, llm_provider=llm_provider, total_files=len(submitted))
    model, findings, parsed_map = await run_analysis_core(req, broker=None, scan_id=scan_id)
    save_scan_files(scan_id, list(parsed_map.values()), retention_mode="metadata_only")
    save_program_model(scan_id, model)
    save_findings(scan_id, findings)
    risk = compute_risk_score(findings)
    update_scan_status(
        scan_id,
        "completed",
        languages=model.languages,
        total_findings=len(findings),
        risk_score=risk,
        completed=True,
    )
    return {
        "scan_id": scan_id,
        "risk_score": risk,
        "languages": model.languages,
        "entry_points": [ep.model_dump() for ep in model.entry_points],
        "total_findings": len(findings),
        "findings": [f.model_dump() for f in findings],
    }


@mcp.tool()
def secflow_explain_architecture(files: list[dict[str, str]]) -> dict[str, Any]:
    """Extract application components, HTTP/CLI entry points, auth guards, sinks, and call graph."""
    submitted = _to_submitted_files(files)
    artifacts, warnings = parse_submitted_files(submitted)
    arch = extract_architecture(artifacts)
    call_graph, call_edges, _ = analyze_data_flows(arch)
    deps = map_dependencies(artifacts, arch, call_graph)
    return {
        "components": arch.components,
        "entry_points": [ep.model_dump() for ep in arch.entry_points],
        "functions": [fn.model_dump() for fn in arch.functions],
        "call_edges": [edge.model_dump() for edge in call_edges],
        "sinks": [s.model_dump() for s in arch.sinks],
        "dependencies": [d.model_dump() for d in deps],
        "parse_warnings": warnings,
    }


@mcp.tool()
def secflow_trace_dataflow(
    files: list[dict[str, str]],
    sink_kind: str | None = None,
) -> dict[str, Any]:
    """Trace source-to-sink data flows across functions and highlight sanitizers observed."""
    submitted = _to_submitted_files(files)
    artifacts, _ = parse_submitted_files(submitted)
    arch = extract_architecture(artifacts)
    _, _, flows = analyze_data_flows(arch)
    if sink_kind:
        flows = [f for f in flows if f.sink_kind == sink_kind]
    return {"data_flows": [f.model_dump() for f in flows]}


@mcp.tool()
def secflow_check_dependency_reachability(
    files: list[dict[str, str]],
    package_name: str | None = None,
) -> dict[str, Any]:
    """Map manifest dependencies and imports to entry-point reachability and check imported dataset advisories."""
    init_db()
    submitted = _to_submitted_files(files)
    artifacts, _ = parse_submitted_files(submitted)
    parsed_map = {a.meta.path: a.meta for a in artifacts}
    arch = extract_architecture(artifacts)
    call_graph, call_edges, data_flows = analyze_data_flows(arch)
    deps = map_dependencies(artifacts, arch, call_graph)
    if package_name:
        deps = [d for d in deps if d.package_name == package_name.lower()]
    from app.schemas.program_model import ProgramModel

    model = ProgramModel(
        components=arch.components,
        entry_points=arch.entry_points,
        functions=arch.functions,
        call_edges=call_edges,
        sinks=arch.sinks,
        data_flows=data_flows,
        dependencies=deps,
    )
    advisory_hits = scan_known_vulnerabilities(model, parsed_map, include_declared_only=True)
    return {
        "dependencies": [d.model_dump() for d in deps],
        "advisory_findings": [f.model_dump() for f in advisory_hits],
    }


@mcp.tool()
def secflow_suggest_fix(
    file_path: str,
    content: str,
    cwe_id: str | None = None,
) -> dict[str, Any]:
    """Generate targeted remediation guidance and unified diff snippets for detected flows in a file."""
    submitted = [SubmittedFile(path=file_path, content=content)]
    artifacts, _ = parse_submitted_files(submitted)
    parsed_map = {a.meta.path: a.meta for a in artifacts}
    arch = extract_architecture(artifacts)
    _, _, flows = analyze_data_flows(arch)
    pf = parsed_map.get(file_path)
    suggestions: list[dict[str, Any]] = []
    for flow in flows:
        explanation, fix_code, diff = suggest_taint_fix(flow, pf)
        suggestions.append(
            {
                "sink_kind": flow.sink_kind,
                "line": flow.sink_line,
                "explanation": explanation,
                "suggested_fix_code": fix_code,
                "suggested_diff": diff,
            }
        )
    if not suggestions and cwe_id:
        suggestions.append(
            {
                "cwe_id": cwe_id,
                "explanation": f"Apply strict input validation and parameterized APIs for {cwe_id}.",
                "suggested_diff": build_unified_diff(file_path, 1, content.splitlines()[0] if content else "", ""),
            }
        )
    return {"suggestions": suggestions}


@mcp.resource("secflow://scans/{scan_id}/model")
def resource_scan_model(scan_id: str) -> str:
    """Return JSON ProgramModel for a persisted scan."""
    init_db()
    summary, _ = get_scan_summary(scan_id)
    if summary is None or summary.program_model is None:
        return json.dumps({"error": "ProgramModel not found"})
    return summary.program_model.model_dump_json(indent=2)


@mcp.resource("secflow://scans/{scan_id}/findings")
def resource_scan_findings(scan_id: str) -> str:
    """Return JSON array of findings for a persisted scan."""
    init_db()
    summary, _ = get_scan_summary(scan_id)
    if summary is None:
        return json.dumps({"error": "Scan not found"})
    return json.dumps([f.model_dump() for f in summary.findings], indent=2)


@mcp.resource("secflow://datasets/stats")
def resource_dataset_stats() -> str:
    """Return vulnerability dataset statistics."""
    init_db()
    return get_dataset_stats().model_dump_json(indent=2)


def main() -> None:
    """Run MCP server over stdio."""
    init_db()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
