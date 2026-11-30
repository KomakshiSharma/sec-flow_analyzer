"""Staged scan orchestrator emitting real-time SSE events and persisting scan artifacts."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.config import get_settings
from app.db.repository import (
    create_scan_record,
    record_audit_log,
    save_findings,
    save_program_model,
    save_scan_files,
    update_scan_status,
)
from app.detection.known_vuln_scanner import scan_known_vulnerabilities
from app.detection.semantic_analyzer import get_llm_provider, run_semantic_analysis
from app.detection.taint_rules import run_deterministic_rules
from app.schemas.findings import ScanEvent, VulnerabilityFinding
from app.schemas.program_model import ParsedFile, ProgramModel
from app.schemas.submission import ScanCreateRequest
from app.understanding.architecture import extract_architecture
from app.understanding.dependency_mapper import map_dependencies
from app.understanding.flow_analyzer import analyze_data_flows
from app.understanding.parser import parse_submitted_files

_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 4.0,
    "high": 2.5,
    "medium": 1.2,
    "low": 0.4,
    "info": 0.1,
}


@dataclass
class ScanStreamBroker:
    """In-memory event history + live subscriber queues per scan_id."""

    history: list[ScanEvent] = field(default_factory=list)
    subscribers: list[asyncio.Queue[ScanEvent | None]] = field(default_factory=list)
    finished: bool = False

    def publish(self, event: ScanEvent) -> None:
        self.history.append(event)
        for q in list(self.subscribers):
            q.put_nowait(event)

    def close(self) -> None:
        self.finished = True
        for q in list(self.subscribers):
            q.put_nowait(None)

    async def subscribe(self) -> AsyncIterator[ScanEvent]:
        queue: asyncio.Queue[ScanEvent | None] = asyncio.Queue()
        for past in list(self.history):
            queue.put_nowait(past)
        if self.finished:
            queue.put_nowait(None)
        else:
            self.subscribers.append(queue)
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            if queue in self.subscribers:
                self.subscribers.remove(queue)


_BROKERS: dict[str, ScanStreamBroker] = {}


def get_or_create_broker(scan_id: str) -> ScanStreamBroker:
    """Retrieve or create an SSE broker for scan_id."""
    if scan_id not in _BROKERS:
        _BROKERS[scan_id] = ScanStreamBroker()
    return _BROKERS[scan_id]


def get_broker(scan_id: str) -> ScanStreamBroker | None:
    """Return existing SSE broker if scan is active/recent."""
    return _BROKERS.get(scan_id)


def compute_risk_score(findings: list[VulnerabilityFinding]) -> float:
    """Compute bounded 0.0-10.0 risk score weighted by severity and reachability."""
    if not findings:
        return 0.0
    total = 0.0
    for f in findings:
        weight = _SEVERITY_WEIGHTS.get(f.severity, 0.5)
        if f.reachability_status == "reachable":
            weight *= 1.25
        elif f.reachability_status == "declared_only":
            weight *= 0.4
        total += weight * f.confidence
    return round(min(10.0, total), 2)


async def run_analysis_core(
    request: ScanCreateRequest,
    broker: ScanStreamBroker | None = None,
    scan_id: str | None = None,
    db_path: Path | None = None,
) -> tuple[ProgramModel, list[VulnerabilityFinding], dict[str, ParsedFile]]:
    """Run all 5 analysis stages and optionally publish SSE events."""
    settings = get_settings()
    llm_name = request.options.llm_provider or settings.llm_provider

    def emit(event_name: Any, data: dict[str, Any]) -> None:
        if broker is not None:
            broker.publish(ScanEvent(event=event_name, data=data))

    artifacts, parse_warnings = parse_submitted_files(request.files)
    parsed_map: dict[str, ParsedFile] = {a.meta.path: a.meta for a in artifacts}
    languages = sorted(
        {a.meta.language for a in artifacts if a.meta.language in {"python", "javascript", "typescript"}}
    )

    if scan_id:
        emit("scan_started", {"scan_id": scan_id, "total_files": len(artifacts), "languages": languages})
        emit(
            "stage_progress",
            {"stage": "parsing", "percent": 20, "message": f"Parsed {len(artifacts)} file(s) via Tree-sitter"},
        )

    arch = extract_architecture(artifacts)
    call_graph, call_edges, data_flows = analyze_data_flows(arch)
    dependencies = map_dependencies(artifacts, arch, call_graph)

    model = ProgramModel(
        languages=languages,
        components=arch.components,
        entry_points=arch.entry_points,
        functions=arch.functions,
        call_edges=call_edges,
        sinks=arch.sinks,
        data_flows=data_flows,
        dependencies=dependencies,
        parse_warnings=parse_warnings,
    )

    emit(
        "architecture_ready",
        {
            "entry_points": [ep.model_dump() for ep in model.entry_points],
            "sinks_count": len(model.sinks),
            "dependencies_count": len(model.dependencies),
        },
    )
    emit(
        "flows_mapped",
        {
            "call_edges_count": len(model.call_edges),
            "data_flows_count": len(model.data_flows),
            "reachable_dependencies": [
                d.package_name for d in model.dependencies if d.reachable_from_entrypoints
            ],
        },
    )
    emit(
        "stage_progress",
        {"stage": "detection", "percent": 65, "message": "Scanning known & unknown vulnerabilities"},
    )

    known_findings = scan_known_vulnerabilities(
        model,
        parsed_map,
        include_declared_only=request.options.include_declared_only_deps,
        db_path=db_path,
    )
    for f in known_findings:
        emit("finding_detected", f.model_dump())

    taint_findings = run_deterministic_rules(model, parsed_map)
    for f in taint_findings:
        emit("finding_detected", f.model_dump())

    provider = get_llm_provider(llm_name, settings)
    semantic_findings = await run_semantic_analysis(
        model, parsed_map, provider, timeout_seconds=settings.llm_timeout_seconds
    )
    for f in semantic_findings:
        emit("finding_detected", f.model_dump())

    all_findings = known_findings + taint_findings + semantic_findings
    return model, all_findings, parsed_map


async def execute_scan_job(
    scan_id: str,
    user_id: str | None,
    request: ScanCreateRequest,
    db_path: Path | None = None,
) -> None:
    """Background task executing a scan end-to-end with timeout and DB persistence."""
    settings = get_settings()
    broker = get_or_create_broker(scan_id)
    started_at = time.monotonic()
    retention = request.options.retention_mode or settings.retention_mode

    try:
        update_scan_status(scan_id, "parsing", db_path=db_path)
        model, findings, parsed_map = await asyncio.wait_for(
            run_analysis_core(request, broker=broker, scan_id=scan_id, db_path=db_path),
            timeout=settings.scan_timeout_seconds,
        )
        update_scan_status(scan_id, "analyzing", languages=model.languages, db_path=db_path)
        save_scan_files(scan_id, list(parsed_map.values()), retention_mode=retention, db_path=db_path)
        save_program_model(scan_id, model, db_path=db_path)
        save_findings(scan_id, findings, db_path=db_path)

        risk_score = compute_risk_score(findings)
        update_scan_status(
            scan_id,
            "completed",
            languages=model.languages,
            total_findings=len(findings),
            risk_score=risk_score,
            completed=True,
            db_path=db_path,
        )
        record_audit_log(
            action="scan_completed",
            resource_type="scan",
            user_id=user_id,
            resource_id=scan_id,
            metadata={"total_findings": len(findings), "risk_score": risk_score},
            db_path=db_path,
        )
        duration_ms = int((time.monotonic() - started_at) * 1000)
        broker.publish(
            ScanEvent(
                event="scan_completed",
                data={
                    "scan_id": scan_id,
                    "total_findings": len(findings),
                    "risk_score": risk_score,
                    "duration_ms": duration_ms,
                },
            )
        )
    except TimeoutError:
        msg = f"Scan exceeded {settings.scan_timeout_seconds}s timeout."
        update_scan_status(scan_id, "failed", error_message=msg, completed=True, db_path=db_path)
        broker.publish(ScanEvent(event="scan_failed", data={"scan_id": scan_id, "error": msg}))
    except Exception as exc:
        msg = f"Internal scan error: {type(exc).__name__}"
        update_scan_status(scan_id, "failed", error_message=msg, completed=True, db_path=db_path)
        broker.publish(ScanEvent(event="scan_failed", data={"scan_id": scan_id, "error": msg}))
    finally:
        broker.close()


def start_scan_background(
    user_id: str | None,
    request: ScanCreateRequest,
    db_path: Path | None = None,
) -> str:
    """Create scan DB row, initialize SSE broker, and schedule background execution."""
    settings = get_settings()
    scan_id = f"scn_{uuid.uuid4().hex[:16]}"
    llm_name = request.options.llm_provider or settings.llm_provider
    create_scan_record(
        scan_id=scan_id,
        user_id=user_id,
        llm_provider=llm_name,
        total_files=len(request.files),
        db_path=db_path,
    )
    get_or_create_broker(scan_id)
    asyncio.create_task(execute_scan_job(scan_id, user_id, request, db_path=db_path))
    return scan_id
