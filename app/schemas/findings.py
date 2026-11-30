"""Schemas for vulnerability findings, scan status, and SSE streaming events."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.program_model import ProgramModel

Severity = Literal["critical", "high", "medium", "low", "info"]
SourceEngine = Literal["known_dataset", "deterministic_taint", "semantic_llm"]
ReachabilityStatus = Literal["reachable", "imported", "declared_only", "direct_code"]


class VulnerabilityFinding(BaseModel):
    """Actionable vulnerability finding produced by any detection engine."""

    id: str
    advisory_id: str | None = None
    source_engine: SourceEngine
    title: str
    cwe_id: str | None = None
    cve_id: str | None = None
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    reachability_status: ReachabilityStatus
    file_path: str
    line_start: int = Field(..., ge=1)
    line_end: int = Field(..., ge=1)
    affected_code: str
    execution_path: list[str] = Field(default_factory=list)
    explanation: str
    suggested_fix_code: str | None = None
    suggested_diff: str | None = None


class ScanSummaryResponse(BaseModel):
    """Full scan report returned by GET /v1/scans/{scan_id}."""

    scan_id: str
    status: str
    languages: list[str]
    llm_provider: str
    total_files: int
    total_findings: int
    risk_score: float
    error_message: str | None = None
    created_at: str
    completed_at: str | None = None
    program_model: ProgramModel | None = None
    findings: list[VulnerabilityFinding] = Field(default_factory=list)


class ScanEvent(BaseModel):
    """Real-time Server-Sent Event envelope emitted during a scan."""

    event: Literal[
        "scan_started",
        "stage_progress",
        "architecture_ready",
        "flows_mapped",
        "finding_detected",
        "scan_completed",
        "scan_failed",
    ]
    data: dict[str, Any]
