"""Repository functions for scans, program models, findings, and audit logs."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.db.session import db_session
from app.schemas.findings import ScanSummaryResponse, VulnerabilityFinding
from app.schemas.program_model import (
    CallEdge,
    DataFlowPath,
    DependencyUsage,
    EntryPoint,
    ParsedFile,
    ProgramModel,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def create_scan_record(
    scan_id: str,
    user_id: str | None,
    llm_provider: str,
    total_files: int,
    db_path: Path | None = None,
) -> None:
    """Insert initial scan record in queued state."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scans (id, user_id, status, languages_json, llm_provider, total_files, created_at)
            VALUES (?, ?, 'queued', '[]', ?, ?, ?)
            """,
            (scan_id, user_id, llm_provider, total_files, utc_now_iso()),
        )


def update_scan_status(
    scan_id: str,
    status: str,
    languages: list[str] | None = None,
    total_findings: int | None = None,
    risk_score: float | None = None,
    error_message: str | None = None,
    completed: bool = False,
    db_path: Path | None = None,
) -> None:
    """Update scan lifecycle status and metrics."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return
        langs_json = json.dumps(languages) if languages is not None else row["languages_json"]
        findings_count = total_findings if total_findings is not None else row["total_findings"]
        score = risk_score if risk_score is not None else row["risk_score"]
        err = error_message if error_message is not None else row["error_message"]
        completed_at = utc_now_iso() if completed else row["completed_at"]
        conn.execute(
            """
            UPDATE scans
            SET status = ?, languages_json = ?, total_findings = ?, risk_score = ?,
                error_message = ?, completed_at = ?
            WHERE id = ?
            """,
            (status, langs_json, findings_count, score, err, completed_at, scan_id),
        )


def save_scan_files(
    scan_id: str,
    parsed_files: list[ParsedFile],
    retention_mode: str,
    db_path: Path | None = None,
) -> None:
    """Persist file metadata (and optional content when retention_mode == 'full')."""
    with db_session(db_path) as conn:
        for pf in parsed_files:
            stored_content = pf.content if retention_mode == "full" else None
            conn.execute(
                """
                INSERT INTO scan_files (id, scan_id, file_path, language, sha256_hash, line_count, byte_size, content)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"sf_{uuid.uuid4().hex[:16]}",
                    scan_id,
                    pf.path,
                    pf.language,
                    pf.sha256_hash,
                    pf.line_count,
                    pf.byte_size,
                    stored_content,
                ),
            )


def save_program_model(
    scan_id: str,
    model: ProgramModel,
    db_path: Path | None = None,
) -> None:
    """Persist extracted ProgramModel JSON artifacts for a scan."""
    summary = {
        "languages": model.languages,
        "components": model.components,
        "functions": [fn.model_dump() for fn in model.functions],
        "sinks": [sink.model_dump() for sink in model.sinks],
        "parse_warnings": model.parse_warnings,
    }
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO program_models (
                scan_id, entry_points_json, call_graph_json, data_flows_json,
                dependencies_json, summary_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                json.dumps([ep.model_dump() for ep in model.entry_points]),
                json.dumps([edge.model_dump() for edge in model.call_edges]),
                json.dumps([flow.model_dump() for flow in model.data_flows]),
                json.dumps([dep.model_dump() for dep in model.dependencies]),
                json.dumps(summary),
                utc_now_iso(),
            ),
        )


def save_findings(
    scan_id: str,
    findings: list[VulnerabilityFinding],
    db_path: Path | None = None,
) -> None:
    """Persist detected vulnerability findings."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        for finding in findings:
            conn.execute(
                """
                INSERT INTO findings (
                    id, scan_id, advisory_id, source_engine, title, cwe_id, cve_id,
                    severity, confidence, reachability_status, file_path, line_start,
                    line_end, affected_code, execution_path_json, explanation,
                    suggested_fix_code, suggested_diff, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.id,
                    scan_id,
                    finding.advisory_id,
                    finding.source_engine,
                    finding.title,
                    finding.cwe_id,
                    finding.cve_id,
                    finding.severity,
                    finding.confidence,
                    finding.reachability_status,
                    finding.file_path,
                    finding.line_start,
                    finding.line_end,
                    finding.affected_code,
                    json.dumps(finding.execution_path),
                    finding.explanation,
                    finding.suggested_fix_code,
                    finding.suggested_diff,
                    now,
                ),
            )


def get_scan_summary(
    scan_id: str,
    db_path: Path | None = None,
) -> tuple[ScanSummaryResponse | None, str | None]:
    """Load scan summary, ProgramModel, findings, and owner user_id."""
    with db_session(db_path) as conn:
        scan_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            return None, None

        model_row = conn.execute(
            "SELECT * FROM program_models WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        program_model: ProgramModel | None = None
        if model_row is not None:
            summary_data = json.loads(model_row["summary_json"])
            program_model = ProgramModel(
                languages=summary_data.get("languages", []),
                components=summary_data.get("components", []),
                entry_points=[
                    EntryPoint(**item) for item in json.loads(model_row["entry_points_json"])
                ],
                functions=summary_data.get("functions", []),
                call_edges=[CallEdge(**item) for item in json.loads(model_row["call_graph_json"])],
                sinks=summary_data.get("sinks", []),
                data_flows=[
                    DataFlowPath(**item) for item in json.loads(model_row["data_flows_json"])
                ],
                dependencies=[
                    DependencyUsage(**item) for item in json.loads(model_row["dependencies_json"])
                ],
                parse_warnings=summary_data.get("parse_warnings", []),
            )

        finding_rows = conn.execute(
            """
            SELECT * FROM findings WHERE scan_id = ?
            ORDER BY CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
            END, confidence DESC
            """,
            (scan_id,),
        ).fetchall()

        findings = [
            VulnerabilityFinding(
                id=row["id"],
                advisory_id=row["advisory_id"],
                source_engine=row["source_engine"],
                title=row["title"],
                cwe_id=row["cwe_id"],
                cve_id=row["cve_id"],
                severity=row["severity"],
                confidence=row["confidence"],
                reachability_status=row["reachability_status"],
                file_path=row["file_path"],
                line_start=row["line_start"],
                line_end=row["line_end"],
                affected_code=row["affected_code"],
                execution_path=json.loads(row["execution_path_json"]),
                explanation=row["explanation"],
                suggested_fix_code=row["suggested_fix_code"],
                suggested_diff=row["suggested_diff"],
            )
            for row in finding_rows
        ]

        response = ScanSummaryResponse(
            scan_id=scan_row["id"],
            status=scan_row["status"],
            languages=json.loads(scan_row["languages_json"]),
            llm_provider=scan_row["llm_provider"],
            total_files=scan_row["total_files"],
            total_findings=scan_row["total_findings"],
            risk_score=scan_row["risk_score"],
            error_message=scan_row["error_message"],
            created_at=scan_row["created_at"],
            completed_at=scan_row["completed_at"],
            program_model=program_model,
            findings=findings,
        )
        return response, scan_row["user_id"]


def delete_scan_record(scan_id: str, db_path: Path | None = None) -> bool:
    """Delete a scan and cascade to files, model, and findings."""
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def record_audit_log(
    action: str,
    resource_type: str,
    user_id: str | None = None,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    db_path: Path | None = None,
) -> None:
    """Append an immutable audit log entry."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                id, user_id, action, resource_type, resource_id, metadata_json, ip_address, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"aud_{uuid.uuid4().hex[:16]}",
                user_id,
                action,
                resource_type,
                resource_id,
                json.dumps(metadata or {}),
                ip_address,
                utc_now_iso(),
            ),
        )
