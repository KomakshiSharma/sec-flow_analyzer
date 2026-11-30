"""Code scan submission, retrieval, deletion, and real-time SSE streaming routes."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse

from app.auth.security import require_role
from app.config import get_settings
from app.db.repository import delete_scan_record, get_scan_summary, record_audit_log
from app.pipeline.orchestrator import get_broker, start_scan_background
from app.schemas.auth import Principal
from app.schemas.findings import ScanSummaryResponse
from app.schemas.submission import ScanCreateRequest, ScanCreateResponse

router = APIRouter(prefix="/v1/scans", tags=["scans"])


@router.post("", response_model=ScanCreateResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreateRequest,
    principal: Principal = Depends(require_role("developer")),
) -> ScanCreateResponse:
    """Validate pasted files and launch an asynchronous security scan."""
    settings = get_settings()
    if len(payload.files) > settings.max_files:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Submitted file count exceeds MAX_FILES ({settings.max_files}).",
        )
    total_bytes = sum(len(f.content.encode("utf-8")) for f in payload.files)
    if total_bytes > settings.max_payload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Submitted codebase exceeds MAX_PAYLOAD_BYTES ({settings.max_payload_bytes} bytes).",
        )

    scan_id = start_scan_background(user_id=principal.user_id, request=payload)
    record_audit_log(
        action="scan_created",
        resource_type="scan",
        user_id=principal.user_id,
        resource_id=scan_id,
        metadata={"total_files": len(payload.files), "total_bytes": total_bytes},
    )
    return ScanCreateResponse(
        scan_id=scan_id,
        status="queued",
        stream_url=f"/v1/scans/{scan_id}/stream",
        result_url=f"/v1/scans/{scan_id}",
    )


@router.get("/{scan_id}/stream")
async def stream_scan_events(
    scan_id: str,
    principal: Principal = Depends(require_role("viewer")),
) -> StreamingResponse:
    """Stream real-time SSE progress, architecture, and finding events for scan_id."""
    summary, owner_id = get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if owner_id and owner_id != principal.user_id and principal.role != "security_admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to access this scan.")

    broker = get_broker(scan_id)

    async def event_generator() -> AsyncIterator[str]:
        if broker is not None:
            async for ev in broker.subscribe():
                yield f"event: {ev.event}\ndata: {json.dumps(ev.data)}\n\n"
            return

        # Fallback replay when scan finished prior to broker lookup (e.g. server restart)
        yield f"event: scan_started\ndata: {json.dumps({'scan_id': scan_id, 'total_files': summary.total_files, 'languages': summary.languages})}\n\n"
        if summary.program_model is not None:
            yield f"event: architecture_ready\ndata: {json.dumps({'entry_points': [ep.model_dump() for ep in summary.program_model.entry_points], 'sinks_count': len(summary.program_model.sinks), 'dependencies_count': len(summary.program_model.dependencies)})}\n\n"
        for finding in summary.findings:
            yield f"event: finding_detected\ndata: {json.dumps(finding.model_dump())}\n\n"
        yield f"event: scan_completed\ndata: {json.dumps({'scan_id': scan_id, 'total_findings': summary.total_findings, 'risk_score': summary.risk_score, 'duration_ms': 0})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{scan_id}", response_model=ScanSummaryResponse)
async def get_scan(
    scan_id: str,
    principal: Principal = Depends(require_role("viewer")),
) -> ScanSummaryResponse:
    """Fetch persisted scan summary, ProgramModel, and findings."""
    summary, owner_id = get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if owner_id and owner_id != principal.user_id and principal.role != "security_admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to access this scan.")
    return summary


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: str,
    principal: Principal = Depends(require_role("developer")),
) -> None:
    """Delete scan metadata, program model, and findings."""
    summary, owner_id = get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if owner_id and owner_id != principal.user_id and principal.role != "security_admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to delete this scan.")
    delete_scan_record(scan_id)
    record_audit_log(
        action="scan_deleted",
        resource_type="scan",
        user_id=principal.user_id,
        resource_id=scan_id,
    )
