"""Vulnerability dataset import, statistics, and advisory search routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status

from app.auth.security import require_role
from app.db.repository import record_audit_log
from app.detection.dataset_store import (
    delete_dataset_source,
    get_dataset_stats,
    import_dataset,
    search_advisories,
)
from app.schemas.auth import Principal
from app.schemas.dataset import (
    DatasetFormat,
    DatasetImportResponse,
    DatasetMappingConfig,
    DatasetStatsResponse,
)

router = APIRouter(prefix="/v1/datasets", tags=["datasets"])


@router.post("/import", response_model=DatasetImportResponse, status_code=status.HTTP_201_CREATED)
async def import_dataset_endpoint(
    file: UploadFile = File(...),
    name: str = Form(...),
    format: DatasetFormat = Form("custom_json"),
    mapping_json: str | None = Form(default=None),
    principal: Principal = Depends(require_role("security_admin")),
) -> DatasetImportResponse:
    """Import a JSON, JSONL, CSV, OSV, or NVD vulnerability dataset file."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded dataset file is empty.")
    if len(raw_bytes) > 50 * 1024 * 1024:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Dataset file exceeds 50 MB.")

    mapping: DatasetMappingConfig | None = None
    if mapping_json:
        try:
            mapping = DatasetMappingConfig.model_validate_json(mapping_json)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid mapping_json: {exc}",
            ) from exc

    try:
        result = import_dataset(name=name, fmt=format, raw_bytes=raw_bytes, mapping=mapping)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse dataset as {format}: {exc}",
        ) from exc

    record_audit_log(
        action="dataset_imported",
        resource_type="dataset_source",
        user_id=principal.user_id,
        resource_id=result.source_id,
        metadata={"name": name, "format": format, "records": result.record_count},
    )
    return result


@router.get("/stats", response_model=DatasetStatsResponse)
async def dataset_stats_endpoint(
    principal: Principal = Depends(require_role("viewer")),
) -> DatasetStatsResponse:
    """Return total advisories and imported dataset sources."""
    return get_dataset_stats()


@router.get("/advisories")
async def search_advisories_endpoint(
    ecosystem: str | None = Query(default=None),
    package_name: str | None = Query(default=None),
    external_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_role("viewer")),
) -> dict[str, list[dict[str, Any]]]:
    """Query stored advisories."""
    items = search_advisories(
        ecosystem=ecosystem,
        package_name=package_name,
        external_id=external_id,
        limit=limit,
    )
    return {"advisories": items}


@router.delete("/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_dataset_endpoint(
    source_id: str,
    principal: Principal = Depends(require_role("security_admin")),
) -> None:
    """Delete a dataset source and all of its advisories."""
    deleted = delete_dataset_source(source_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset source not found.")
    record_audit_log(
        action="dataset_deleted",
        resource_type="dataset_source",
        user_id=principal.user_id,
        resource_id=source_id,
    )
