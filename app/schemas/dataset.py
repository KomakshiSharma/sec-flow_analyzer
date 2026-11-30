"""Schemas for dataset import, field mapping, and advisory queries."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

DatasetFormat = Literal["osv_json", "nvd_json", "custom_json", "jsonl", "csv"]
Severity = Literal["critical", "high", "medium", "low", "info"]


class DatasetMappingConfig(BaseModel):
    """Declarative field mapping to normalize arbitrary JSON/CSV vulnerability datasets."""

    field_map: dict[str, str] = Field(default_factory=dict)
    defaults: dict[str, Any] = Field(default_factory=dict)


class NormalizedAdvisory(BaseModel):
    """Canonical advisory record persisted in vulnerability_advisories."""

    external_id: str
    ecosystem: str
    package_name: str
    affected_ranges: list[dict[str, Any] | str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    vulnerable_symbols: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    severity: Severity = "medium"
    cvss_score: float | None = None
    summary: str = ""
    references: list[str] = Field(default_factory=list)
    raw_record: dict[str, Any] | None = None


class DatasetImportResponse(BaseModel):
    """Response returned after importing a dataset file."""

    source_id: str
    name: str
    format: DatasetFormat
    record_count: int
    checksum_sha256: str


class DatasetSourceInfo(BaseModel):
    """Summary of an imported dataset source."""

    id: str
    name: str
    format: str
    checksum_sha256: str
    record_count: int
    imported_at: str


class DatasetStatsResponse(BaseModel):
    """Overall statistics for stored vulnerability advisories."""

    total_advisories: int
    ecosystems: dict[str, int]
    sources: list[DatasetSourceInfo]
