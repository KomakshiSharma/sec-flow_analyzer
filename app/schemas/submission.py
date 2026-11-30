"""Schemas for code scan submissions and path/size sanitization."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def normalize_safe_posix_path(raw_path: str) -> str:
    """Validate and normalize a submitted virtual file path against traversal attacks."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        raise ValueError("File path cannot be empty or contain null bytes.")
    if cleaned.startswith("/"):
        raise ValueError("Absolute file paths are not allowed.")
    pure = PurePosixPath(cleaned)
    if ".." in pure.parts:
        raise ValueError("Path traversal segments ('..') are not allowed.")
    normalized = pure.as_posix()
    if normalized in {".", ""}:
        raise ValueError("File path must reference a valid filename.")
    return normalized


class SubmittedFile(BaseModel):
    """Single source file or manifest submitted for static analysis."""

    path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=2_097_152)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """Reject traversal, absolute paths, and null bytes."""
        return normalize_safe_posix_path(value)


class ScanOptions(BaseModel):
    """Configurable per-scan execution options."""

    llm_provider: Literal["none", "gemini", "openai", "anthropic", "ollama"] | None = None
    include_declared_only_deps: bool = True
    retention_mode: Literal["metadata_only", "full"] | None = None


class ScanCreateRequest(BaseModel):
    """Payload accepted by POST /v1/scans."""

    files: list[SubmittedFile] = Field(..., min_length=1, max_length=100)
    options: ScanOptions = Field(default_factory=ScanOptions)


class ScanCreateResponse(BaseModel):
    """Response returned by POST /v1/scans."""

    scan_id: str
    status: str
    stream_url: str
    result_url: str
