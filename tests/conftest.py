"""Shared pytest fixtures providing isolated temporary SQLite databases."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import get_settings
from app.db.migrations import init_db
from app.pipeline.orchestrator import _BROKERS


@pytest.fixture()
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure an isolated SQLite database for each test function."""
    db_file = tmp_path / "test_vulns.db"
    monkeypatch.setenv("SECFLOW_DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("SECFLOW_AUTH_MODE", "local_dev")
    monkeypatch.setenv("SECFLOW_LLM_PROVIDER", "none")
    monkeypatch.setenv("SECFLOW_RETENTION_MODE", "metadata_only")
    get_settings.cache_clear()
    _BROKERS.clear()
    init_db(db_file)
    yield db_file
    get_settings.cache_clear()
    _BROKERS.clear()
