"""SQLite connection management with WAL mode and foreign-key enforcement."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.config import get_settings


def get_db_path() -> Path:
    """Resolve and ensure parent directory exists for the configured SQLite database."""
    db_path = get_settings().sqlite_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return db_path


def connect_db(db_path: Path | None = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with WAL mode and foreign keys."""
    target = db_path or get_db_path()
    conn = sqlite3.connect(str(target), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a committed/rolled-back SQLite connection."""
    conn = connect_db(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
