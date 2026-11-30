"""SQLite-backed vulnerability dataset store with format-agnostic import adapters."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from pathlib import Path
from typing import Any

from app.db.repository import utc_now_iso
from app.db.session import db_session
from app.schemas.dataset import (
    DatasetFormat,
    DatasetImportResponse,
    DatasetMappingConfig,
    DatasetSourceInfo,
    DatasetStatsResponse,
    NormalizedAdvisory,
    Severity,
)
from app.understanding.dependency_mapper import normalize_package_name

_VALID_SEVERITIES: set[str] = {"critical", "high", "medium", "low", "info"}


def _normalize_severity(raw: Any) -> Severity:
    val = str(raw or "medium").strip().lower()
    if val in _VALID_SEVERITIES:
        return val  # type: ignore[return-value]
    if val in {"moderate"}:
        return "medium"
    return "medium"


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, list):
                    return [str(x).strip() for x in loaded if str(x).strip()]
            except json.JSONDecodeError:
                pass
        return [part.strip() for part in stripped.replace(";", ",").split(",") if part.strip()]
    return [str(val).strip()]


def _normalize_ecosystem(raw: Any) -> str:
    val = str(raw or "").strip().lower()
    if val in {"pypi", "python", "pip"}:
        return "PyPI"
    if val in {"npm", "node", "nodejs", "javascript", "typescript"}:
        return "npm"
    return str(raw or "PyPI").strip() or "PyPI"


def _parse_osv_record(raw: dict[str, Any]) -> list[NormalizedAdvisory]:
    """Normalize an OSV-format advisory into one NormalizedAdvisory per affected package."""
    ext_id = str(raw.get("id") or (raw.get("aliases") or ["UNKNOWN"])[0])
    summary = str(raw.get("summary") or raw.get("details") or "")[:1000]
    refs = [str(r.get("url")) for r in raw.get("references", []) if isinstance(r, dict) and r.get("url")]

    db_spec = raw.get("database_specific") or {}
    cwe_ids = _as_str_list(db_spec.get("cwe_ids"))
    sev = _normalize_severity(db_spec.get("severity") or raw.get("severity_label"))

    results: list[NormalizedAdvisory] = []
    for affected in raw.get("affected", []):
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        ecosystem = _normalize_ecosystem(pkg.get("ecosystem"))
        raw_pkg_name = str(pkg.get("name") or "")
        if not raw_pkg_name:
            continue
        pkg_name = normalize_package_name(raw_pkg_name, ecosystem)

        ranges_out: list[dict[str, Any] | str] = []
        fixed_versions: list[str] = []
        for rng in affected.get("ranges", []):
            if not isinstance(rng, dict):
                continue
            events = rng.get("events", [])
            introduced = None
            fixed = None
            for ev in events:
                if isinstance(ev, dict):
                    if "introduced" in ev:
                        introduced = str(ev["introduced"])
                    if "fixed" in ev:
                        fixed = str(ev["fixed"])
                        fixed_versions.append(fixed)
            if introduced is not None or fixed is not None:
                ranges_out.append({"introduced": introduced or "0", "fixed": fixed})

        if not ranges_out and affected.get("versions"):
            for ver in affected["versions"]:
                ranges_out.append(f"=={ver}")

        eco_spec = affected.get("ecosystem_specific") or {}
        vuln_syms = _as_str_list(
            eco_spec.get("vulnerable_symbols")
            or eco_spec.get("functions")
            or affected.get("vulnerable_symbols")
        )

        results.append(
            NormalizedAdvisory(
                external_id=ext_id,
                ecosystem=ecosystem,
                package_name=pkg_name,
                affected_ranges=ranges_out,
                fixed_versions=fixed_versions,
                vulnerable_symbols=vuln_syms,
                cwe_ids=cwe_ids,
                severity=sev,
                summary=summary,
                references=refs,
                raw_record=raw,
            )
        )
    return results


def _parse_mapped_record(
    raw: dict[str, Any], mapping: DatasetMappingConfig
) -> NormalizedAdvisory | None:
    """Normalize a custom JSON/JSONL/CSV record using declarative field_map + defaults."""
    fmap = mapping.field_map
    defaults = mapping.defaults

    def pick(canonical: str, *fallbacks: str) -> Any:
        mapped_key = fmap.get(canonical)
        if mapped_key and mapped_key in raw and raw[mapped_key] not in (None, ""):
            return raw[mapped_key]
        for key in (canonical, *fallbacks):
            if key in raw and raw[key] not in (None, ""):
                return raw[key]
        return defaults.get(canonical)

    raw_pkg = pick("package_name", "package", "pkg", "component")
    if not raw_pkg:
        return None
    ecosystem = _normalize_ecosystem(pick("ecosystem", "eco", "registry") or "PyPI")
    pkg_name = normalize_package_name(str(raw_pkg), ecosystem)
    ext_id = str(pick("external_id", "cve_id", "cve", "id", "advisory_id") or f"CUSTOM-{pkg_name}")
    raw_ranges = pick("affected_ranges", "vulnerable_versions", "version_range", "versions")
    if isinstance(raw_ranges, list):
        affected_ranges: list[dict[str, Any] | str] = raw_ranges
    elif raw_ranges:
        affected_ranges = [part.strip() for part in str(raw_ranges).split(",") if part.strip()]
    else:
        affected_ranges = []

    raw_cvss = pick("cvss_score", "cvss")
    cvss_score: float | None = None
    if raw_cvss not in (None, ""):
        try:
            cvss_score = float(raw_cvss)
        except (TypeError, ValueError):
            cvss_score = None

    return NormalizedAdvisory(
        external_id=ext_id,
        ecosystem=ecosystem,
        package_name=pkg_name,
        affected_ranges=affected_ranges,
        fixed_versions=_as_str_list(pick("fixed_versions", "fixed_version", "patched_version")),
        vulnerable_symbols=_as_str_list(
            pick("vulnerable_symbols", "affected_functions", "symbols")
        ),
        cwe_ids=_as_str_list(pick("cwe_ids", "cwe")),
        severity=_normalize_severity(pick("severity", "sev")),
        cvss_score=cvss_score,
        summary=str(pick("summary", "description", "title") or "")[:1000],
        references=_as_str_list(pick("references", "url")),
        raw_record=raw,
    )


def parse_dataset_payload(
    raw_bytes: bytes,
    fmt: DatasetFormat,
    mapping: DatasetMappingConfig | None = None,
) -> list[NormalizedAdvisory]:
    """Parse raw JSON, JSONL, CSV, OSV, or NVD bytes into normalized advisories."""
    cfg = mapping or DatasetMappingConfig()
    text = raw_bytes.decode("utf-8", errors="replace")
    records: list[dict[str, Any]] = []

    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        records = [dict(row) for row in reader]
    elif fmt == "jsonl":
        for line in text.splitlines():
            stripped = line.strip()
            if stripped:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    records.append(obj)
    else:
        loaded = json.loads(text)
        if isinstance(loaded, list):
            records = [item for item in loaded if isinstance(item, dict)]
        elif isinstance(loaded, dict):
            if "advisories" in loaded and isinstance(loaded["advisories"], list):
                records = [item for item in loaded["advisories"] if isinstance(item, dict)]
            elif "vulnerabilities" in loaded and isinstance(loaded["vulnerabilities"], list):
                records = [item for item in loaded["vulnerabilities"] if isinstance(item, dict)]
            else:
                records = [loaded]

    normalized: list[NormalizedAdvisory] = []
    for rec in records:
        if fmt == "osv_json" or ("affected" in rec and isinstance(rec.get("affected"), list)):
            normalized.extend(_parse_osv_record(rec))
        else:
            parsed = _parse_mapped_record(rec, cfg)
            if parsed is not None:
                normalized.append(parsed)
    return normalized


def import_dataset(
    name: str,
    fmt: DatasetFormat,
    raw_bytes: bytes,
    mapping: DatasetMappingConfig | None = None,
    db_path: Path | None = None,
) -> DatasetImportResponse:
    """Normalize and persist a vulnerability dataset into SQLite."""
    advisories = parse_dataset_payload(raw_bytes, fmt, mapping)
    checksum = hashlib.sha256(raw_bytes).hexdigest()
    source_id = f"src_{uuid.uuid4().hex[:16]}"
    now = utc_now_iso()

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO dataset_sources (id, name, format, checksum_sha256, record_count, imported_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (source_id, name, fmt, checksum, len(advisories), now),
        )
        for adv in advisories:
            conn.execute(
                """
                INSERT INTO vulnerability_advisories (
                    id, source_id, external_id, ecosystem, package_name,
                    affected_ranges_json, fixed_versions_json, vulnerable_symbols_json,
                    cwe_ids_json, severity, cvss_score, summary, references_json,
                    raw_record_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"adv_{uuid.uuid4().hex[:16]}",
                    source_id,
                    adv.external_id,
                    adv.ecosystem,
                    adv.package_name,
                    json.dumps(adv.affected_ranges),
                    json.dumps(adv.fixed_versions),
                    json.dumps(adv.vulnerable_symbols),
                    json.dumps(adv.cwe_ids),
                    adv.severity,
                    adv.cvss_score,
                    adv.summary,
                    json.dumps(adv.references),
                    json.dumps(adv.raw_record) if adv.raw_record else None,
                    now,
                ),
            )

    return DatasetImportResponse(
        source_id=source_id,
        name=name,
        format=fmt,
        record_count=len(advisories),
        checksum_sha256=checksum,
    )


def lookup_advisories(
    ecosystem: str,
    package_name: str,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query indexed advisories for a normalized (ecosystem, package_name)."""
    norm_pkg = normalize_package_name(package_name, ecosystem)
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM vulnerability_advisories
            WHERE ecosystem = ? AND package_name = ?
            """,
            (ecosystem, norm_pkg),
        ).fetchall()
    return [dict(row) for row in rows]


def get_dataset_stats(db_path: Path | None = None) -> DatasetStatsResponse:
    """Return counts of imported dataset sources and advisories by ecosystem."""
    with db_session(db_path) as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM vulnerability_advisories").fetchone()
        eco_rows = conn.execute(
            "SELECT ecosystem, COUNT(*) AS cnt FROM vulnerability_advisories GROUP BY ecosystem"
        ).fetchall()
        src_rows = conn.execute(
            "SELECT * FROM dataset_sources ORDER BY imported_at DESC"
        ).fetchall()

    return DatasetStatsResponse(
        total_advisories=int(total_row["cnt"]) if total_row else 0,
        ecosystems={str(r["ecosystem"]): int(r["cnt"]) for r in eco_rows},
        sources=[
            DatasetSourceInfo(
                id=r["id"],
                name=r["name"],
                format=r["format"],
                checksum_sha256=r["checksum_sha256"],
                record_count=r["record_count"],
                imported_at=r["imported_at"],
            )
            for r in src_rows
        ],
    )


def search_advisories(
    ecosystem: str | None = None,
    package_name: str | None = None,
    external_id: str | None = None,
    limit: int = 50,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Search stored advisories with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if ecosystem:
        clauses.append("ecosystem = ?")
        params.append(_normalize_ecosystem(ecosystem))
    if package_name:
        clauses.append("package_name LIKE ?")
        params.append(f"%{package_name.strip().lower()}%")
    if external_id:
        clauses.append("external_id LIKE ?")
        params.append(f"%{external_id.strip()}%")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(min(max(limit, 1), 200))
    query = f"SELECT * FROM vulnerability_advisories {where_sql} ORDER BY updated_at DESC LIMIT ?"  # noqa: S608
    with db_session(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def delete_dataset_source(source_id: str, db_path: Path | None = None) -> bool:
    """Delete a dataset source and cascade-remove its advisories."""
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM dataset_sources WHERE id = ?", (source_id,))
        return cur.rowcount > 0
