"""Tests for dataset ingestion adapters and reachability-aware known vulnerability scanning."""

from __future__ import annotations

import json
from pathlib import Path

from app.detection.dataset_store import get_dataset_stats, import_dataset, search_advisories
from app.detection.known_vuln_scanner import scan_known_vulnerabilities
from app.schemas.dataset import DatasetMappingConfig
from app.schemas.program_model import ProgramModel
from app.schemas.submission import SubmittedFile
from app.understanding.architecture import extract_architecture
from app.understanding.dependency_mapper import map_dependencies
from app.understanding.flow_analyzer import analyze_data_flows
from app.understanding.parser import parse_submitted_files


def test_osv_dataset_import_and_reachability_prioritization(temp_db: Path) -> None:
    osv_payload = [
        {
            "id": "CVE-2020-14343",
            "summary": "PyYAML arbitrary code execution via yaml.load",
            "database_specific": {"severity": "critical", "cwe_ids": ["CWE-502"]},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "PyYAML"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
                    "ecosystem_specific": {"vulnerable_symbols": ["yaml.load"]},
                }
            ],
        },
        {
            "id": "CVE-2020-28493",
            "summary": "Jinja2 ReDoS in urlize",
            "database_specific": {"severity": "high", "cwe_ids": ["CWE-1333"]},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "Jinja2"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.11.3"}]}],
                }
            ],
        },
    ]

    imported = import_dataset(
        name="test-osv",
        fmt="osv_json",
        raw_bytes=json.dumps(osv_payload).encode("utf-8"),
        db_path=temp_db,
    )
    assert imported.record_count == 2
    stats = get_dataset_stats(db_path=temp_db)
    assert stats.total_advisories == 2
    assert stats.ecosystems["PyPI"] == 2

    files = [
        SubmittedFile(
            path="app.py",
            content=(
                "from fastapi import FastAPI\n"
                "import yaml\n\n"
                "app = FastAPI()\n\n"
                "@app.post('/cfg')\n"
                "def load_cfg(raw: str):\n"
                "    return yaml.load(raw, Loader=yaml.Loader)\n"
            ),
        ),
        SubmittedFile(path="requirements.txt", content="pyyaml==5.3.1\njinja2==2.11.2\n"),
    ]
    artifacts, _ = parse_submitted_files(files)
    parsed_map = {a.meta.path: a.meta for a in artifacts}
    arch = extract_architecture(artifacts)
    call_graph, call_edges, flows = analyze_data_flows(arch)
    deps = map_dependencies(artifacts, arch, call_graph)
    model = ProgramModel(
        languages=["python"],
        components=arch.components,
        entry_points=arch.entry_points,
        functions=arch.functions,
        call_edges=call_edges,
        sinks=arch.sinks,
        data_flows=flows,
        dependencies=deps,
    )

    findings = scan_known_vulnerabilities(model, parsed_map, include_declared_only=True, db_path=temp_db)
    by_cve = {f.cve_id: f for f in findings}
    assert by_cve["CVE-2020-14343"].reachability_status == "reachable"
    assert by_cve["CVE-2020-14343"].severity == "critical"
    assert by_cve["CVE-2020-28493"].reachability_status == "declared_only"
    assert by_cve["CVE-2020-28493"].severity == "low"

    filtered = scan_known_vulnerabilities(model, parsed_map, include_declared_only=False, db_path=temp_db)
    assert [f.cve_id for f in filtered] == ["CVE-2020-14343"]


def test_csv_custom_mapping_import(temp_db: Path) -> None:
    csv_data = (
        "cve,eco,pkg,range,patched,sev,desc\n"
        "CVE-2021-23337,npm,lodash,<4.17.21,4.17.21,high,Command injection in template\n"
    ).encode("utf-8")
    mapping = DatasetMappingConfig(
        field_map={
            "external_id": "cve",
            "ecosystem": "eco",
            "package_name": "pkg",
            "affected_ranges": "range",
            "fixed_versions": "patched",
            "severity": "sev",
            "summary": "desc",
        }
    )
    res = import_dataset(name="csv-feed", fmt="csv", raw_bytes=csv_data, mapping=mapping, db_path=temp_db)
    assert res.record_count == 1
    found = search_advisories(ecosystem="npm", package_name="lodash", db_path=temp_db)
    assert len(found) == 1
    assert found[0]["external_id"] == "CVE-2021-23337"
