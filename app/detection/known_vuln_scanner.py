"""Reachability-aware known vulnerability scanner backed by imported dataset advisories."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from app.detection.dataset_store import lookup_advisories
from app.schemas.findings import ReachabilityStatus, Severity, VulnerabilityFinding
from app.schemas.program_model import DependencyUsage, ParsedFile, ProgramModel

_PINNED_VERSION_RE = re.compile(r"([0-9]+(?:\.[0-9]+){0,3}(?:[a-zA-Z0-9._\-]*)?)")


def _extract_concrete_version(version_spec: str | None) -> str | None:
    """Extract representative version from ==1.2.3, ^1.2.3, ~1.2.3, or >=1.2.3."""
    if not version_spec:
        return None
    cleaned = version_spec.strip()
    if cleaned.startswith(("==", "^", "~=", "~", ">=", "<=")):
        match = _PINNED_VERSION_RE.search(cleaned)
        return match.group(1) if match else None
    match = _PINNED_VERSION_RE.match(cleaned)
    return match.group(1) if match else None


def _version_matches_range(version_str: str, range_item: dict[str, Any] | str) -> bool:
    """Check if concrete version falls inside an OSV range dict or PEP 440/semver specifier."""
    try:
        parsed_ver = Version(version_str)
    except InvalidVersion:
        return False

    if isinstance(range_item, dict):
        intro_raw = str(range_item.get("introduced") or "0")
        fixed_raw = range_item.get("fixed")
        try:
            intro_ver = Version("0") if intro_raw == "0" else Version(intro_raw)
        except InvalidVersion:
            intro_ver = Version("0")
        if parsed_ver < intro_ver:
            return False
        if fixed_raw:
            try:
                fixed_ver = Version(str(fixed_raw))
                return parsed_ver < fixed_ver
            except InvalidVersion:
                return True
        return True

    spec_str = str(range_item).strip()
    if not spec_str:
        return False
    try:
        spec = SpecifierSet(spec_str)
        return parsed_ver in spec
    except InvalidSpecifier:
        return version_str == spec_str


def _is_version_affected(version_spec: str | None, affected_ranges: list[Any]) -> tuple[bool, float]:
    """Return (affected, confidence) for a dependency version against advisory ranges."""
    if not affected_ranges:
        return True, 0.6
    concrete = _extract_concrete_version(version_spec)
    if concrete is None:
        return (version_spec is None), 0.55
    for rng in affected_ranges:
        if _version_matches_range(concrete, rng):
            return True, 0.95
    return False, 0.0


def _downgrade_severity(severity: Severity) -> Severity:
    order: dict[Severity, Severity] = {
        "critical": "medium",
        "high": "low",
        "medium": "low",
        "low": "info",
        "info": "info",
    }
    return order[severity]


def _find_manifest_line(
    parsed_files: dict[str, ParsedFile], package_name: str, raw_name: str
) -> tuple[str, int, str]:
    for path, pf in parsed_files.items():
        if pf.language != "manifest":
            continue
        for idx, line in enumerate(pf.content.splitlines(), start=1):
            lower = line.lower()
            if package_name in lower or raw_name.lower() in lower:
                return path, idx, line.strip()
    return "manifest", 1, raw_name


def scan_known_vulnerabilities(
    model: ProgramModel,
    parsed_files: dict[str, ParsedFile],
    include_declared_only: bool = True,
    db_path: Path | None = None,
) -> list[VulnerabilityFinding]:
    """Match ProgramModel dependencies against dataset advisories and enrich with reachability."""
    findings: list[VulnerabilityFinding] = []

    for dep in model.dependencies:
        advisories = lookup_advisories(dep.ecosystem, dep.package_name, db_path=db_path)
        for adv in advisories:
            affected_ranges = json.loads(adv["affected_ranges_json"])
            is_affected, ver_conf = _is_version_affected(dep.version_spec, affected_ranges)
            if not is_affected:
                continue

            vuln_symbols: list[str] = json.loads(adv["vulnerable_symbols_json"])
            fixed_versions: list[str] = json.loads(adv["fixed_versions_json"])
            cwe_ids: list[str] = json.loads(adv["cwe_ids_json"])
            base_severity: Severity = adv["severity"]

            # Evaluate ReachabilityStatus
            symbol_hit = False
            if vuln_symbols:
                full_syms = {s.lower() for s in vuln_symbols}
                leaf_syms = {s.split(".")[-1].lower() for s in vuln_symbols}
                for site in dep.call_sites:
                    site_expr = site.split("::")[-1].lower()
                    site_leaf = site_expr.split(".")[-1]
                    if site_expr in full_syms or site_leaf in leaf_syms:
                        symbol_hit = True
                        break
                if not symbol_hit:
                    for imp_sym in dep.imported_symbols:
                        imp_lower = imp_sym.lower()
                        if imp_lower in full_syms or imp_lower.split(".")[-1] in leaf_syms:
                            symbol_hit = True
                            break

            reachability: ReachabilityStatus
            exec_path: list[str] = []
            if dep.reachable_from_entrypoints and (symbol_hit or not vuln_symbols):
                reachability = "reachable"
                effective_severity = base_severity
                confidence = min(1.0, ver_conf + 0.05)
                exec_path = [
                    f"EntryPoint: {ep}" for ep in dep.reachable_from_entrypoints[:3]
                ] + [f"CallSite: {cs}" for cs in dep.call_sites[:3]]
            elif dep.imported_in_files:
                reachability = "imported"
                effective_severity = base_severity
                confidence = max(0.5, ver_conf - 0.1)
                exec_path = [f"Imported in: {f}" for f in dep.imported_in_files[:3]]
            else:
                if not include_declared_only:
                    continue
                reachability = "declared_only"
                effective_severity = _downgrade_severity(base_severity)
                confidence = max(0.4, ver_conf - 0.25)
                exec_path = ["Declared in manifest only (no active call path found)"]

            if dep.call_sites and reachability == "reachable":
                first_site = dep.call_sites[0]
                file_path = first_site.split("::", 1)[0]
                pf = parsed_files.get(file_path)
                line_num = 1
                code_line = first_site
                if pf:
                    tok = first_site.split("::")[-1]
                    for idx, line in enumerate(pf.content.splitlines(), start=1):
                        if tok in line:
                            line_num = idx
                            code_line = line.strip()
                            break
            else:
                file_path, line_num, code_line = _find_manifest_line(
                    parsed_files, dep.package_name, dep.raw_name
                )

            fixed_hint = f"Upgrade {dep.raw_name} to {', '.join(fixed_versions)}." if fixed_versions else (
                f"Review vendor advisory for {dep.raw_name} and restrict untrusted input."
            )
            reach_desc = (
                "Actively reachable from application entry point(s)."
                if reachability == "reachable"
                else (
                    "Package is imported in application source code."
                    if reachability == "imported"
                    else "Declared in manifest only; no reachable call path detected."
                )
            )

            findings.append(
                VulnerabilityFinding(
                    id=f"fnd_{adv['id']}_{dep.package_name}",
                    advisory_id=adv["id"],
                    source_engine="known_dataset",
                    title=f"{adv['external_id']}: Vulnerable dependency '{dep.raw_name}' ({reachability})",
                    cwe_id=cwe_ids[0] if cwe_ids else "CWE-1395",
                    cve_id=adv["external_id"],
                    severity=effective_severity,
                    confidence=round(confidence, 2),
                    reachability_status=reachability,
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    affected_code=code_line,
                    execution_path=exec_path,
                    explanation=f"{adv['summary']} | Reachability: {reach_desc}",
                    suggested_fix_code=fixed_versions[0] if fixed_versions else None,
                    suggested_diff=fixed_hint,
                )
            )

    return findings
