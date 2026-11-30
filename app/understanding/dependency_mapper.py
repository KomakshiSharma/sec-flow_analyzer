"""Parse dependency manifests and map imported packages to call-graph reachability."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath

import networkx as nx

from app.schemas.program_model import DependencyUsage, EntryPoint
from app.understanding.architecture import ArchitectureResult, node_text
from app.understanding.parser import ParsedArtifact

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$")


def normalize_package_name(name: str, ecosystem: str) -> str:
    """Normalize PyPI (PEP 503) or npm package names consistently."""
    cleaned = name.strip().lower()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def _parse_requirements_txt(content: str) -> list[tuple[str, str, str | None]]:
    results: list[tuple[str, str, str | None]] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        raw_name = match.group(1).split("[", 1)[0]
        spec = match.group(2).strip() or None
        results.append((raw_name, normalize_package_name(raw_name, "PyPI"), spec))
    return results


def _parse_pyproject_toml(content: str) -> list[tuple[str, str, str | None]]:
    results: list[tuple[str, str, str | None]] = []
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return results
    deps = data.get("project", {}).get("dependencies", [])
    if isinstance(deps, list):
        for item in deps:
            if not isinstance(item, str):
                continue
            match = _REQ_LINE_RE.match(item.strip())
            if match:
                raw_name = match.group(1).split("[", 1)[0]
                spec = match.group(2).strip() or None
                results.append((raw_name, normalize_package_name(raw_name, "PyPI"), spec))
    return results


def _parse_package_json(content: str) -> list[tuple[str, str, str | None]]:
    results: list[tuple[str, str, str | None]] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return results
    for section in ("dependencies", "devDependencies"):
        block = data.get(section, {})
        if isinstance(block, dict):
            for pkg, ver in block.items():
                results.append(
                    (str(pkg), normalize_package_name(str(pkg), "npm"), str(ver) if ver else None)
                )
    return results


_PY_IMPORT_TO_PKG = {
    "yaml": "pyyaml",
    "pil": "pillow",
    "cv2": "opencv-python",
    "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4",
    "jose": "python-jose",
    "jwt": "pyjwt",
}


def map_dependencies(
    artifacts: list[ParsedArtifact],
    arch: ArchitectureResult,
    call_graph: nx.DiGraph,
) -> list[DependencyUsage]:
    """Merge manifest declarations with actual imports, call sites, and reachability."""
    deps_map: dict[tuple[str, str], DependencyUsage] = {}

    for artifact in artifacts:
        if artifact.meta.language != "manifest":
            continue
        name = PurePosixPath(artifact.meta.path).name.lower()
        if name == "requirements.txt":
            for raw_name, norm, spec in _parse_requirements_txt(artifact.meta.content):
                deps_map.setdefault(
                    ("PyPI", norm),
                    DependencyUsage(
                        ecosystem="PyPI",
                        package_name=norm,
                        raw_name=raw_name,
                        version_spec=spec,
                    ),
                )
        elif name == "pyproject.toml":
            for raw_name, norm, spec in _parse_pyproject_toml(artifact.meta.content):
                deps_map.setdefault(
                    ("PyPI", norm),
                    DependencyUsage(
                        ecosystem="PyPI",
                        package_name=norm,
                        raw_name=raw_name,
                        version_spec=spec,
                    ),
                )
        elif name == "package.json":
            for raw_name, norm, spec in _parse_package_json(artifact.meta.content):
                deps_map.setdefault(
                    ("npm", norm),
                    DependencyUsage(
                        ecosystem="npm",
                        package_name=norm,
                        raw_name=raw_name,
                        version_spec=spec,
                    ),
                )

    artifact_langs = {a.meta.path: a.meta.language for a in artifacts}
    local_module_stems = {PurePosixPath(a.meta.path).stem.lower() for a in artifacts}

    for imp in arch.imports:
        lang = artifact_langs.get(imp.file_path, "python")
        if imp.module.startswith("."):
            continue
        top_mod = imp.module.split(".")[0]
        if top_mod.lower() in local_module_stems:
            continue

        ecosystem: str = "PyPI" if lang == "python" else "npm"
        if ecosystem == "npm" and imp.module.startswith("@"):
            parts = imp.module.split("/")
            pkg_raw = "/".join(parts[:2]) if len(parts) >= 2 else imp.module
        else:
            pkg_raw = _PY_IMPORT_TO_PKG.get(top_mod.lower(), top_mod) if ecosystem == "PyPI" else top_mod

        norm = normalize_package_name(pkg_raw, ecosystem)
        key = (ecosystem, norm)
        if key not in deps_map:
            deps_map[key] = DependencyUsage(
                ecosystem=ecosystem,  # type: ignore[arg-type]
                package_name=norm,
                raw_name=pkg_raw,
                version_spec=None,
            )
        dep = deps_map[key]
        if imp.file_path not in dep.imported_in_files:
            dep.imported_in_files.append(imp.file_path)
        for sym in imp.symbols:
            if sym not in dep.imported_symbols:
                dep.imported_symbols.append(sym)
        for alias, target in imp.alias_map.items():
            if target not in dep.imported_symbols:
                dep.imported_symbols.append(target)
            if alias not in dep.imported_symbols:
                dep.imported_symbols.append(alias)

    # Map call sites and entry-point reachability via call graph
    ep_names: list[EntryPoint] = arch.entry_points
    for dep in deps_map.values():
        candidate_tokens = {dep.package_name, dep.raw_name, *dep.imported_symbols}
        candidate_tokens = {
            tok.split(".")[-1] for tok in candidate_tokens if tok and len(tok) > 1
        }
        for qualname, (artifact, fn_node) in arch.function_nodes_by_qualname.items():
            if artifact.meta.path not in dep.imported_in_files:
                continue
            fn_txt = node_text(fn_node, artifact.source_bytes)
            for tok in candidate_tokens:
                matched_exprs = re.findall(
                    rf"\b({re.escape(tok)}(?:\.[A-Za-z_]\w*)*)\s*\(", fn_txt
                )
                if not matched_exprs and re.search(rf"\b{re.escape(tok)}\.", fn_txt):
                    matched_exprs = [tok]
                for expr in matched_exprs:
                    site = f"{qualname}::{expr}"
                    if site not in dep.call_sites:
                        dep.call_sites.append(site)
                    for ep in ep_names:
                        if ep.name == qualname or (
                            ep.name in call_graph
                            and qualname in call_graph
                            and nx.has_path(call_graph, ep.name, qualname)
                        ):
                            if ep.name not in dep.reachable_from_entrypoints:
                                dep.reachable_from_entrypoints.append(ep.name)

    return list(deps_map.values())
