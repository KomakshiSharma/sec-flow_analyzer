"""Safe Tree-sitter CST parser for Python, JavaScript, and TypeScript."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import PurePosixPath

import tree_sitter_javascript as tsjs
import tree_sitter_python as tspython
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser, Tree

from app.config import get_settings
from app.schemas.program_model import LanguageName, ParsedFile
from app.schemas.submission import SubmittedFile

MANIFEST_FILENAMES = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
}

EXTENSION_MAP: dict[str, LanguageName] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

_LANGUAGES: dict[str, Language] = {
    "python": Language(tspython.language()),
    "javascript": Language(tsjs.language()),
    "typescript": Language(tsts.language_typescript()),
    "tsx": Language(tsts.language_tsx()),
}


@dataclass
class ParsedArtifact:
    """In-memory CST and metadata for a single submitted file."""

    meta: ParsedFile
    tree: Tree | None
    source_bytes: bytes


def detect_file_kind(path: str, content: str) -> LanguageName | str:
    """Determine language or manifest classification from path and fallback content hints."""
    basename = PurePosixPath(path).name.lower()
    if basename in MANIFEST_FILENAMES:
        return "manifest"
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in EXTENSION_MAP:
        return EXTENSION_MAP[suffix]
    if "def " in content or "import " in content or "from " in content:
        return "python"
    if "function " in content or "const " in content or "require(" in content:
        return "javascript"
    return "unknown"


def _count_errors_and_depth(root: Node, max_depth: int) -> tuple[int, bool]:
    """Iteratively count syntax ERROR nodes and verify CST depth stays bounded."""
    errors = 0
    depth_exceeded = False
    stack: list[tuple[Node, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            depth_exceeded = True
            continue
        if node.type == "ERROR" or node.is_missing:
            errors += 1
        for child in reversed(node.children):
            stack.append((child, depth + 1))
    return errors, depth_exceeded


def parse_submitted_files(
    files: list[SubmittedFile],
) -> tuple[list[ParsedArtifact], list[str]]:
    """Parse submitted files statically into Tree-sitter CSTs without execution."""
    settings = get_settings()
    artifacts: list[ParsedArtifact] = []
    warnings: list[str] = []

    for submitted in files:
        raw_bytes = submitted.content.encode("utf-8", errors="replace")
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        line_count = submitted.content.count("\n") + (1 if submitted.content else 0)
        kind = detect_file_kind(submitted.path, submitted.content)

        if kind not in {"python", "javascript", "typescript"}:
            meta = ParsedFile(
                path=submitted.path,
                language="manifest" if kind == "manifest" else "unknown",
                content=submitted.content,
                line_count=line_count,
                byte_size=len(raw_bytes),
                sha256_hash=sha256,
            )
            artifacts.append(ParsedArtifact(meta=meta, tree=None, source_bytes=raw_bytes))
            continue

        grammar_key = "tsx" if submitted.path.lower().endswith(".tsx") else kind
        parser = Parser(_LANGUAGES[grammar_key])
        tree = parser.parse(raw_bytes)
        parse_errors, depth_exceeded = _count_errors_and_depth(
            tree.root_node, settings.max_ast_depth
        )
        if depth_exceeded:
            warnings.append(
                f"{submitted.path}: AST depth exceeded {settings.max_ast_depth}; partial analysis applied."
            )
        if parse_errors > 0:
            warnings.append(
                f"{submitted.path}: {parse_errors} syntax error node(s) detected; partial recovery used."
            )

        meta = ParsedFile(
            path=submitted.path,
            language=kind,  # type: ignore[arg-type]
            content=submitted.content,
            line_count=line_count,
            byte_size=len(raw_bytes),
            sha256_hash=sha256,
            parse_errors=parse_errors,
        )
        artifacts.append(ParsedArtifact(meta=meta, tree=tree, source_bytes=raw_bytes))

    return artifacts, warnings
