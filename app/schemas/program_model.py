"""Intermediate representation (ProgramModel) produced by the Understanding Engine."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

LanguageName = Literal["python", "javascript", "typescript"]
SinkKind = Literal[
    "sql",
    "command",
    "http_request",
    "filesystem",
    "deserialization",
    "template",
    "code_exec",
]


class ParsedFile(BaseModel):
    """Normalized metadata and source lines for a parsed code file."""

    path: str
    language: LanguageName | Literal["manifest", "unknown"]
    content: str
    line_count: int
    byte_size: int
    sha256_hash: str
    parse_errors: int = 0


class EntryPoint(BaseModel):
    """Externally or programmatically reachable execution entry point."""

    name: str
    kind: Literal["http_route", "cli", "worker", "exported_fn"]
    file_path: str
    line: int
    method: str | None = None
    route: str | None = None
    auth_decorators: list[str] = Field(default_factory=list)
    parameters: list[str] = Field(default_factory=list)


class FunctionNode(BaseModel):
    """Symbol representation of a discovered function or method."""

    qualname: str
    name: str
    file_path: str
    line_start: int
    line_end: int
    parameters: list[str] = Field(default_factory=list)
    is_async: bool = False
    is_exported: bool = False


class CallEdge(BaseModel):
    """Directed edge in the application's call graph."""

    caller: str
    callee: str
    file_path: str
    line: int


class SinkOccurrence(BaseModel):
    """Sensitive operation discovered inside the codebase."""

    sink_kind: SinkKind
    sink_expr: str
    file_path: str
    line: int
    enclosing_function: str | None = None
    argument_exprs: list[str] = Field(default_factory=list)


class DataFlowPath(BaseModel):
    """Source-to-sink taint/data-flow trace."""

    source_expr: str
    source_kind: str
    source_line: int
    sink_expr: str
    sink_kind: SinkKind
    sink_line: int
    file_path: str
    call_chain: list[str] = Field(default_factory=list)
    sanitizers_seen: list[str] = Field(default_factory=list)
    tainted_var: str = ""
    confidence: float = 0.9


class DependencyUsage(BaseModel):
    """Third-party package usage with call-site reachability metadata."""

    ecosystem: Literal["PyPI", "npm"]
    package_name: str
    raw_name: str
    version_spec: str | None = None
    imported_symbols: list[str] = Field(default_factory=list)
    imported_in_files: list[str] = Field(default_factory=list)
    call_sites: list[str] = Field(default_factory=list)
    reachable_from_entrypoints: list[str] = Field(default_factory=list)


class ProgramModel(BaseModel):
    """Unified static model of a submitted application."""

    languages: list[str] = Field(default_factory=list)
    components: list[str] = Field(default_factory=list)
    entry_points: list[EntryPoint] = Field(default_factory=list)
    functions: list[FunctionNode] = Field(default_factory=list)
    call_edges: list[CallEdge] = Field(default_factory=list)
    sinks: list[SinkOccurrence] = Field(default_factory=list)
    data_flows: list[DataFlowPath] = Field(default_factory=list)
    dependencies: list[DependencyUsage] = Field(default_factory=list)
    parse_warnings: list[str] = Field(default_factory=list)
