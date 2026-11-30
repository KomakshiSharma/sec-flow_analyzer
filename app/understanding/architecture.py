"""Extract application architecture: functions, entry points, auth guards, imports, and sinks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from app.schemas.program_model import (
    EntryPoint,
    FunctionNode,
    SinkKind,
    SinkOccurrence,
)
from app.understanding.parser import ParsedArtifact
from app.understanding.profiles import get_profile

_ROUTE_DECORATOR_RE = re.compile(
    r"""@\s*[A-Za-z_][\w.]*\.(get|post|put|patch|delete|route)\(\s*['"]([^'"]*)['"]""",
    re.IGNORECASE,
)
_JS_ROUTE_RE = re.compile(
    r"""^[A-Za-z_][\w.]*\.(get|post|put|patch|delete|all)$""",
    re.IGNORECASE,
)


@dataclass
class RawImport:
    """Normalized import statement extracted from a parsed file."""

    file_path: str
    module: str
    symbols: list[str] = field(default_factory=list)
    alias_map: dict[str, str] = field(default_factory=dict)
    line: int = 1


@dataclass
class ArchitectureResult:
    """Extracted structural components across all submitted files."""

    components: list[str]
    entry_points: list[EntryPoint]
    functions: list[FunctionNode]
    sinks: list[SinkOccurrence]
    imports: list[RawImport]
    function_nodes_by_qualname: dict[str, tuple[ParsedArtifact, Node]]


def node_text(node: Node, source_bytes: bytes) -> str:
    """Decode UTF-8 slice for a Tree-sitter CST node."""
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_python_params(params_node: Node | None, source_bytes: bytes) -> list[str]:
    if params_node is None:
        return []
    params: list[str] = []
    for child in params_node.children:
        if child.type == "identifier":
            params.append(node_text(child, source_bytes))
        elif child.type in {"default_parameter", "typed_parameter", "typed_default_parameter"}:
            name_node = child.child_by_field_name("name") or (
                child.children[0] if child.children and child.children[0].type == "identifier" else None
            )
            if name_node is not None:
                params.append(node_text(name_node, source_bytes))
    return [p for p in params if p not in {"self", "cls"}]


def _extract_js_params(params_node: Node | None, source_bytes: bytes) -> list[str]:
    if params_node is None:
        return []
    params: list[str] = []
    for child in params_node.children:
        if child.type == "identifier":
            params.append(node_text(child, source_bytes))
        elif child.type in {"required_parameter", "optional_parameter"}:
            pattern = child.child_by_field_name("pattern") or (
                child.children[0] if child.children else None
            )
            if pattern is not None and pattern.type == "identifier":
                params.append(node_text(pattern, source_bytes))
    return params


def _match_sink_kind(callee_text: str, language: str) -> SinkKind | None:
    profile = get_profile(language)
    for sink_kind, patterns in profile.sink_patterns.items():
        for pat in patterns:
            clean = pat.rstrip("(")
            if clean.startswith("."):
                if callee_text.endswith(clean):
                    return sink_kind
            elif callee_text == clean or callee_text.endswith(f".{clean}"):
                return sink_kind
            elif "." in clean and clean in callee_text:
                return sink_kind
    return None


def _collect_enclosing_function(
    node: Node,
    file_path: str,
    source_bytes: bytes,
    language: str,
) -> str | None:
    cur = node.parent
    while cur is not None:
        if language == "python" and cur.type == "function_definition":
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                return f"{file_path}::{node_text(name_node, source_bytes)}"
        elif language != "python":
            if cur.type in {"function_declaration", "method_definition"}:
                name_node = cur.child_by_field_name("name")
                if name_node is not None:
                    return f"{file_path}::{node_text(name_node, source_bytes)}"
            if cur.type in {"arrow_function", "function_expression"} and cur.parent:
                if cur.parent.type == "variable_declarator":
                    var_name = cur.parent.child_by_field_name("name")
                    if var_name is not None:
                        return f"{file_path}::{node_text(var_name, source_bytes)}"
                if cur.parent.type == "arguments" and cur.parent.parent:
                    call_node = cur.parent.parent
                    if call_node.type == "call_expression":
                        return f"{file_path}::route_L{cur.start_point[0] + 1}"
        cur = cur.parent
    return None


def _extract_python_file(
    artifact: ParsedArtifact,
    entry_points: list[EntryPoint],
    functions: list[FunctionNode],
    sinks: list[SinkOccurrence],
    imports: list[RawImport],
    fn_map: dict[str, tuple[ParsedArtifact, Node]],
) -> None:
    assert artifact.tree is not None
    root = artifact.tree.root_node
    src = artifact.source_bytes
    file_path = artifact.meta.path
    profile = get_profile("python")

    stack: list[Node] = [root]
    while stack:
        node = stack.pop()

        if node.type == "import_statement":
            raw_txt = node_text(node, src).replace("import ", "", 1).strip()
            for part in raw_txt.split(","):
                item = part.strip()
                if not item:
                    continue
                if " as " in item:
                    mod, alias = [s.strip() for s in item.split(" as ", 1)]
                    imports.append(
                        RawImport(
                            file_path=file_path,
                            module=mod.split(".")[0],
                            symbols=[mod],
                            alias_map={alias: mod},
                            line=node.start_point[0] + 1,
                        )
                    )
                else:
                    imports.append(
                        RawImport(
                            file_path=file_path,
                            module=item.split(".")[0],
                            symbols=[item],
                            line=node.start_point[0] + 1,
                        )
                    )

        elif node.type == "import_from_statement":
            mod_node = node.child_by_field_name("module_name")
            mod_name = node_text(mod_node, src) if mod_node else ""
            raw_line = node_text(node, src)
            syms: list[str] = []
            aliases: dict[str, str] = {}
            if " import " in raw_line:
                rhs = raw_line.split(" import ", 1)[1].strip("() \n")
                for part in rhs.split(","):
                    item = part.strip()
                    if not item:
                        continue
                    if " as " in item:
                        sym, alias = [s.strip() for s in item.split(" as ", 1)]
                        syms.append(sym)
                        aliases[alias] = f"{mod_name}.{sym}"
                    else:
                        syms.append(item)
                        aliases[item] = f"{mod_name}.{item}"
            if mod_name:
                imports.append(
                    RawImport(
                        file_path=file_path,
                        module=mod_name,
                        symbols=syms,
                        alias_map=aliases,
                        line=node.start_point[0] + 1,
                    )
                )

        elif node.type == "function_definition":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_name = node_text(name_node, src)
                qualname = f"{file_path}::{fn_name}"
                params = _extract_python_params(node.child_by_field_name("parameters"), src)
                fn_text = node_text(node, src)
                is_async = fn_text.lstrip().startswith("async def ")
                functions.append(
                    FunctionNode(
                        qualname=qualname,
                        name=fn_name,
                        file_path=file_path,
                        line_start=node.start_point[0] + 1,
                        line_end=node.end_point[0] + 1,
                        parameters=params,
                        is_async=is_async,
                    )
                )
                fn_map[qualname] = (artifact, node)

                if node.parent and node.parent.type == "decorated_definition":
                    decorators = [
                        node_text(ch, src)
                        for ch in node.parent.children
                        if ch.type == "decorator"
                    ]
                    dec_joined = "\n".join(decorators)
                    route_match = _ROUTE_DECORATOR_RE.search(dec_joined)
                    if route_match:
                        method = route_match.group(1).upper()
                        route_path = route_match.group(2)
                        params_raw = (
                            node_text(node.child_by_field_name("parameters"), src)
                            if node.child_by_field_name("parameters")
                            else ""
                        )
                        auth_found = [
                            m
                            for m in profile.auth_markers
                            if m in dec_joined or m in params_raw
                        ]
                        entry_points.append(
                            EntryPoint(
                                name=qualname,
                                kind="http_route",
                                file_path=file_path,
                                line=node.start_point[0] + 1,
                                method=method,
                                route=route_path,
                                auth_decorators=auth_found,
                                parameters=params,
                            )
                        )

        elif node.type == "if_statement":
            cond = node.child_by_field_name("condition")
            if cond is not None and "__main__" in node_text(cond, src):
                entry_points.append(
                    EntryPoint(
                        name=f"{file_path}::__main__",
                        kind="cli",
                        file_path=file_path,
                        line=node.start_point[0] + 1,
                    )
                )

        elif node.type == "call":
            fn_node = node.child_by_field_name("function")
            if fn_node is not None:
                callee = node_text(fn_node, src)
                sink_kind = _match_sink_kind(callee, "python")
                if sink_kind is not None:
                    args_node = node.child_by_field_name("arguments")
                    arg_exprs = (
                        [
                            node_text(ch, src)
                            for ch in args_node.children
                            if ch.is_named
                        ]
                        if args_node
                        else []
                    )
                    enclosing = _collect_enclosing_function(node, file_path, src, "python")
                    sinks.append(
                        SinkOccurrence(
                            sink_kind=sink_kind,
                            sink_expr=callee,
                            file_path=file_path,
                            line=node.start_point[0] + 1,
                            enclosing_function=enclosing,
                            argument_exprs=arg_exprs,
                        )
                    )

        for child in reversed(node.children):
            stack.append(child)


def _extract_js_ts_file(
    artifact: ParsedArtifact,
    entry_points: list[EntryPoint],
    functions: list[FunctionNode],
    sinks: list[SinkOccurrence],
    imports: list[RawImport],
    fn_map: dict[str, tuple[ParsedArtifact, Node]],
) -> None:
    assert artifact.tree is not None
    root = artifact.tree.root_node
    src = artifact.source_bytes
    file_path = artifact.meta.path
    lang = artifact.meta.language
    profile = get_profile(lang)

    stack: list[Node] = [root]
    while stack:
        node = stack.pop()

        if node.type == "import_statement":
            raw_txt = node_text(node, src)
            source_node = node.child_by_field_name("source")
            mod_name = node_text(source_node, src).strip("'\"") if source_node else ""
            if mod_name:
                syms = re.findall(r"\b([A-Za-z_]\w*)\b", raw_txt.split(" from ")[0])
                syms = [s for s in syms if s not in {"import", "type", "as", "default"}]
                imports.append(
                    RawImport(
                        file_path=file_path,
                        module=mod_name,
                        symbols=syms,
                        line=node.start_point[0] + 1,
                    )
                )

        elif node.type in {"function_declaration", "method_definition"}:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_name = node_text(name_node, src)
                qualname = f"{file_path}::{fn_name}"
                params = _extract_js_params(node.child_by_field_name("parameters"), src)
                is_async = node_text(node, src).lstrip().startswith("async ")
                is_exported = bool(node.parent and node.parent.type == "export_statement")
                functions.append(
                    FunctionNode(
                        qualname=qualname,
                        name=fn_name,
                        file_path=file_path,
                        line_start=node.start_point[0] + 1,
                        line_end=node.end_point[0] + 1,
                        parameters=params,
                        is_async=is_async,
                        is_exported=is_exported,
                    )
                )
                fn_map[qualname] = (artifact, node)

        elif node.type == "variable_declarator":
            val_node = node.child_by_field_name("value")
            name_node = node.child_by_field_name("name")
            if (
                name_node is not None
                and val_node is not None
                and val_node.type in {"arrow_function", "function_expression"}
            ):
                fn_name = node_text(name_node, src)
                qualname = f"{file_path}::{fn_name}"
                params = _extract_js_params(val_node.child_by_field_name("parameters"), src)
                functions.append(
                    FunctionNode(
                        qualname=qualname,
                        name=fn_name,
                        file_path=file_path,
                        line_start=val_node.start_point[0] + 1,
                        line_end=val_node.end_point[0] + 1,
                        parameters=params,
                        is_async=node_text(val_node, src).lstrip().startswith("async "),
                    )
                )
                fn_map[qualname] = (artifact, val_node)

        elif node.type == "call_expression":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn_node is not None:
                callee = node_text(fn_node, src)
                if callee == "require" and args_node and args_node.named_child_count >= 1:
                    first_arg = args_node.named_children[0]
                    mod_name = node_text(first_arg, src).strip("'\"")
                    if mod_name:
                        imports.append(
                            RawImport(
                                file_path=file_path,
                                module=mod_name,
                                symbols=[mod_name],
                                line=node.start_point[0] + 1,
                            )
                        )

                route_match = _JS_ROUTE_RE.match(callee)
                if route_match and args_node and args_node.named_child_count >= 2:
                    method = route_match.group(1).upper()
                    route_arg = node_text(args_node.named_children[0], src).strip("'\"")
                    named_args = list(args_node.named_children)
                    auth_found: list[str] = []
                    handler_qualname = f"{file_path}::route_L{node.start_point[0] + 1}"
                    handler_params: list[str] = []

                    for arg in named_args[1:]:
                        arg_txt = node_text(arg, src)
                        for marker in profile.auth_markers:
                            if marker in arg_txt and marker not in auth_found:
                                auth_found.append(marker)
                        if arg.type in {"arrow_function", "function_expression"}:
                            handler_params = _extract_js_params(
                                arg.child_by_field_name("parameters"), src
                            )
                            handler_qualname = f"{file_path}::route_L{arg.start_point[0] + 1}"
                            functions.append(
                                FunctionNode(
                                    qualname=handler_qualname,
                                    name=f"route_L{arg.start_point[0] + 1}",
                                    file_path=file_path,
                                    line_start=arg.start_point[0] + 1,
                                    line_end=arg.end_point[0] + 1,
                                    parameters=handler_params,
                                )
                            )
                            fn_map[handler_qualname] = (artifact, arg)
                        elif arg.type == "identifier" and arg == named_args[-1]:
                            handler_qualname = f"{file_path}::{arg_txt}"

                    entry_points.append(
                        EntryPoint(
                            name=handler_qualname,
                            kind="http_route",
                            file_path=file_path,
                            line=node.start_point[0] + 1,
                            method=method,
                            route=route_arg,
                            auth_decorators=auth_found,
                            parameters=handler_params,
                        )
                    )

                sink_kind = _match_sink_kind(callee, lang)
                if sink_kind is not None:
                    arg_exprs = (
                        [node_text(ch, src) for ch in args_node.children if ch.is_named]
                        if args_node
                        else []
                    )
                    enclosing = _collect_enclosing_function(node, file_path, src, lang)
                    sinks.append(
                        SinkOccurrence(
                            sink_kind=sink_kind,
                            sink_expr=callee,
                            file_path=file_path,
                            line=node.start_point[0] + 1,
                            enclosing_function=enclosing,
                            argument_exprs=arg_exprs,
                        )
                    )

        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right and "innerHTML" in node_text(left, src):
                enclosing = _collect_enclosing_function(node, file_path, src, lang)
                sinks.append(
                    SinkOccurrence(
                        sink_kind="template",
                        sink_expr="innerHTML",
                        file_path=file_path,
                        line=node.start_point[0] + 1,
                        enclosing_function=enclosing,
                        argument_exprs=[node_text(right, src)],
                    )
                )

        for child in reversed(node.children):
            stack.append(child)


def extract_architecture(artifacts: list[ParsedArtifact]) -> ArchitectureResult:
    """Extract architectural components, entry points, functions, imports, and sinks."""
    components: list[str] = []
    entry_points: list[EntryPoint] = []
    functions: list[FunctionNode] = []
    sinks: list[SinkOccurrence] = []
    imports: list[RawImport] = []
    fn_map: dict[str, tuple[ParsedArtifact, Node]] = {}

    for artifact in artifacts:
        if artifact.tree is None:
            continue
        components.append(artifact.meta.path)
        if artifact.meta.language == "python":
            _extract_python_file(artifact, entry_points, functions, sinks, imports, fn_map)
        elif artifact.meta.language in {"javascript", "typescript"}:
            _extract_js_ts_file(artifact, entry_points, functions, sinks, imports, fn_map)

    return ArchitectureResult(
        components=components,
        entry_points=entry_points,
        functions=functions,
        sinks=sinks,
        imports=imports,
        function_nodes_by_qualname=fn_map,
    )
