"""Call-graph construction and intra/inter-procedural source-to-sink taint analyzer."""

from __future__ import annotations

import re
from collections import deque

import networkx as nx
from tree_sitter import Node

from app.schemas.program_model import CallEdge, DataFlowPath, SinkOccurrence
from app.understanding.architecture import ArchitectureResult, node_text
from app.understanding.profiles import get_profile

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


def _build_local_symbol_lookup(arch: ArchitectureResult) -> dict[str, str]:
    """Map simple function names and module-qualified names to canonical qualnames."""
    lookup: dict[str, str] = {}
    for fn in arch.functions:
        lookup.setdefault(fn.name, fn.qualname)
        lookup[fn.qualname] = fn.qualname
    return lookup


def _resolve_callee_qualname(
    callee_expr: str,
    caller_file: str,
    arch: ArchitectureResult,
    simple_lookup: dict[str, str],
) -> str:
    """Resolve a call expression to an internal function qualname when possible."""
    same_file_candidate = f"{caller_file}::{callee_expr}"
    if same_file_candidate in arch.function_nodes_by_qualname:
        return same_file_candidate

    for imp in arch.imports:
        if imp.file_path != caller_file:
            continue
        if callee_expr in imp.alias_map:
            target = imp.alias_map[callee_expr]
            short = target.split(".")[-1]
            if short in simple_lookup:
                return simple_lookup[short]
            return target
        if callee_expr in imp.symbols and callee_expr in simple_lookup:
            return simple_lookup[callee_expr]

    bare = callee_expr.split(".")[-1]
    if bare in simple_lookup:
        return simple_lookup[bare]
    return callee_expr


def build_call_graph(arch: ArchitectureResult) -> tuple[nx.DiGraph, list[CallEdge]]:
    """Build directed call graph across all parsed functions."""
    graph: nx.DiGraph = nx.DiGraph()
    edges: list[CallEdge] = []
    simple_lookup = _build_local_symbol_lookup(arch)

    for fn in arch.functions:
        graph.add_node(fn.qualname, file_path=fn.file_path, line=fn.line_start)

    for qualname, (artifact, fn_node) in arch.function_nodes_by_qualname.items():
        src = artifact.source_bytes
        call_node_type = "call" if artifact.meta.language == "python" else "call_expression"
        stack: list[Node] = [fn_node]
        while stack:
            node = stack.pop()
            if node.type == call_node_type:
                target_node = node.child_by_field_name("function")
                if target_node is not None:
                    callee_raw = node_text(target_node, src)
                    resolved = _resolve_callee_qualname(
                        callee_raw, artifact.meta.path, arch, simple_lookup
                    )
                    edge = CallEdge(
                        caller=qualname,
                        callee=resolved,
                        file_path=artifact.meta.path,
                        line=node.start_point[0] + 1,
                    )
                    edges.append(edge)
                    graph.add_edge(qualname, resolved, line=edge.line, file_path=edge.file_path)
            for child in reversed(node.children):
                stack.append(child)

    return graph, edges


def _is_parameterized_sql(sink: SinkOccurrence) -> bool:
    """Detect parameterized SQL calls like cursor.execute('... ?', (arg,)) or query('$1', [arg])."""
    if sink.sink_kind != "sql" or len(sink.argument_exprs) < 2:
        return False
    first_arg = sink.argument_exprs[0].strip()
    is_literal_query = (
        (first_arg.startswith(("'", '"')) and not first_arg.startswith(("f'", 'f"')))
        and ("?" in first_arg or "%s" in first_arg or "$1" in first_arg or ":" in first_arg)
    )
    return is_literal_query


def _expr_references_taint(expr: str, tainted_vars: dict[str, tuple[str, int, list[str]]]) -> str | None:
    """Return matching tainted variable name if referenced in expression."""
    for var_name in tainted_vars:
        if re.search(rf"\b{re.escape(var_name)}\b", expr):
            return var_name
    return None


def _analyze_function_taint(
    qualname: str,
    arch: ArchitectureResult,
    seeded_params: dict[str, tuple[str, int, list[str]]],
    simple_lookup: dict[str, str],
) -> tuple[list[DataFlowPath], dict[str, list[tuple[int, str, int, list[str]]]]]:
    """Run intra-procedural taint analysis inside one function and return downstream tainted calls."""
    artifact, fn_node = arch.function_nodes_by_qualname[qualname]
    src = artifact.source_bytes
    lang = artifact.meta.language
    profile = get_profile(lang)
    file_path = artifact.meta.path

    tainted: dict[str, tuple[str, int, list[str]]] = dict(seeded_params)
    sanitized_vars: dict[str, list[str]] = {}
    flows: list[DataFlowPath] = []
    downstream_calls: dict[str, list[tuple[int, str, int, list[str]]]] = {}

    entry_map = {ep.name: ep for ep in arch.entry_points}
    if qualname in entry_map:
        ep = entry_map[qualname]
        for param in ep.parameters:
            if lang != "python" and param in {"res", "next", "reply"}:
                continue
            tainted.setdefault(param, (f"param:{param}", ep.line, []))

    # Collect statements in source order
    statements: list[Node] = []
    stack: list[Node] = [fn_node]
    while stack:
        node = stack.pop()
        if node.type in {
            "assignment",
            "augmented_assignment",
            "variable_declarator",
            "assignment_expression",
            "call",
            "call_expression",
        }:
            statements.append(node)
        for child in reversed(node.children):
            stack.append(child)
    statements.sort(key=lambda n: (n.start_point[0], n.start_point[1]))

    sinks_by_line = {
        (s.file_path, s.line): s for s in arch.sinks if s.enclosing_function == qualname
    }

    for node in statements:
        line = node.start_point[0] + 1
        if node.type in {"assignment", "variable_declarator", "assignment_expression"}:
            lhs = node.child_by_field_name("left") or node.child_by_field_name("name")
            rhs = node.child_by_field_name("right") or node.child_by_field_name("value")
            if lhs is None or rhs is None:
                continue
            lhs_name = node_text(lhs, src).strip()
            rhs_text = node_text(rhs, src)

            sanitizers_hit = [san for san in profile.sanitizers if san in rhs_text]
            matched_source = next(
                (src_pat for src_pat in profile.taint_sources if src_pat in rhs_text), None
            )
            matched_var = _expr_references_taint(rhs_text, tainted)

            if sanitizers_hit and (matched_source or matched_var):
                sanitized_vars[lhs_name] = sanitizers_hit
                tainted.pop(lhs_name, None)
            elif matched_source:
                tainted[lhs_name] = (rhs_text, line, [])
            elif matched_var:
                orig_expr, orig_line, existing_sans = tainted[matched_var]
                tainted[lhs_name] = (orig_expr, orig_line, existing_sans)

        elif node.type in {"call", "call_expression"}:
            fn_target = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn_target is None:
                continue
            callee_raw = node_text(fn_target, src)
            arg_nodes = [ch for ch in args_node.children if ch.is_named] if args_node else []

            sink = sinks_by_line.get((file_path, line))
            if sink is not None:
                if _is_parameterized_sql(sink):
                    continue
                for arg_expr in sink.argument_exprs:
                    sanitizers_hit = [san for san in profile.sanitizers if san in arg_expr]
                    matched_source = next(
                        (sp for sp in profile.taint_sources if sp in arg_expr), None
                    )
                    matched_var = _expr_references_taint(arg_expr, tainted)
                    if matched_source and not sanitizers_hit:
                        flows.append(
                            DataFlowPath(
                                source_expr=matched_source,
                                source_kind="untrusted_input",
                                source_line=line,
                                sink_expr=sink.sink_expr,
                                sink_kind=sink.sink_kind,
                                sink_line=sink.line,
                                file_path=file_path,
                                call_chain=[f"{qualname} (L{line})", f"{sink.sink_expr} (L{sink.line})"],
                                sanitizers_seen=[],
                                tainted_var=arg_expr,
                            )
                        )
                        break
                    if matched_var and not sanitizers_hit:
                        orig_expr, orig_line, prev_sans = tainted[matched_var]
                        flows.append(
                            DataFlowPath(
                                source_expr=orig_expr,
                                source_kind="untrusted_input",
                                source_line=orig_line,
                                sink_expr=sink.sink_expr,
                                sink_kind=sink.sink_kind,
                                sink_line=sink.line,
                                file_path=file_path,
                                call_chain=[
                                    f"{qualname} (L{orig_line})",
                                    f"{sink.sink_expr} (L{sink.line})",
                                ],
                                sanitizers_seen=prev_sans,
                                tainted_var=matched_var,
                            )
                        )
                        break

            # Track inter-procedural propagation to internal functions
            resolved_callee = _resolve_callee_qualname(callee_raw, file_path, arch, simple_lookup)
            if resolved_callee in arch.function_nodes_by_qualname and resolved_callee != qualname:
                for idx, arg_node in enumerate(arg_nodes):
                    arg_txt = node_text(arg_node, src)
                    matched_source = next(
                        (sp for sp in profile.taint_sources if sp in arg_txt), None
                    )
                    matched_var = _expr_references_taint(arg_txt, tainted)
                    if matched_source:
                        downstream_calls.setdefault(resolved_callee, []).append(
                            (idx, matched_source, line, [])
                        )
                    elif matched_var:
                        orig_expr, orig_line, prev_sans = tainted[matched_var]
                        downstream_calls.setdefault(resolved_callee, []).append(
                            (idx, orig_expr, orig_line, prev_sans)
                        )

    return flows, downstream_calls


def analyze_data_flows(arch: ArchitectureResult) -> tuple[nx.DiGraph, list[CallEdge], list[DataFlowPath]]:
    """Build call graph and propagate taint across functions up to 4 hops."""
    call_graph, call_edges = build_call_graph(arch)
    simple_lookup = _build_local_symbol_lookup(arch)
    fn_lookup = {fn.qualname: fn for fn in arch.functions}

    all_flows: list[DataFlowPath] = []
    seen_keys: set[tuple[str, int, str]] = set()

    # Seed entry points and all top-level functions for intra-procedural checks
    queue: deque[tuple[str, dict[str, tuple[str, int, list[str]]], list[str]]] = deque()
    for qualname in arch.function_nodes_by_qualname:
        queue.append((qualname, {}, []))

    visited_states: set[tuple[str, tuple[str, ...]]] = set()

    while queue:
        qualname, seeded_params, prefix_chain = queue.popleft()
        state_key = (qualname, tuple(sorted(seeded_params.keys())))
        if state_key in visited_states or len(prefix_chain) > 4:
            continue
        visited_states.add(state_key)

        flows, downstream = _analyze_function_taint(qualname, arch, seeded_params, simple_lookup)
        for flow in flows:
            if prefix_chain:
                flow.call_chain = prefix_chain + flow.call_chain
            dedup_key = (flow.file_path, flow.sink_line, flow.sink_expr)
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                all_flows.append(flow)

        for target_qual, arg_taints in downstream.items():
            target_fn = fn_lookup.get(target_qual)
            if target_fn is None:
                continue
            next_seeded: dict[str, tuple[str, int, list[str]]] = {}
            for param_idx, orig_expr, orig_line, prev_sans in arg_taints:
                if param_idx < len(target_fn.parameters):
                    param_name = target_fn.parameters[param_idx]
                    next_seeded[param_name] = (orig_expr, orig_line, prev_sans)
            if next_seeded:
                next_chain = prefix_chain + [f"{qualname} -> {target_qual}"]
                queue.append((target_qual, next_seeded, next_chain))

    return call_graph, call_edges, all_flows
