"""Contextual explanation and unified-diff fix generator."""

from __future__ import annotations

import difflib

from app.schemas.program_model import DataFlowPath, ParsedFile, SinkKind

_SINK_REMEDIATION: dict[SinkKind, tuple[str, str]] = {
    "sql": (
        "Use parameterized queries / prepared statements instead of string formatting or concatenation.",
        "cursor.execute(\"SELECT ... WHERE col = ?\", (user_input,))",
    ),
    "command": (
        "Avoid shell=True and string interpolation; pass an argument list to subprocess.run/execFile.",
        "subprocess.run([\"tool\", validated_arg], shell=False, check=True)",
    ),
    "http_request": (
        "Validate destination URLs against an explicit host/scheme allowlist and block private IP ranges to prevent SSRF.",
        "validate_outbound_url(target_url, allowed_hosts={\"api.example.com\"})",
    ),
    "filesystem": (
        "Normalize with Path.resolve() / path.resolve() and verify the resolved path stays inside the intended base directory.",
        "safe_path = (BASE_DIR / os.path.basename(user_path)).resolve()\nassert safe_path.is_relative_to(BASE_DIR)",
    ),
    "deserialization": (
        "Replace unsafe deserializers (pickle.loads, yaml.load) with safe formats such as json.loads or yaml.safe_load.",
        "data = yaml.safe_load(raw_payload)",
    ),
    "template": (
        "Use auto-escaping template rendering and pass data as template context variables rather than building template strings.",
        "render_template(\"view.html\", user_value=user_input)",
    ),
    "code_exec": (
        "Never pass untrusted input to eval/exec/Function; replace dynamic code evaluation with explicit data parsing or dispatch tables.",
        "data = json.loads(raw_input)",
    ),
}


def build_unified_diff(file_path: str, line_num: int, old_line: str, new_line: str) -> str:
    """Create a standard unified diff snippet for a single-line or multi-line patch."""
    diff_lines = difflib.unified_diff(
        [old_line + "\n"],
        [new_line + "\n"],
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        n=1,
    )
    return "".join(diff_lines)


def suggest_taint_fix(flow: DataFlowPath, parsed_file: ParsedFile | None) -> tuple[str, str, str]:
    """Generate (explanation, suggested_fix_code, suggested_diff) for a DataFlowPath."""
    guidance, fallback_fix = _SINK_REMEDIATION.get(
        flow.sink_kind,
        ("Validate and sanitize untrusted input before passing it to sensitive operations.", ""),
    )
    chain_str = " -> ".join(flow.call_chain) if flow.call_chain else f"{flow.sink_expr} (L{flow.sink_line})"
    explanation = (
        f"Untrusted input from '{flow.source_expr}' (line {flow.source_line}) flows along "
        f"[{chain_str}] into sensitive {flow.sink_kind} sink '{flow.sink_expr}' at line {flow.sink_line} "
        f"without observed sanitization. {guidance}"
    )

    lines = parsed_file.content.splitlines() if parsed_file else []
    old_line = (
        lines[flow.sink_line - 1]
        if 1 <= flow.sink_line <= len(lines)
        else flow.sink_expr
    )
    indent = old_line[: len(old_line) - len(old_line.lstrip())]
    suggested_code = fallback_fix
    if flow.sink_kind == "deserialization" and "yaml.load(" in old_line:
        suggested_code = old_line.replace("yaml.load(", "yaml.safe_load(").replace(
            ", Loader=yaml.Loader", ""
        ).replace(", Loader=yaml.UnsafeLoader", "")
    elif flow.sink_kind == "sql" and "cursor.execute(" in old_line:
        suggested_code = f"{indent}cursor.execute(\"SELECT ... WHERE id = ?\", ({flow.tainted_var or 'param'},))"
    elif flow.sink_kind == "command" and "shell=True" in old_line:
        suggested_code = old_line.replace("shell=True", "shell=False")
    else:
        suggested_code = f"{indent}{fallback_fix}"

    diff = build_unified_diff(flow.file_path, flow.sink_line, old_line, suggested_code)
    return explanation, suggested_code.strip(), diff
