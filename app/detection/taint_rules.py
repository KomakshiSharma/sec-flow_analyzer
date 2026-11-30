"""Deterministic unknown-vulnerability rules over ProgramModel and CST/source."""

from __future__ import annotations

import re
import uuid

from app.detection.remediation import build_unified_diff, suggest_taint_fix
from app.schemas.findings import Severity, VulnerabilityFinding
from app.schemas.program_model import ParsedFile, ProgramModel, SinkKind

_SINK_META: dict[SinkKind, tuple[str, str, Severity]] = {
    "sql": ("SQL Injection via unsanitized data flow", "CWE-89", "critical"),
    "command": ("OS Command Injection via unsanitized data flow", "CWE-78", "critical"),
    "code_exec": ("Arbitrary Code Execution via untrusted input", "CWE-94", "critical"),
    "deserialization": ("Unsafe Deserialization of untrusted payload", "CWE-502", "high"),
    "http_request": ("Server-Side Request Forgery (SSRF) risk", "CWE-918", "high"),
    "filesystem": ("Path Traversal / Arbitrary File Access risk", "CWE-22", "high"),
    "template": ("Cross-Site Scripting (XSS) / Template Injection risk", "CWE-79", "high"),
}

_PUBLIC_AUTH_ROUTES = ("/login", "/signin", "/register", "/signup", "/token", "/health", "/ready")

_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(api_?key|secret_?key|jwt_?secret|password|passwd|auth_?token|private_?key)\b\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{10,})['"]"""
)
_KNOWN_TOKEN_RE = re.compile(r"""['"](sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})['"]""")
_WEAK_HASH_RE = re.compile(r"""\b(hashlib\.(?:md5|sha1)|crypto\.createHash\(\s*['"](?:md5|sha1)['"]\s*\))""")
_WEAK_PRNG_RE = re.compile(r"""(?i)(token|secret|password|otp|session|reset).*?\b(random\.(?:random|randint|choice)|Math\.random\(\))""")


def run_deterministic_rules(
    model: ProgramModel,
    parsed_files: dict[str, ParsedFile],
) -> list[VulnerabilityFinding]:
    """Run flow-based taint rules and structural security checks over ProgramModel."""
    findings: list[VulnerabilityFinding] = []
    seen_locations: set[tuple[str, int, str]] = set()

    # 1. Taint DataFlowPath rules
    for flow in model.data_flows:
        if flow.sanitizers_seen:
            continue
        title, cwe_id, severity = _SINK_META[flow.sink_kind]
        pf = parsed_files.get(flow.file_path)
        lines = pf.content.splitlines() if pf else []
        affected_line = (
            lines[flow.sink_line - 1].strip()
            if 1 <= flow.sink_line <= len(lines)
            else flow.sink_expr
        )
        explanation, fix_code, diff = suggest_taint_fix(flow, pf)
        key = (flow.file_path, flow.sink_line, cwe_id)
        if key in seen_locations:
            continue
        seen_locations.add(key)

        findings.append(
            VulnerabilityFinding(
                id=f"fnd_{uuid.uuid4().hex[:14]}",
                source_engine="deterministic_taint",
                title=title,
                cwe_id=cwe_id,
                severity=severity,
                confidence=flow.confidence,
                reachability_status="direct_code",
                file_path=flow.file_path,
                line_start=flow.sink_line,
                line_end=flow.sink_line,
                affected_code=affected_line,
                execution_path=flow.call_chain,
                explanation=explanation,
                suggested_fix_code=fix_code,
                suggested_diff=diff,
            )
        )

    # 2. Structural rule: Unauthenticated state-changing HTTP endpoints (CWE-306)
    for ep in model.entry_points:
        if ep.kind != "http_route" or ep.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            continue
        route_lower = (ep.route or "").lower()
        if any(pub in route_lower for pub in _PUBLIC_AUTH_ROUTES):
            continue
        if ep.auth_decorators:
            continue
        pf = parsed_files.get(ep.file_path)
        lines = pf.content.splitlines() if pf else []
        affected_line = (
            lines[ep.line - 1].strip() if 1 <= ep.line <= len(lines) else f"{ep.method} {ep.route}"
        )
        fix_snippet = (
            "Add authentication guard/dependency (e.g., Depends(get_current_user) or requireAuth middleware)."
        )
        findings.append(
            VulnerabilityFinding(
                id=f"fnd_{uuid.uuid4().hex[:14]}",
                source_engine="deterministic_taint",
                title=f"Missing authentication guard on state-changing route {ep.method} {ep.route}",
                cwe_id="CWE-306",
                severity="medium",
                confidence=0.78,
                reachability_status="direct_code",
                file_path=ep.file_path,
                line_start=ep.line,
                line_end=ep.line,
                affected_code=affected_line,
                execution_path=[f"{ep.method} {ep.route} ({ep.file_path}:{ep.line})"],
                explanation=(
                    f"State-changing endpoint '{ep.method} {ep.route}' has no detected authentication "
                    "decorator, dependency, or middleware guard."
                ),
                suggested_fix_code=fix_snippet,
                suggested_diff=None,
            )
        )

    # 3. Structural rules on source files: Hardcoded secrets, Weak crypto, Weak PRNG
    for file_path, pf in parsed_files.items():
        if pf.language in {"manifest", "unknown"}:
            continue
        for idx, raw_line in enumerate(pf.content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            secret_match = _SECRET_ASSIGN_RE.search(raw_line) or _KNOWN_TOKEN_RE.search(raw_line)
            if secret_match and "example" not in raw_line.lower() and "changeme" not in raw_line.lower():
                key = (file_path, idx, "CWE-798")
                if key not in seen_locations:
                    seen_locations.add(key)
                    new_line = (
                        f"{raw_line.split('=', 1)[0].rstrip()} = os.environ[\"{secret_match.group(1).upper()}\"]"
                        if "=" in raw_line and pf.language == "python"
                        else "process.env.SECRET_VALUE"
                    )
                    findings.append(
                        VulnerabilityFinding(
                            id=f"fnd_{uuid.uuid4().hex[:14]}",
                            source_engine="deterministic_taint",
                            title="Hardcoded credential or API secret detected",
                            cwe_id="CWE-798",
                            severity="high",
                            confidence=0.88,
                            reachability_status="direct_code",
                            file_path=file_path,
                            line_start=idx,
                            line_end=idx,
                            affected_code=stripped,
                            execution_path=[f"{file_path}:{idx}"],
                            explanation="Hardcoding secrets in source code exposes credentials via version control and artifacts.",
                            suggested_fix_code=new_line.strip(),
                            suggested_diff=build_unified_diff(file_path, idx, raw_line, new_line),
                        )
                    )

            weak_hash = _WEAK_HASH_RE.search(raw_line)
            if weak_hash:
                key = (file_path, idx, "CWE-327")
                if key not in seen_locations:
                    seen_locations.add(key)
                    new_line = raw_line.replace("md5", "sha256").replace("sha1", "sha256")
                    findings.append(
                        VulnerabilityFinding(
                            id=f"fnd_{uuid.uuid4().hex[:14]}",
                            source_engine="deterministic_taint",
                            title="Use of broken or weak cryptographic hash (MD5/SHA-1)",
                            cwe_id="CWE-327",
                            severity="medium",
                            confidence=0.85,
                            reachability_status="direct_code",
                            file_path=file_path,
                            line_start=idx,
                            line_end=idx,
                            affected_code=stripped,
                            execution_path=[f"{file_path}:{idx}"],
                            explanation="MD5 and SHA-1 are collision-vulnerable. Use SHA-256 for digests or Argon2/bcrypt for passwords.",
                            suggested_fix_code=new_line.strip(),
                            suggested_diff=build_unified_diff(file_path, idx, raw_line, new_line),
                        )
                    )

            weak_prng = _WEAK_PRNG_RE.search(raw_line)
            if weak_prng:
                key = (file_path, idx, "CWE-338")
                if key not in seen_locations:
                    seen_locations.add(key)
                    findings.append(
                        VulnerabilityFinding(
                            id=f"fnd_{uuid.uuid4().hex[:14]}",
                            source_engine="deterministic_taint",
                            title="Insecure pseudo-random generator used in security context",
                            cwe_id="CWE-338",
                            severity="medium",
                            confidence=0.82,
                            reachability_status="direct_code",
                            file_path=file_path,
                            line_start=idx,
                            line_end=idx,
                            affected_code=stripped,
                            execution_path=[f"{file_path}:{idx}"],
                            explanation="Standard random/Math.random is predictable; use Python 'secrets' or Node 'crypto.randomBytes'.",
                            suggested_fix_code="secrets.token_urlsafe(32)",
                            suggested_diff=None,
                        )
                    )

    return findings
