"""Language profiles defining entry points, taint sources, sanitizers, and sinks."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas.program_model import SinkKind


@dataclass(frozen=True)
class LanguageProfile:
    """Declarative static analysis rules for a programming language."""

    auth_markers: tuple[str, ...]
    taint_sources: tuple[str, ...]
    sanitizers: tuple[str, ...]
    sink_patterns: dict[SinkKind, tuple[str, ...]]
    http_methods: tuple[str, ...] = ("get", "post", "put", "patch", "delete", "options", "head")


PYTHON_PROFILE = LanguageProfile(
    auth_markers=(
        "Depends",
        "login_required",
        "permission_required",
        "requires_auth",
        "auth_required",
        "jwt_required",
        "verify_token",
        "get_current_user",
        "require_role",
    ),
    taint_sources=(
        "request.",
        "req.",
        "Query(",
        "Body(",
        "Path(",
        "Header(",
        "Cookie(",
        "Form(",
        "sys.argv",
        "os.environ",
        "input(",
    ),
    sanitizers=(
        "shlex.quote",
        "html.escape",
        "markupsafe.escape",
        "bleach.clean",
        "os.path.basename",
        "secure_filename",
        "int(",
        "float(",
        "uuid.UUID(",
        "re.escape",
    ),
    sink_patterns={
        "sql": (".execute", ".executemany", ".raw", "text("),
        "command": (
            "os.system",
            "os.popen",
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_output",
            "subprocess.check_call",
        ),
        "http_request": (
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.request",
            "urllib.request.urlopen",
            "aiohttp.ClientSession",
        ),
        "filesystem": ("open", "Path(", ".write_text", ".read_text", "os.remove", "shutil.copy"),
        "deserialization": (
            "pickle.loads",
            "pickle.load",
            "yaml.load",
            "yaml.unsafe_load",
            "marshal.loads",
            "jsonpickle.decode",
        ),
        "template": ("render_template_string", "jinja2.Template", "Template("),
        "code_exec": ("eval", "exec", "compile"),
    },
)

JS_TS_PROFILE = LanguageProfile(
    auth_markers=(
        "authenticate",
        "requireAuth",
        "isAuthenticated",
        "verifyToken",
        "verifyJwt",
        "authMiddleware",
        "UseGuards",
        "AuthGuard",
    ),
    taint_sources=(
        "req.body",
        "req.query",
        "req.params",
        "req.headers",
        "req.cookies",
        "request.body",
        "request.query",
        "request.params",
        "process.argv",
        "searchParams",
    ),
    sanitizers=(
        "parseInt(",
        "Number(",
        "encodeURIComponent(",
        "DOMPurify.sanitize",
        "validator.escape",
        "path.basename",
        "escapeHtml",
    ),
    sink_patterns={
        "sql": (".query", ".execute", ".raw"),
        "command": ("child_process.exec", "execSync", "exec(", ".exec(", ".execFile(", "spawnSync"),
        "http_request": ("fetch(", "axios.get", "axios.post", "axios.request", "axios(", "http.get"),
        "filesystem": (
            "fs.readFile",
            "fs.readFileSync",
            "fs.writeFile",
            "fs.writeFileSync",
            "fs.unlink",
            "res.sendFile",
        ),
        "deserialization": ("serialize.unserialize", "jsyaml.load", "yaml.load"),
        "template": ("res.send(", "innerHTML", "dangerouslySetInnerHTML", "ejs.render"),
        "code_exec": ("eval(", "new Function", "vm.runInNewContext", "vm.runInThisContext"),
    },
)


def get_profile(language: str) -> LanguageProfile:
    """Return LanguageProfile for Python or JS/TS."""
    if language == "python":
        return PYTHON_PROFILE
    return JS_TS_PROFILE
