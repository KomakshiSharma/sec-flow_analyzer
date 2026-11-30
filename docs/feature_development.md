# Feature Development & Extension Guide — SecFlow Analyzer

This guide explains how to extend **SecFlow Analyzer** cleanly without duplicating logic or breaking static-only safety guarantees.

---

## 1. Engineering Principles

1. **Static-Only Rule**: Never execute, evaluate, or dynamically import user-submitted code in any extension.
2. **Model-First Detection**: New vulnerability detectors should read from `ProgramModel` (`EntryPoint`, `DataFlowPath`, `DependencyUsage`, CST nodes) rather than running raw regexes over file strings.
3. **Positive + Negative Tests Required**: Every new taint rule or language extractor must include at least one vulnerable fixture (must detect) and one properly sanitized fixture (must produce zero false positives).

---

## 2. Adding a New Language (`tree-sitter`)

To add support for a language such as **Go** or **Java**:

1. **Register Grammar (`app/understanding/parser.py`)**:
   - Add `tree-sitter-<lang>` to `pyproject.toml`.
   - Map file extensions (e.g., `.go`) to the `tree_sitter.Language` loader in `LANGUAGE_REGISTRY`.
2. **Create Language Profile (`app/understanding/profiles/<lang>.py`)**:
   Implement a declarative `LanguageProfile` defining:
   - **Entry-Point Patterns**: HTTP router calls/decorators (e.g., `http.HandleFunc`, `gin.Engine.GET`, `@GetMapping`) and auth middleware identifiers.
   - **Taint Sources**: Request parameter/body/header expressions.
   - **Sanitizers**: Built-in escaping/parameterization functions.
   - **Sinks**: Categorized by `sql`, `command`, `http_request`, `filesystem`, `deserialization`, `template`.
   - **Import / Manifest Extractor**: Dependency manifest parser (e.g., `go.mod`, `pom.xml`) and import statement extractor.
3. **Add Fixtures**: Place sample vulnerable and clean files under `tests/fixtures/<lang>/` and verify in `tests/test_understanding.py`.

---

## 3. Adding a New Deterministic Rule (`app/detection/taint_rules.py`)

Rules implement a uniform protocol (`RuleSpec` / `BaseRule`):
- Declare `rule_id`, `cwe_id`, `title`, `default_severity`, and `sink_kinds` (or structural predicate on `ProgramModel`).
- Check `DataFlowPath.sanitizers_seen` so sanitized flows are suppressed or downgraded.
- Attach a concrete `RemediationTemplate` producing both an explanation tied to `DataFlowPath.call_chain` and a suggested code replacement for `remediation.py`.

---

## 4. Adding a New LLM Semantic Provider (`app/detection/semantic_analyzer.py`)

All LLM providers inherit from `BaseLLMProvider`:

```python
class BaseLLMProvider(Protocol):
    name: str

    async def analyze_slice(
        self,
        program_summary: dict[str, Any],
        code_slice: CodeSlice,
        timeout_seconds: float,
    ) -> list[RawSemanticCandidate]:
        ...
```

Requirements for new providers:
- Use async `httpx.AsyncClient` with explicit timeouts (no blocking SDK calls inside the FastAPI event loop).
- Preserve the `<untrusted_code>` prompt wrapper and system prompt instructions.
- Return `RawSemanticCandidate` objects so the shared **AST Line-Grounding Filter** validates every file path and line range uniformly across all providers.

---

## 5. Adding a New Dataset Format Adapter (`app/detection/dataset_store.py`)

Register a normalizer function mapping incoming records into the canonical `NormalizedAdvisory` Pydantic model (`external_id`, `ecosystem`, `package_name`, `affected_ranges`, `fixed_versions`, `vulnerable_symbols`, `cwe_ids`, `severity`, `summary`). Reuse the shared batch-upsert SQLite writer so deduplication and indexing behave identically across OSV, NVD, CSV, and custom JSON.

---

## 6. Pre-Commit Checklist

Before merging any feature:
1. Run unit & integration tests: `pytest -v`
2. Run lint & formatting checks: `ruff check app tests`
3. Run type checks: `mypy app`
4. Run security checks: `bandit -r app`
5. Update relevant files in `docs/` if any API, DB column, or MCP tool changed.
