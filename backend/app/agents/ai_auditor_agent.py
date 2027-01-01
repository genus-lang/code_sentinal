"""Phase 3: AI-Generated Code Quality Auditor.

Reviews code for correctness, hallucinated/undeclared APIs & imports, incomplete
implementations, missing error handling / HTTP timeouts, unnecessary abstractions,
and prompt-injection attempts — regardless of whether a human or AI wrote it.

Combines:
- Layer 1: Deterministic AST + manifest + prompt-guard checks (always runs, no API key needed).
- Layer 2: Provider-independent LLM contextual deep review (runs when LLM_API_KEY is configured).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from app.core.config import Settings
from app.core.llm_runtime import get_effective_llm_settings
from app.core.prompt_guard import (
    HARDENED_SYSTEM_PROMPT,
    detect_prompt_injections,
    neutralize_untrusted_code,
)
from app.schemas.analysis import AIAuditSummary, ExplainFindingResponse, ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity
from app.schemas.repository import ParsedFileInfo, RepositoryContextMap
from app.services.context_builder import ContextBuilder
from app.services.llm_client import LLMClient, LLMClientError, LLMUsage

# Common Python import-name -> PyPI distribution-name aliases.
_PY_PACKAGE_ALIASES: dict[str, set[str]] = {
    "pil": {"pillow"},
    "cv2": {"opencv-python", "opencv-python-headless", "opencv-contrib-python"},
    "yaml": {"pyyaml"},
    "bs4": {"beautifulsoup4"},
    "sklearn": {"scikit-learn"},
    "dotenv": {"python-dotenv"},
    "dateutil": {"python-dateutil"},
    "jwt": {"pyjwt", "python-jose"},
    "jose": {"python-jose"},
    "multipart": {"python-multipart"},
    "psycopg2": {"psycopg2", "psycopg2-binary"},
    "magic": {"python-magic", "python-magic-bin"},
    "serial": {"pyserial"},
    "usb": {"pyusb"},
    "crypto": {"pycryptodome", "pycryptodomex"},
    "cryptography": {"cryptography"},
    "pydantic_settings": {"pydantic-settings"},
    "tree_sitter": {"tree-sitter"},
    "tree_sitter_python": {"tree-sitter-python"},
    "tree_sitter_javascript": {"tree-sitter-javascript"},
    "tree_sitter_typescript": {"tree-sitter-typescript"},
    "google": {"google-api-python-client", "google-auth", "google-genai", "google-generativeai"},
}

_NODE_BUILTINS: frozenset[str] = frozenset(
    {
        "assert",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "crypto",
        "dgram",
        "dns",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "timers",
        "tls",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "worker_threads",
        "zlib",
    }
)

_COMMENT_MARKER_RE = re.compile(
    r"(?:^|\s)(?:#|//|/\*+|\*+)\s*(TODO|FIXME|HACK|XXX)\b[:\s-]*(.*)"
    r"|(?:^|\s)(?:#|//|/\*+|\*+)\s*(PLACEHOLDER)\s*(?:[:\-]\s*(.*)|\b(implementation|logic|code|body|function|stub|handler)\b(.*))",
    re.IGNORECASE,
)
_DOCSTRING_MARKER_RE = re.compile(
    r"^\s*(TODO|FIXME|HACK|XXX)\b[:\s-]*(.*)",
    re.IGNORECASE,
)
_TODO_RE = _COMMENT_MARKER_RE
_JS_NOT_IMPL_RE = re.compile(r"throw\s+new\s+Error\s*\(\s*['\"][^'\"]*not\s+implemented", re.IGNORECASE)
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request"})
_HTTP_CLIENTS = frozenset({"requests", "httpx"})
_ROUTE_DECORATOR_HINTS = ("get", "post", "put", "delete", "patch", "route", "api_route")


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


class AICodeQualityAuditor:
    """Audits code quality, hallucinated APIs, placeholders, and contextual logic issues."""

    def __init__(
        self,
        settings: Settings | None = None,
        llm_client: LLMClient | None = None,
    ) -> None:
        self.settings = settings or get_effective_llm_settings()
        self.llm_client = llm_client or LLMClient(self.settings)
        self.context_builder = ContextBuilder(max_context_chars=self.settings.llm_max_context_chars)

    def analyze(
        self,
        repo_root: Path,
        context_map: RepositoryContextMap,
        existing_findings: list[FindingSchema] | None = None,
        use_llm: bool = True,
        max_llm_files: int | None = None,
    ) -> tuple[list[FindingSchema], list[ToolExecutionStatus], AIAuditSummary]:
        prior = existing_findings or []
        findings: list[FindingSchema] = []
        tool_statuses: list[ToolExecutionStatus] = []

        # Grounded manifest package sets for undeclared/hallucinated dependency checks.
        py_manifests = [m for m in context_map.manifests if m.kind in {"requirements.txt", "pyproject.toml"}]
        js_manifests = [m for m in context_map.manifests if m.kind == "package.json"]
        declared_py_pkgs = {
            _normalize_pkg(dep)
            for m in py_manifests
            for dep in (m.dependencies + m.dev_dependencies)
            if dep and "\x00" not in dep
        }
        declared_js_pkgs = {
            dep.lower()
            for m in js_manifests
            for dep in (m.dependencies + m.dev_dependencies + m.peer_dependencies + m.optional_dependencies)
        }

        internal_py_roots = _collect_internal_python_roots(context_map)
        files_by_path = {f.path: f for f in context_map.files}
        py_module_to_path = _build_python_target_map(context_map)

        prompt_alerts = 0
        files_audited = 0

        for pf in context_map.files:
            if pf.role not in {"source", "test", "doc"}:
                continue
            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                source = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # Always scan source, test, and docs for embedded prompt-injection attempts.
            inj_findings = detect_prompt_injections(source, pf.path)
            prompt_alerts += len(inj_findings)
            findings.extend(inj_findings)

            if pf.role != "source":
                continue

            files_audited += 1
            findings.extend(self._check_todo_placeholders(source, pf.path))

            if pf.language == "python" and not pf.syntax_errors:
                findings.extend(self._audit_python_quality(source, pf))
                if py_manifests:
                    findings.extend(
                        self._check_undeclared_python_imports(pf, declared_py_pkgs, internal_py_roots)
                    )
                findings.extend(
                    self._check_broken_internal_python_imports(pf, py_module_to_path, files_by_path)
                )
            elif pf.language in {"javascript", "typescript", "tsx"}:
                findings.extend(self._audit_js_ts_quality(source, pf))
                if js_manifests:
                    findings.extend(self._check_undeclared_js_imports(pf, declared_js_pkgs))

        deterministic_count = sum(1 for f in findings if f.category != FindingCategory.SECURITY or "prompt injection" not in f.title.lower())
        tool_statuses.append(
            ToolExecutionStatus(
                tool="codesentinel-prompt-guard",
                available=True,
                ran=True,
                version="0.3.0",
                findings_count=prompt_alerts,
            )
        )
        tool_statuses.append(
            ToolExecutionStatus(
                tool="codesentinel-ai-auditor",
                available=True,
                ran=True,
                version="0.3.0",
                findings_count=deterministic_count,
            )
        )

        # Layer 2: Optional LLM contextual deep review.
        llm_used = False
        llm_files_reviewed = 0
        llm_findings_count = 0
        llm_error: str | None = None
        total_usage = LLMUsage()

        limit = self.settings.llm_max_files_per_review if max_llm_files is None else max_llm_files
        llm_configured = self.llm_client.is_configured

        if use_llm and llm_configured and limit > 0:
            targets = self.context_builder.select_target_files(
                context_map=context_map,
                existing_findings=prior + findings,
                max_files=limit,
            )
            for target in targets:
                bundle = self.context_builder.build_bundle(
                    repo_root=repo_root,
                    context_map=context_map,
                    target=target,
                    existing_findings=prior + findings,
                )
                if bundle is None:
                    continue
                try:
                    resp = self.llm_client.complete_json(HARDENED_SYSTEM_PROMPT, bundle.prompt)
                    total_usage.add(resp.usage)
                    llm_used = True
                    llm_files_reviewed += 1
                    try:
                        target_source = (repo_root / bundle.file_path).read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        target_source = ""
                    validated = _validate_llm_findings(
                        resp.parsed_json,
                        bundle.file_path,
                        bundle.line_count,
                        source_text=target_source,
                        was_truncated=bundle.was_truncated,
                    )
                    findings.extend(validated)
                    llm_findings_count += len(validated)
                except LLMClientError as exc:
                    llm_error = str(exc)[:250]
                    break

            tool_statuses.append(
                ToolExecutionStatus(
                    tool=f"llm:{self.llm_client.provider}:{self.llm_client.model}",
                    available=True,
                    ran=llm_used,
                    version=self.llm_client.model,
                    findings_count=llm_findings_count,
                    error=llm_error,
                )
            )
        elif use_llm:
            tool_statuses.append(
                ToolExecutionStatus(
                    tool=f"llm:{self.llm_client.provider or 'unconfigured'}",
                    available=False,
                    ran=False,
                    error="No LLM_API_KEY configured; deterministic AI quality auditing ran instead.",
                )
            )

        summary = AIAuditSummary(
            llm_configured=llm_configured,
            llm_used=llm_used,
            llm_provider=self.llm_client.provider if llm_configured else None,
            llm_model=self.llm_client.model if llm_configured else None,
            files_audited_deterministic=files_audited,
            files_reviewed_by_llm=llm_files_reviewed,
            prompt_injection_alerts=prompt_alerts,
            tokens_used=total_usage.total_tokens,
            estimated_cost_usd=total_usage.estimated_cost_usd,
        )
        return findings, tool_statuses, summary

    def explain_finding(
        self,
        finding_id: str,
        file_path: str,
        line_start: int,
        line_end: int,
        title: str,
        description: str,
        recommendation: str | None,
        code_snippet: str,
    ) -> ExplainFindingResponse:
        """Generate a structured explanation for a single finding (LLM when configured, fallback otherwise)."""
        if self.llm_client.is_configured:
            code_block = neutralize_untrusted_code(code_snippet, file_path, with_line_numbers=False)
            prompt = (
                f"FINDING: {title}\n"
                f"LOCATION: {file_path}:{line_start}-{line_end}\n"
                f"DESCRIPTION: {description}\n"
                f"EXISTING HINT: {recommendation or 'none'}\n\n"
                f"{code_block}\n\n"
                "Explain why this is wrong and how to fix it safely. Return ONLY JSON:\n"
                '{"summary": "...", "root_cause": "...", "suggested_fix_steps": ["..."], "confidence_note": "..."}'
            )
            try:
                resp = self.llm_client.complete_json(HARDENED_SYSTEM_PROMPT, prompt)
                data = resp.parsed_json if isinstance(resp.parsed_json, dict) else {}
                if data.get("summary"):
                    return ExplainFindingResponse(
                        finding_id=finding_id,
                        used_llm=True,
                        summary=str(data.get("summary", ""))[:1000],
                        root_cause=str(data.get("root_cause", description))[:1000],
                        suggested_fix_steps=[str(s)[:300] for s in (data.get("suggested_fix_steps") or [])[:6]],
                        confidence_note=str(
                            data.get("confidence_note")
                            or "LLM-assisted explanation grounded in provided code snippet."
                        )[:400],
                        tokens_used=resp.usage.total_tokens,
                        estimated_cost_usd=resp.usage.estimated_cost_usd,
                    )
            except LLMClientError:
                pass

        # Deterministic fallback when LLM is not configured or unavailable.
        steps = [
            f"Inspect {file_path} around lines {line_start}-{line_end}.",
            recommendation or "Apply the smallest targeted change that resolves the root cause.",
            "Re-run static analysis and automated tests to confirm no regressions.",
        ]
        return ExplainFindingResponse(
            finding_id=finding_id,
            used_llm=False,
            summary=title,
            root_cause=description,
            suggested_fix_steps=steps,
            confidence_note=(
                "Deterministic explanation generated locally (configure LLM_API_KEY for deeper contextual reasoning)."
            ),
        )

    def _check_todo_placeholders(self, source: str, file_path: str) -> list[FindingSchema]:
        """Detect TODO/FIXME/HACK/XXX/PLACEHOLDER markers inside real comments & Python docstrings only.

        Never matches CSS variants (`placeholder:text-muted-foreground`), JSX attributes
        (`placeholder="Search..."`), variable names (`const placeholder = ...`), or CSS `::placeholder`.
        """
        findings: list[FindingSchema] = []
        seen: set[tuple[int, str]] = set()
        lines = source.splitlines()
        ext = Path(file_path).suffix.lower()

        def _record(line_no: int, tag: str, note: str) -> None:
            tag_u = tag.upper()
            if (line_no, tag_u) in seen:
                return
            seen.add((line_no, tag_u))
            evidence = lines[line_no - 1].strip()[:200] if 0 < line_no <= len(lines) else note[:200]
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=line_no,
                    line_end=line_no,
                    category=FindingCategory.AI_QUALITY,
                    severity=FindingSeverity.INFO if tag_u == "TODO" else FindingSeverity.LOW,
                    confidence=0.90,
                    title=f"Incomplete implementation marker ({tag_u})",
                    description=f"Found {tag_u} comment indicating unfinished or temporary logic{': ' + note if note else '.'}",
                    impact="Placeholder or temporary code may represent missing requirements or unhandled edge cases.",
                    evidence=evidence,
                    recommendation="Complete the implementation or convert into a tracked issue before merging.",
                )
            )

        def _scan_comment_text(comment_text: str, start_line: int) -> None:
            for offset, ln in enumerate(comment_text.splitlines()):
                match = _COMMENT_MARKER_RE.search(ln)
                if not match:
                    continue
                if match.group(1):
                    tag = match.group(1)
                    note = (match.group(2) or "").strip()
                else:
                    tag = match.group(3)
                    note = ((match.group(4) or "") or f"{match.group(5) or ''} {match.group(6) or ''}").strip()
                _record(start_line + offset, tag, note)

        if ext in {".py", ".pyi"}:
            import io
            import tokenize

            try:
                for tok in tokenize.generate_tokens(io.StringIO(source).readline):
                    if tok.type == tokenize.COMMENT:
                        _scan_comment_text(tok.string, tok.start[0])
            except (tokenize.TokenError, IndentationError):
                pass
            try:
                tree = ast.parse(source)
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        doc_node = (
                            node.body[0]
                            if node.body
                            and isinstance(node.body[0], ast.Expr)
                            and isinstance(node.body[0].value, ast.Constant)
                            and isinstance(node.body[0].value.value, str)
                            else None
                        )
                        if doc_node is not None:
                            doc_text = doc_node.value.value
                            for offset, ln in enumerate(doc_text.splitlines()):
                                dm = _DOCSTRING_MARKER_RE.match(ln)
                                if dm:
                                    _record(doc_node.lineno + offset, dm.group(1), (dm.group(2) or "").strip())
            except SyntaxError:
                pass
            return findings

        lang_map = {
            ".js": "javascript",
            ".mjs": "javascript",
            ".cjs": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".mts": "typescript",
            ".cts": "typescript",
            ".tsx": "tsx",
        }
        lang = lang_map.get(ext)
        if lang:
            from app.analyzers.tree_sitter_analyzer import _get_parser, _node_text, _walk

            parser = _get_parser(lang)
            if parser is not None:
                source_bytes = source.encode("utf-8", errors="ignore")
                tree = parser.parse(source_bytes)
                for node in _walk(tree.root_node):
                    if node.type == "comment":
                        _scan_comment_text(_node_text(node, source_bytes), node.start_point[0] + 1)
                return findings

        # Fallback for other languages: only inspect comment-prefixed lines (never quoted strings).
        for idx, line in enumerate(lines, start=1):
            _scan_comment_text(line, idx)
        return findings

    def _audit_python_quality(self, source: str, pf: ParsedFileInfo) -> list[FindingSchema]:
        try:
            tree = ast.parse(source, filename=pf.path)
        except SyntaxError:
            return []

        lines = source.splitlines()
        visitor = _PythonAIQualityVisitor(pf.path, lines)
        visitor.visit(tree)
        findings = visitor.findings
        findings.extend(_check_redundant_comments_python(lines, pf.path))
        return findings

    def _audit_js_ts_quality(self, source: str, pf: ParsedFileInfo) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        for idx, line in enumerate(source.splitlines(), start=1):
            if _JS_NOT_IMPL_RE.search(line):
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.AI_QUALITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.94,
                        title="Unimplemented stub throws 'not implemented' error",
                        description="This function appears to be an incomplete placeholder implementation.",
                        impact="Calling this path at runtime will always fail.",
                        evidence=line.strip()[:200],
                        recommendation="Implement the expected behavior or remove the unused stub.",
                    )
                )
        return findings

    def _check_undeclared_python_imports(
        self,
        pf: ParsedFileInfo,
        declared_pkgs: set[str],
        internal_roots: set[str],
    ) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        seen: set[str] = set()
        stdlib = sys.stdlib_module_names

        for imp in pf.imports:
            if imp.is_relative or not imp.module:
                continue
            top = imp.module.split(".")[0]
            if top in seen or top in stdlib or top in internal_roots or top == "__future__":
                continue
            seen.add(top)
            normalized = _normalize_pkg(top)
            aliases = _PY_PACKAGE_ALIASES.get(top.lower(), set())
            if normalized in declared_pkgs or any(_normalize_pkg(a) in declared_pkgs for a in aliases):
                continue
            findings.append(
                FindingSchema(
                    file=pf.path,
                    line_start=imp.line,
                    line_end=imp.line,
                    category=FindingCategory.AI_QUALITY,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.78,
                    title=f"Undeclared or potentially hallucinated Python dependency '{top}'",
                    description=(
                        f"Module '{imp.module}' is imported here, but '{top}' is neither in the Python stdlib, "
                        "the repository's local modules, nor listed in requirements.txt / pyproject.toml."
                    ),
                    impact="Code will raise ModuleNotFoundError in clean environments, or may reference a nonexistent package.",
                    evidence=f"Import '{imp.module}' at line {imp.line}.",
                    recommendation=f"Verify '{top}' exists and add it to your dependency manifest, or replace the import.",
                )
            )
        return findings

    def _check_undeclared_js_imports(
        self,
        pf: ParsedFileInfo,
        declared_pkgs: set[str],
    ) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        seen: set[str] = set()
        for imp in pf.imports:
            if imp.is_relative or not imp.module:
                continue
            raw = imp.module
            if raw.startswith(("node:", "@/", "~/")):
                continue
            pkg = "/".join(raw.split("/")[:2]) if raw.startswith("@") else raw.split("/")[0]
            if pkg in seen or pkg.lower() in _NODE_BUILTINS or pkg.lower() in declared_pkgs:
                continue
            seen.add(pkg)
            findings.append(
                FindingSchema(
                    file=pf.path,
                    line_start=imp.line,
                    line_end=imp.line,
                    category=FindingCategory.AI_QUALITY,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.60,
                    title=f"Undeclared or potentially hallucinated JS/TS dependency '{pkg}'",
                    description=(
                        f"Package '{raw}' is imported, but '{pkg}' is not declared in package.json "
                        "dependencies, devDependencies, peerDependencies, or optionalDependencies."
                    ),
                    impact="Build or runtime failure in clean installs, or possible hallucinated package name.",
                    evidence=f"Import '{raw}' at line {imp.line}.",
                    recommendation=f"Confirm '{pkg}' is real and add it to package.json, or fix the import path.",
                )
            )
        return findings

    def _check_broken_internal_python_imports(
        self,
        pf: ParsedFileInfo,
        py_module_to_path: dict[str, str],
        files_by_path: dict[str, ParsedFileInfo],
    ) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        for imp in pf.imports:
            if imp.is_relative or not imp.module or not imp.names or "*" in imp.names:
                continue
            if imp.module.split(".")[0] in sys.stdlib_module_names:
                continue
            target_path = py_module_to_path.get(imp.module)
            if not target_path or target_path == pf.path:
                continue
            target = files_by_path.get(target_path)
            if not target or target.syntax_errors or target.path.endswith("__init__.py"):
                continue

            defined = (
                {fn.name for fn in target.functions if not fn.is_method}
                | {cls.name for cls in target.classes}
                | set(target.variables)
                | set(target.exports)
            )
            # Include re-exported imported symbols (e.g., `from x import Foo`).
            for t_imp in target.imports:
                defined.update(t_imp.names)
                if t_imp.module:
                    defined.add(t_imp.module.split(".")[0])

            # Skip if module dynamically defines __getattr__.
            if any(fn.name == "__getattr__" and not fn.is_method for fn in target.functions):
                continue

            for name in imp.names:
                if name in defined or name == "*":
                    continue
                # Might be a submodule import `from pkg import submod`.
                if f"{imp.module}.{name}" in py_module_to_path:
                    continue
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=imp.line,
                        line_end=imp.line,
                        category=FindingCategory.BUG,
                        severity=FindingSeverity.HIGH,
                        confidence=0.88,
                        title=f"Broken or hallucinated import: '{name}' not found in '{imp.module}'",
                        description=(
                            f"'{pf.path}' imports '{name}' from '{imp.module}' ({target_path}), "
                            "but no matching symbol was found in that module."
                        ),
                        impact="Raises ImportError when this module is imported or executed.",
                        evidence=f"from {imp.module} import {name}",
                        recommendation=f"Verify the symbol name in '{target_path}' or implement '{name}'.",
                    )
                )
        return findings


class _PythonAIQualityVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[FindingSchema] = []

    def _snippet(self, line_no: int) -> str:
        return self.lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(self.lines) else ""

    def _add(
        self,
        node: ast.AST,
        category: FindingCategory,
        severity: FindingSeverity,
        confidence: float,
        title: str,
        description: str,
        impact: str,
        recommendation: str,
    ) -> None:
        line = max(getattr(node, "lineno", 1), 1)
        end = max(getattr(node, "end_lineno", line) or line, line)
        self.findings.append(
            FindingSchema(
                file=self.file_path,
                line_start=line,
                line_end=end,
                category=category,
                severity=severity,
                confidence=confidence,
                title=title,
                description=description,
                impact=impact,
                evidence=self._snippet(line),
                recommendation=recommendation,
            )
        )

    def _check_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_method: bool = False) -> None:
        body = list(node.body)
        # Strip leading docstring for body emptiness check.
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]

        # 1. Placeholder / unimplemented body.
        if body and all(_is_placeholder_stmt(stmt) for stmt in body):
            is_not_impl = any(_is_not_implemented_raise(stmt) for stmt in body)
            if not (is_method and node.name.startswith("__") and node.name.endswith("__")):
                self._add(
                    node,
                    FindingCategory.AI_QUALITY,
                    FindingSeverity.MEDIUM if is_not_impl else FindingSeverity.LOW,
                    0.93,
                    f"Incomplete placeholder implementation in '{node.name}()'",
                    (
                        f"Function '{node.name}' only contains placeholder logic "
                        "(pass / ... / NotImplementedError) with no real implementation."
                    ),
                    "Calling this function performs no work or crashes with NotImplementedError.",
                    "Implement the required logic or remove the unused stub.",
                )

        # 2. Trivial passthrough wrapper (unnecessary abstraction).
        if (
            not is_method
            and not node.decorator_list
            and len(body) == 1
            and isinstance(body[0], ast.Return)
            and isinstance(body[0].value, ast.Call)
            and isinstance(body[0].value.func, ast.Name)
            and not body[0].value.keywords
        ):
            param_names = [a.arg for a in node.args.args]
            call_args = [a.id for a in body[0].value.args if isinstance(a, ast.Name)]
            if param_names and len(call_args) == len(param_names) and call_args == param_names:
                callee = body[0].value.func.id
                if callee != node.name:
                    self._add(
                        node,
                        FindingCategory.AI_QUALITY,
                        FindingSeverity.INFO,
                        0.72,
                        f"Unnecessary passthrough wrapper '{node.name}()' -> '{callee}()'",
                        f"'{node.name}' forwards its arguments verbatim to '{callee}' without adding validation or behavior.",
                        "Adds unnecessary indirection and cognitive overhead.",
                        f"Consider calling '{callee}' directly unless '{node.name}' forms a public compatibility boundary.",
                    )

        # 3. async def that never uses await / async for / async with.
        if isinstance(node, ast.AsyncFunctionDef):
            is_route = any(
                any(h in ast.unparse(d).lower() for h in _ROUTE_DECORATOR_HINTS)
                for d in node.decorator_list
            )
            has_async_op = any(
                isinstance(sub, (ast.Await, ast.AsyncFor, ast.AsyncWith))
                for sub in ast.walk(node)
            )
            if not has_async_op and not is_route and body and not all(_is_placeholder_stmt(s) for s in body):
                self._add(
                    node,
                    FindingCategory.AI_QUALITY,
                    FindingSeverity.LOW,
                    0.82,
                    f"Async function '{node.name}()' contains no 'await'",
                    f"'{node.name}' is declared async but never awaits an awaitable or uses async context/iteration.",
                    "Misleading async interface forces callers to await synchronous code.",
                    "Remove `async` if the function is synchronous, or await the intended async I/O call.",
                )

        # 4. Excessive control-flow nesting depth (>= 4).
        max_depth = _max_nesting_depth(node)
        if max_depth >= 4:
            self._add(
                node,
                FindingCategory.AI_QUALITY,
                FindingSeverity.MEDIUM,
                0.86,
                f"Deeply nested control flow in '{node.name}()' (depth {max_depth})",
                f"Function '{node.name}' nests conditionals/loops {max_depth} levels deep.",
                "Reduces readability and hides subtle edge-case bugs.",
                "Refactor with early returns (guard clauses) or extract focused helper functions.",
            )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_func(node, is_method=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_func(node, is_method=False)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        methods = [item for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))]
        non_init = [m for m in methods if m.name != "__init__"]
        # Over-engineered single-method class with no inheritance.
        if not node.bases and not node.decorator_list and len(non_init) == 1 and len(methods) <= 2:
            self._add(
                node,
                FindingCategory.AI_QUALITY,
                FindingSeverity.INFO,
                0.70,
                f"Possible unnecessary class abstraction '{node.name}'",
                f"Class '{node.name}' has no base classes and exposes only a single non-init method '{non_init[0].name}()'.",
                "May add boilerplate without providing meaningful encapsulation or state.",
                "Consider replacing with a simple module-level function if no persistent state is needed.",
            )
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._check_func(item, is_method=True)
            else:
                self.visit(item)

    def visit_Call(self, node: ast.Call) -> None:
        # Missing timeout= on requests / httpx network calls.
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in _HTTP_CLIENTS
            and node.func.attr in _HTTP_METHODS
        ):
            has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
            if not has_timeout:
                client = node.func.value.id
                method = node.func.attr
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.MEDIUM,
                    0.90,
                    f"HTTP call '{client}.{method}()' missing explicit timeout",
                    f"Calling `{client}.{method}()` without a `timeout=` argument can hang indefinitely on stalled servers.",
                    "Worker threads or async tasks may block forever under network failures.",
                    f"Pass an explicit timeout (e.g., `{client}.{method}(..., timeout=10)`).",
                )
        self.generic_visit(node)


def _is_placeholder_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    return _is_not_implemented_raise(stmt)


def _is_not_implemented_raise(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return False
    exc = stmt.exc
    if isinstance(exc, ast.Name):
        return exc.id == "NotImplementedError"
    if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name):
        return exc.func.id == "NotImplementedError"
    return False


def _max_nesting_depth(node: ast.AST) -> int:
    nesting_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)

    def _walk_depth(curr: ast.AST, depth: int) -> int:
        best = depth
        for child in ast.iter_child_nodes(curr):
            # Don't descend into nested function definitions.
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            next_depth = depth + 1 if isinstance(child, nesting_types) else depth
            # Exclude `elif` chained on `orelse` from artificially inflating depth.
            if isinstance(curr, ast.If) and isinstance(child, ast.If) and curr.orelse == [child]:
                next_depth = depth
            best = max(best, _walk_depth(child, next_depth))
        return best

    return _walk_depth(node, 0)


def _check_redundant_comments_python(lines: list[str], file_path: str) -> list[FindingSchema]:
    """Flag obvious boilerplate comments that trivially restate the next line of code."""
    findings: list[FindingSchema] = []
    redundant_patterns: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"^#\s*return\s+(?:the\s+)?(\w+)\.?$", re.IGNORECASE), r"^return\s+{name}\b"),
        (re.compile(r"^#\s*increment\s+(\w+)\.?$", re.IGNORECASE), r"^{name}\s*\+=\s*1\b"),
        (re.compile(r"^#\s*initialize\s+(\w+)\s+to\s+0\.?$", re.IGNORECASE), r"^{name}\s*=\s*0\b"),
    )
    for idx in range(len(lines) - 1):
        comment = lines[idx].strip()
        next_line = lines[idx + 1].strip()
        if not comment.startswith("#") or not next_line:
            continue
        for c_re, code_tmpl in redundant_patterns:
            m = c_re.match(comment)
            if not m:
                continue
            ident = re.escape(m.group(1))
            if re.match(code_tmpl.format(name=ident), next_line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx + 1,
                        line_end=idx + 2,
                        category=FindingCategory.AI_QUALITY,
                        severity=FindingSeverity.INFO,
                        confidence=0.70,
                        title="Redundant comment restates self-explanatory code",
                        description="This comment repeats what the immediately following statement already expresses clearly.",
                        impact="Adds visual noise without explaining intent or trade-offs.",
                        evidence=f"{comment} / {next_line}"[:200],
                        recommendation="Remove the redundant comment or replace it with a 'why' explanation.",
                    )
                )
                break
    return findings


def _collect_internal_python_roots(context_map: RepositoryContextMap) -> set[str]:
    roots: set[str] = set()
    for pf in context_map.files:
        if not pf.path.endswith(".py"):
            continue
        parts = pf.path.split("/")
        if len(parts) == 1:
            roots.add(parts[0].removesuffix(".py"))
        else:
            roots.add(parts[0])
            # Also handle nested `src/` or `app/` layouts like `backend/app/foo.py`.
            for part in parts[:-1]:
                if part not in {"tests", "test"}:
                    roots.add(part)
    return roots


def _build_python_target_map(context_map: RepositoryContextMap) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for pf in context_map.files:
        if not pf.path.endswith(".py"):
            continue
        parts = pf.path.split("/")
        stem = parts[-1].removesuffix(".py")
        mod_parts = parts[:-1] if stem == "__init__" else [*parts[:-1], stem]
        if not mod_parts:
            continue
        mapping[".".join(mod_parts)] = pf.path
        for start in range(1, len(mod_parts)):
            mapping.setdefault(".".join(mod_parts[start:]), pf.path)
    return mapping


_ENV_VAR_ASSIGN_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:process\.env|import\.meta\.env)\b"
    r"|\b([A-Za-z_]\w*)\s*=\s*(?:os\.getenv\(|os\.environ(?:\.get\(|\[))"
)
_AUTH_VAR_RE = re.compile(r"\b(?:bearer|token|basic)\s+\$\{([A-Za-z_$][\w$]*)\}", re.IGNORECASE)
_LLM_MAX_UNCORROBORATED_CONFIDENCE = 0.72
_TOKEN_CLAIM_KEYWORDS = ("token", "secret", "credential", "api key", "apikey", "hardcoded", "authorization", "bearer")


def _extract_env_sourced_vars(source_text: str) -> set[str]:
    names: set[str] = set()
    for m in _ENV_VAR_ASSIGN_RE.finditer(source_text):
        name = m.group(1) or m.group(2)
        if name:
            names.add(name)
    return names


_MISSING_ERROR_HANDLING_RE = re.compile(
    r"without error handling|no error handling|missing error handling|"
    r"missing try[/ -]?catch|not wrapped in (?:a )?try|unhandled (?:promise )?rejection|"
    r"does not (?:include|have) error handling|do not include error handling|"
    r"lacks error handling",
    re.IGNORECASE,
)


def _is_line_inside_try_catch(source_text: str, file_path: str, line_no: int) -> bool:
    """AST-based check: return True if `line_no` (1-indexed) is inside a try/catch or try/except body."""
    if not source_text or line_no < 1:
        return False

    ext = Path(file_path).suffix.lower()
    lines = source_text.splitlines()
    # Inline promise rejection handler `.catch(...)` on or right after the call.
    win_start = max(0, line_no - 1)
    win_end = min(len(lines), line_no + 4)
    if ".catch(" in "\n".join(lines[win_start:win_end]):
        return True

    if ext == ".py":
        try:
            tree = ast.parse(source_text)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Try) and node.handlers:
                for stmt in node.body:
                    s_start = getattr(stmt, "lineno", 0)
                    s_end = getattr(stmt, "end_lineno", s_start)
                    if s_start <= line_no <= s_end:
                        return True
        return False

    lang_map = {
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".mts": "typescript",
        ".cts": "typescript",
        ".tsx": "tsx",
    }
    lang = lang_map.get(ext)
    if not lang:
        return False

    from app.analyzers.tree_sitter_analyzer import _get_parser

    parser = _get_parser(lang)
    if parser is None:
        return False

    target_row = line_no - 1
    tree = parser.parse(source_text.encode("utf-8", errors="ignore"))

    def _contains_try_with_catch(node) -> bool:
        if node.type == "try_statement":
            body = node.child_by_field_name("body")
            handler = node.child_by_field_name("handler")
            if body is not None and handler is not None and body.start_point[0] <= target_row <= body.end_point[0]:
                return True
        for child in node.children:
            if child.start_point[0] <= target_row <= child.end_point[0] and _contains_try_with_catch(child):
                return True
        return False

    return _contains_try_with_catch(tree.root_node)


_DIV_ZERO_CLAIM_RE = re.compile(r"\b(?:division|divide)\s+by\s+zero\b|\bzero\s*division\b", re.IGNORECASE)
_NONE_TYPEERROR_CLAIM_RE = re.compile(
    r"\b(?:typeerror|attributeerror)\b.*\bnone\b|\bwhen\b.*\bis\s+none\b|\bnone\b.*\b(?:typeerror|argument)\b",
    re.IGNORECASE,
)
_PATH_TRAVERSAL_CLAIM_RE = re.compile(r"\bpath\s+traversal\b|\bcwe-22\b", re.IGNORECASE)


def _is_grounded_llm_div_zero_false_positive(
    title: str,
    description: str,
    evidence: str,
    source_lines: list[str],
    line_start: int,
    line_end: int,
) -> bool:
    """Reject LLM division-by-zero claims when an explicit `> 0` / `!= 0` / truthiness guard protects the division."""
    if not source_lines or not _DIV_ZERO_CLAIM_RE.search(f"{title} {description}"):
        return False
    lo = max(0, line_start - 4)
    hi = min(len(source_lines), line_end + 4)
    window = "\n".join(source_lines[lo:hi]) + "\n" + evidence
    div_match = re.search(r"/\s*([A-Za-z_][A-Za-z0-9_]*)", window)
    if div_match:
        denom = re.escape(div_match.group(1))
        guard_patterns = (
            rf"\bif\s+{denom}\s*(?:>|!=|>=)\s*0(?:\.0+)?\b",
            rf"\bif\s+0(?:\.0+)?\s*(?:<|!=|<=)\s*{denom}\b",
            rf"\bif\s+{denom}\s*:",
            rf"\bif\s+not\s+{denom}\s*:",
            rf"\({denom}\s+or\s+[1-9]",
            rf"\bmax\(\s*{denom}\s*,",
        )
        return any(re.search(pat, window) for pat in guard_patterns)
    return False


def _is_grounded_llm_none_ternary_false_positive(
    title: str,
    description: str,
    evidence: str,
    source_lines: list[str],
    line_start: int,
    line_end: int,
) -> bool:
    """Reject LLM TypeError-when-None claims when the line already guards via ternary `if X else None`."""
    if not source_lines or not _NONE_TYPEERROR_CLAIM_RE.search(f"{title} {description}"):
        return False
    lo = max(0, line_start - 2)
    hi = min(len(source_lines), line_end + 2)
    window = "\n".join(source_lines[lo:hi]) + "\n" + evidence
    return bool(
        re.search(r"\bif\s+.+\s+(?:is\s+not\s+None\s+)?else\s+None\b", window)
        or re.search(r"\bif\s+[^:\n]+\s+is\s+not\s+None\b", window)
    )


def _is_grounded_llm_send_from_directory_false_positive(
    title: str,
    description: str,
    evidence: str,
    source_lines: list[str],
    line_start: int,
    line_end: int,
) -> bool:
    """Reject LLM path-traversal claims solely targeting Flask's safe `send_from_directory(config_dir, name)`."""
    if not source_lines or not _PATH_TRAVERSAL_CLAIM_RE.search(f"{title} {description}"):
        return False
    lo = max(0, line_start - 2)
    hi = min(len(source_lines), line_end + 2)
    window = "\n".join(source_lines[lo:hi])
    return bool(
        re.search(r"\bsend_from_directory\(\s*(?:app\.config\[|[A-Z_][A-Z0-9_]*)", window)
        and "file.save(" not in window
    )


def _is_grounded_llm_error_handling_false_positive(
    title: str,
    description: str,
    evidence: str,
    source_text: str,
    file_path: str,
    line_start: int,
) -> bool:
    """Reject LLM claims of 'missing error handling' when the line is already inside a try/catch."""
    combined = f"{title} {description} {evidence}"
    if not _MISSING_ERROR_HANDLING_RE.search(combined):
        return False
    return _is_line_inside_try_catch(source_text, file_path, line_start)


_MISSING_AUTH_RE = re.compile(
    r"\b(?:missing|no|without|lacks?)\s+(?:auth|authentication|authorization|token|login)\b",
    re.IGNORECASE,
)
_CREDENTIAL_EXPOSURE_CLAIM_RE = re.compile(
    r"\b(?:pat|personal access token|api token|bearer|hardcoded|exposed secret|secret exposure|credential exposure|token exposure|api key)\b",
    re.IGNORECASE,
)
_CREDENTIAL_PRESENT_IN_CODE_RE = re.compile(
    r"\b(?:authorization|bearer|token|pat|api[_-]?key|x-api-key|secret|password|passwd|cookie|credential|client[_-]?secret)\b",
    re.IGNORECASE,
)


def _is_grounded_llm_security_false_positive(
    title: str,
    description: str,
    evidence: str,
    source_lines: list[str],
    line_start: int,
    line_end: int,
    env_vars: set[str],
) -> bool:
    """Reject obvious LLM hallucinations on auth headers, env-loaded tokens, and public unauthenticated calls."""
    if not source_lines:
        return False
    combined = f"{title} {description} {evidence}"
    combined_l = combined.lower()
    if not any(kw in combined_l for kw in _TOKEN_CLAIM_KEYWORDS) and not _CREDENTIAL_EXPOSURE_CLAIM_RE.search(combined):
        return False

    lo = max(0, line_start - 4)
    hi = min(len(source_lines), line_end + 4)
    window_text = "\n".join(source_lines[lo:hi])

    # Never drop legitimate "missing authentication / authorization" findings.
    if _MISSING_AUTH_RE.search(f"{title} {description}"):
        return False

    # Claiming PAT/token/secret exposure on a public request that contains zero credentials or auth headers.
    if _CREDENTIAL_EXPOSURE_CLAIM_RE.search(combined) and not _CREDENTIAL_PRESENT_IN_CODE_RE.search(window_text):
        return True

    # Hallucinated Authorization header where the actual lines contain no Authorization header or token variable.
    if "authorization:" in evidence.lower() and "authorization" not in window_text.lower():
        return True

    # Token sent in `Authorization: Bearer ${var}` where `var` comes straight from process.env / os.getenv.
    for match in _AUTH_VAR_RE.finditer(f"{window_text}\n{evidence}"):
        var_name = match.group(1)
        if var_name in env_vars:
            return True

    # Direct inline `process.env.X` / `os.getenv(...)` without a fallback string literal.
    has_env_lookup = "process.env." in window_text or "os.getenv(" in window_text or "os.environ" in window_text
    has_fallback_literal = bool(
        re.search(r"""(?:process\.env\.\w+\s*\|\|\s*|os\.getenv\([^,]+,\s*)['"][^'"]{4,}['"]""", window_text)
    )
    return bool(has_env_lookup and not has_fallback_literal and "hardcod" in combined_l)


_TRUNCATION_CLAIM_RE = re.compile(
    r"\b(?:truncated\s+(?:string|file|code|literal|jsx|tsx)|(?:file|code|output|component)\s+(?:is|appears?|seems?)\s+truncated|incomplete\s+file|cut\s*off|ends?\s+(?:abruptly|prematurely|mid-?(?:string|tag|line|statement))|unexpected\s+end\s+of\s+file)\b",
    re.IGNORECASE,
)
_HOST_BIND_CLAIM_RE = re.compile(
    r"\bunrestricted\s+host|binds?\s+to\s+0\.0\.0\.0|all\s+(?:network\s+)?interfaces\b",
    re.IGNORECASE,
)


def _validate_llm_findings(
    parsed_json: dict | list | None,
    expected_file: str,
    max_lines: int,
    source_text: str = "",
    was_truncated: bool = False,
) -> list[FindingSchema]:
    """Strictly validate LLM-returned JSON findings, tag provenance, and reject hallucinated claims."""
    if not isinstance(parsed_json, dict):
        return []
    raw_list = parsed_json.get("findings")
    if not isinstance(raw_list, list):
        return []

    source_lines = source_text.splitlines() if source_text else []
    env_vars = _extract_env_sourced_vars(source_text) if source_text else set()

    validated: list[FindingSchema] = []
    valid_categories = {c.value for c in FindingCategory}
    valid_severities = {s.value for s in FindingSeverity}

    for item in raw_list[:25]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        description = str(item.get("description") or "").strip()
        if not title or not description:
            continue

        # Never accept a hallucinated file path outside the reviewed bundle.
        raw_file = str(item.get("file") or expected_file).replace("\\", "/")
        if raw_file != expected_file:
            continue

        try:
            line_start = int(item.get("line_start") or 1)
            line_end = int(item.get("line_end") or line_start)
        except (TypeError, ValueError):
            continue
        line_start = max(1, min(line_start, max_lines))
        line_end = max(line_start, min(line_end, max_lines))

        cat_raw = str(item.get("category") or "AI_QUALITY").upper()
        sev_raw = str(item.get("severity") or "MEDIUM").upper()
        category = FindingCategory(cat_raw) if cat_raw in valid_categories else FindingCategory.AI_QUALITY
        severity = FindingSeverity(sev_raw) if sev_raw in valid_severities else FindingSeverity.MEDIUM
        evidence = str(item.get("evidence") or "")[:400]

        if was_truncated and _TRUNCATION_CLAIM_RE.search(f"{title} {description}"):
            continue

        span_text = "\n".join(source_lines[line_start - 1 : min(line_end, len(source_lines))])
        if (
            category == FindingCategory.SECURITY
            and _HOST_BIND_CLAIM_RE.search(f"{title} {description}")
            and ".run(" in span_text
            and "host=" not in span_text
        ):
            continue

        if category == FindingCategory.SECURITY and _is_grounded_llm_security_false_positive(
            title=title,
            description=description,
            evidence=evidence,
            source_lines=source_lines,
            line_start=line_start,
            line_end=line_end,
            env_vars=env_vars,
        ):
            continue

        if _is_grounded_llm_error_handling_false_positive(
            title=title,
            description=description,
            evidence=evidence,
            source_text=source_text,
            file_path=expected_file,
            line_start=line_start,
        ):
            continue

        if _is_grounded_llm_div_zero_false_positive(
            title=title,
            description=description,
            evidence=evidence,
            source_lines=source_lines,
            line_start=line_start,
            line_end=line_end,
        ):
            continue

        if _is_grounded_llm_none_ternary_false_positive(
            title=title,
            description=description,
            evidence=evidence,
            source_lines=source_lines,
            line_start=line_start,
            line_end=line_end,
        ):
            continue

        if category == FindingCategory.SECURITY and _is_grounded_llm_send_from_directory_false_positive(
            title=title,
            description=description,
            evidence=evidence,
            source_lines=source_lines,
            line_start=line_start,
            line_end=line_end,
        ):
            continue

        try:
            confidence = float(item.get("confidence", 0.65))
        except (TypeError, ValueError):
            confidence = 0.65
        # Cap uncorroborated LLM confidence so it is never presented as 100% deterministic certainty.
        confidence = max(0.0, min(confidence, _LLM_MAX_UNCORROBORATED_CONFIDENCE))

        validated.append(
            FindingSchema(
                file=expected_file,
                line_start=line_start,
                line_end=line_end,
                category=category,
                severity=severity,
                confidence=round(confidence, 2),
                title=title[:240],
                description=description[:1500],
                impact=str(item.get("impact") or "")[:600],
                evidence=evidence,
                recommendation=str(item.get("recommendation") or "")[:800],
                auto_fix_available=bool(item.get("auto_fix_available", False)),
                detection_sources=["AI_LLM_REVIEW"],
            )
        )
    return validated
