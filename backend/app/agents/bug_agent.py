"""Agent 2: Bug Detection Agent (Deterministic AST, Tree-sitter & Static Analysis).

Covers categories A-H from the CodeSentinel AI architecture:
A. Syntax errors
B. Logical / boundary condition errors
C. Runtime errors (division by zero, mutable defaults, eval/exec)
D. Null / None handling (unsafe .get()/.find() chaining, == None)
E. Exception handling (bare except, silent pass/continue)
F. Performance bugs (O(n*m) nested loops comparing elements)
G. Concurrency bugs (unsynchronized mutation of global state)
H. API / contract hints (suspicious patterns in route handlers)
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from app.analyzers.static_analyzer import run_static_analysis
from app.schemas.analysis import ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity
from app.schemas.repository import ParsedFileInfo, RepositoryContextMap

_LOCK_HINTS = ("lock", "semaphore", "mutex", "rlock")


class BugDetectionAgent:
    """Deterministic bug detector combining AST checks, JS/TS checks, and static linters."""

    def analyze(
        self,
        repo_root: Path,
        context_map: RepositoryContextMap,
        run_linters: bool = True,
    ) -> tuple[list[FindingSchema], list[ToolExecutionStatus]]:
        findings: list[FindingSchema] = []
        tool_statuses: list[ToolExecutionStatus] = []

        # 1. Surface syntax errors already captured during Phase 1 parsing.
        env_defaults = _load_env_example_values(repo_root)
        for pf in context_map.files:
            findings.extend(
                FindingSchema(
                    file=pf.path,
                    line_start=max(err.line, 1),
                    line_end=max(err.line, 1),
                    category=FindingCategory.SYNTAX,
                    severity=FindingSeverity.CRITICAL,
                    confidence=1.0,
                    title=f"Syntax error: {err.message}",
                    description=f"Parser ({pf.parser_used}) could not parse {pf.path} at line {err.line}: {err.message}.",
                    impact="The file will fail to compile, import, or execute.",
                    evidence=f"Line {err.line}, column {err.column}: {err.message}",
                    recommendation="Fix the syntax error before running further analysis or tests.",
                    auto_fix_available=False,
                )
                for err in pf.syntax_errors
            )

            is_template = pf.path.lower().endswith((".html", ".htm", ".jinja", ".jinja2"))
            if not is_template and pf.role not in {"source", "test"}:
                continue

            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                source = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if is_template:
                findings.extend(_analyze_html_template_bugs(repo_root, source, pf.path))
            elif pf.language == "python" and not pf.syntax_errors:
                findings.extend(self._analyze_python_ast(source, pf))
            elif pf.language in {"javascript", "typescript", "tsx"}:
                findings.extend(self._analyze_js_ts(source, pf, env_defaults=env_defaults))

        # 2. Run external deterministic static analyzers (Ruff / optional Semgrep).
        if run_linters:
            has_python = "python" in context_map.languages
            static_res = run_static_analysis(repo_root, has_python=has_python)
            findings.extend(static_res.findings)
            tool_statuses.extend(static_res.tool_statuses)

        # 3. Record built-in AST detector execution status.
        tool_statuses.insert(
            0,
            ToolExecutionStatus(
                tool="codesentinel-ast-bugs",
                available=True,
                ran=True,
                version="0.2.0",
                findings_count=sum(
                    1
                    for f in findings
                    if not f.title.startswith("[")
                ),
            ),
        )

        return findings, tool_statuses

    def _analyze_python_ast(self, source: str, pf: ParsedFileInfo) -> list[FindingSchema]:
        try:
            tree = ast.parse(source, filename=pf.path)
        except SyntaxError:
            return []

        lines = source.splitlines()
        findings: list[FindingSchema] = []
        visitor = _PythonBugVisitor(pf.path, lines, is_test=(pf.role == "test"))
        visitor.visit(tree)
        findings.extend(visitor.findings)
        return findings

    def _analyze_js_ts(
        self,
        source: str,
        pf: ParsedFileInfo,
        env_defaults: dict[str, str] | None = None,
    ) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        lines = source.splitlines()

        empty_catch_re = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
        eval_re = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "/*", "*")):
                continue

            if empty_catch_re.search(line):
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.BUG,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.92,
                        title="Empty catch block swallows errors silently",
                        description="Exceptions caught here are discarded with no logging, rethrow, or fallback handling.",
                        impact="Failures become invisible, making debugging and incident recovery difficult.",
                        evidence=stripped[:200],
                        recommendation="Log the error with context (e.g., console.warn) and preserve safe fallback behavior — only rethrow if the operation is critical.",
                    )
                )

            if eval_re.search(line):
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        confidence=0.94,
                        title="Unsafe dynamic code execution (eval / new Function)",
                        description="Dynamic code execution can lead to arbitrary code execution if input is untrusted.",
                        impact="Severe remote code execution / XSS risk.",
                        evidence=stripped[:200],
                        recommendation="Replace eval/new Function with safe parsing (e.g., JSON.parse) or explicit dispatch.",
                    )
                )

            # Use Tree-sitter AST for loose equality & nested loops so strings, URLs, and regex literals never trigger FPs.
        findings.extend(_analyze_js_ts_ast_bugs(source, pf, lines))

        # Contradictory catch block: comment says "continue" / "ignore" / "non-critical" yet body executes `throw`.
        for catch_m in re.finditer(r"\bcatch\s*(?:\([^)]*\))?\s*\{([^}]{0,600})\}", source):
            body = catch_m.group(1)
            if re.search(r"//[^\n]*(?:continue|ignore|non-critical|fallback|optional)", body, re.IGNORECASE) and re.search(r"\bthrow\s+", body):
                line_no = source[: catch_m.start()].count("\n") + 1
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=line_no,
                        line_end=line_no + body.count("\n"),
                        category=FindingCategory.BUG,
                        severity=FindingSeverity.HIGH,
                        confidence=0.90,
                        title="Catch block comment says continue/ignore but code throws",
                        description="The comment inside this catch block indicates errors should be ignored/non-critical, yet the code throws an exception instead.",
                        impact="Breaks optional/fallback execution paths and triggers unexpected 500 errors or unhandled rejections.",
                        evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else "catch { throw ... }",
                        recommendation="Remove the `throw` and continue safely (logging if helpful), or update the logic and comment to match intended behavior.",
                    )
                )

        # `parseFloat(x) < N` without `isNaN`/`Number.isFinite` lets `NaN` bypass validation (`NaN < 100 === false`).
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "/*", "*")):
                continue
            if re.search(r"\bparseFloat\([^)]+\)\s*(?:<|<=|>|>=)\s*\d+", line):
                lo = max(0, idx - 3)
                hi = min(len(lines), idx + 2)
                window = "\n".join(lines[lo:hi])
                if not re.search(r"\b(?:isNaN|Number\.isNaN|Number\.isFinite|isFinite)\b", window):
                    findings.append(
                        FindingSchema(
                            file=pf.path,
                            line_start=idx,
                            line_end=idx,
                            category=FindingCategory.BUG,
                            severity=FindingSeverity.MEDIUM,
                            confidence=0.84,
                            title="parseFloat() comparison does not guard against NaN",
                            description="If the input is non-numeric, `parseFloat()` returns `NaN`, and every `<`/`<=`/`>`/`>=` comparison evaluates to `false`, bypassing validation.",
                            impact="Invalid strings like `'abc'` can pass minimum/maximum checks and fail or store `NaN` downstream.",
                            evidence=stripped[:200],
                            recommendation="Parse once into a variable and validate `Number.isFinite(val)` before comparing bounds.",
                        )
                    )

        # Check env-var literal case mismatch vs `.env.example` (e.g., `CASHFREE_ENV=production` vs `=== 'PRODUCTION'`).
        if env_defaults:
            env_cmp_re = re.compile(
                r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.env\.([A-Z0-9_]+)\b"""
            )
            env_vars: dict[str, str] = {m.group(1): m.group(2) for m in env_cmp_re.finditer(source)}
            for idx, line in enumerate(lines, start=1):
                for cmp_m in re.finditer(
                    r"""\b(process\.env\.([A-Z0-9_]+)|([A-Za-z_$][\w$]*))\s*===\s*['"]([A-Za-z0-9_-]+)['"]""",
                    line,
                ):
                    env_name = cmp_m.group(2) or env_vars.get(cmp_m.group(3) or "")
                    cmp_val = cmp_m.group(4)
                    if not env_name or env_name not in env_defaults:
                        continue
                    doc_val = env_defaults[env_name]
                    if doc_val != cmp_val and doc_val.lower() == cmp_val.lower():
                        findings.append(
                            FindingSchema(
                                file=pf.path,
                                line_start=idx,
                                line_end=idx,
                                category=FindingCategory.BUG,
                                severity=FindingSeverity.HIGH,
                                confidence=0.92,
                                title=f"Case mismatch comparing {env_name} against '{cmp_val}'",
                                description=(
                                    f"`.env.example` sets `{env_name}={doc_val}`, but this code compares it case-sensitively "
                                    f"against `'{cmp_val}'`. Production configuration may silently fall into the wrong branch."
                                ),
                                impact="Can route live traffic/payments to sandbox or disable production behavior silently.",
                                evidence=line.strip()[:200],
                                recommendation=f"Normalize with `.toUpperCase()` / `.toLowerCase()` before comparing `{env_name}`.",
                            )
                        )

        return findings


class _PythonBugVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str], is_test: bool = False) -> None:
        self.file_path = file_path
        self.lines = lines
        self.is_test = is_test
        self.findings: list[FindingSchema] = []
        self._current_func_source: str = ""
        self._loop_depth = 0
        self._outer_loop_line = 0

    def _snippet(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return self.lines[line_no - 1].strip()[:200]
        return ""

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
        end_line: int | None = None,
    ) -> None:
        line = getattr(node, "lineno", 1)
        last = end_line or getattr(node, "end_lineno", line) or line
        self.findings.append(
            FindingSchema(
                file=self.file_path,
                line_start=max(line, 1),
                line_end=max(last, line, 1),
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

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_source = self._current_func_source
        try:
            self._current_func_source = ast.unparse(node).lower()
        except Exception:
            self._current_func_source = ""

        # C. Mutable default arguments
        all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for default in all_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.HIGH,
                    0.97,
                    f"Mutable default argument in function '{node.name}'",
                    "Default list/dict/set values are created once at function definition time and shared across calls.",
                    "State leaks silently between invocations, causing hard-to-reproduce bugs.",
                    "Use `None` as the default value and initialize the container inside the function body.",
                    end_line=node.lineno,
                )
                break

        # C. Unchecked division by a parameter (e.g., `def divide(a, b): return a / b`) — current scope only!
        param_names = {
            a.arg
            for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
            if a.arg not in {"self", "cls"}
        }
        guarded_vars = _collect_zero_guarded_vars(node)
        def _iter_same_scope(parent: ast.AST):
            for ch in ast.iter_child_nodes(parent):
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                yield ch
                yield from _iter_same_scope(ch)

        for child in _iter_same_scope(node):
            if isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                if isinstance(child.right, ast.Constant) and child.right.value == 0:
                    self._add(
                        child,
                        FindingCategory.BUG,
                        FindingSeverity.CRITICAL,
                        1.0,
                        "Literal division by zero",
                        "Dividing or taking modulo by literal 0 always raises ZeroDivisionError.",
                        "Guaranteed runtime crash when this code path executes.",
                        "Fix the denominator or guard the calculation before dividing.",
                    )
                elif (
                    not self.is_test
                    and isinstance(child.right, ast.Name)
                    and child.right.id in param_names
                    and child.right.id not in guarded_vars
                    and not (
                        isinstance(child.op, ast.Div)
                        and any(tok in child.right.id.lower() for tok in ("path", "dir", "file", "name", "folder"))
                    )
                    and not (isinstance(child.op, ast.Mod) and isinstance(child.left, ast.Constant) and isinstance(child.left.value, str))
                ):
                    denom = child.right.id
                    self._add(
                        child,
                        FindingCategory.BUG,
                        FindingSeverity.MEDIUM,
                        0.76,
                        f"Potential division by zero on parameter '{denom}'",
                        f"Parameter '{denom}' is used as a denominator in '{node.name}' without an obvious zero check.",
                        "Raises ZeroDivisionError if a caller passes 0 or 0.0.",
                        f"Validate `if {denom} == 0: raise ValueError(...)` or handle zero explicitly before dividing.",
                    )

        # G. Unsynchronized mutation of global variables
        global_names: set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, ast.Global):
                global_names.update(stmt.names)
        if global_names and not any(h in self._current_func_source for h in _LOCK_HINTS):
            mutated: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, ast.AugAssign) and isinstance(child.target, ast.Name) and child.target.id in global_names:
                    mutated.add(child.target.id)
                elif isinstance(child, ast.Assign):
                    for t in child.targets:
                        if isinstance(t, ast.Name) and t.id in global_names:
                            mutated.add(t.id)
            if mutated:
                names = ", ".join(sorted(mutated))
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.MEDIUM,
                    0.78,
                    f"Unsynchronized mutation of global state ({names})",
                    f"Function '{node.name}' modifies global variable(s) ({names}) without apparent locking.",
                    "Concurrent threads or async tasks can cause race conditions and lost updates.",
                    "Avoid mutable global state or protect mutations with a threading.Lock / asyncio.Lock.",
                    end_line=node.lineno,
                )

        self.generic_visit(node)
        self._current_func_source = prev_source

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        is_bare = node.type is None
        is_base_exc = isinstance(node.type, ast.Name) and node.type.id == "BaseException"
        body_swallows = all(isinstance(stmt, (ast.Pass, ast.Continue)) or _is_ellipsis(stmt) for stmt in node.body)

        if is_bare and body_swallows:
            self._add(
                node,
                FindingCategory.BUG,
                FindingSeverity.HIGH,
                0.98,
                "Bare 'except:' silently swallows all exceptions",
                "A bare except clause with pass/continue catches even KeyboardInterrupt and SystemExit and discards all errors.",
                "Real bugs, payment/IO failures, and shutdown signals go completely unnoticed.",
                "Catch specific exception types and log or handle the failure explicitly.",
            )
        elif is_bare:
            self._add(
                node,
                FindingCategory.BUG,
                FindingSeverity.HIGH,
                0.95,
                "Bare 'except:' catches system-exiting exceptions",
                "Bare except intercepts BaseException subclasses including KeyboardInterrupt and SystemExit.",
                "Makes debugging harder and can prevent clean process termination.",
                "Replace bare `except:` with `except Exception as exc:` or a narrower exception type.",
            )
        elif body_swallows:
            exc_name = ast.unparse(node.type) if node.type else "Exception"
            self._add(
                node,
                FindingCategory.BUG,
                FindingSeverity.MEDIUM,
                0.86,
                f"Exception handler for '{exc_name}' silently discards error",
                "The except block contains only pass/continue/ellipsis with no logging or recovery.",
                "Unexpected failures may be hidden during production execution.",
                "Log the exception with context or re-raise if the error cannot be safely ignored.",
            )
        elif is_base_exc:
            self._add(
                node,
                FindingCategory.BUG,
                FindingSeverity.MEDIUM,
                0.85,
                "Catching overly broad 'BaseException'",
                "Catching BaseException intercepts KeyboardInterrupt, SystemExit, and GeneratorExit.",
                "Can interfere with process shutdown and cancellation.",
                "Catch `Exception` or a specific exception subclass instead.",
            )

        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        # B. Always-equal/self-comparison check (`x == x`, `x != x`)
        if len(node.ops) == 1 and len(node.comparators) == 1:
            op = node.ops[0]
            left_src = ast.unparse(node.left)
            right_src = ast.unparse(node.comparators[0])

            if left_src == right_src and isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.Gt, ast.Is, ast.IsNot)):
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.HIGH,
                    0.95,
                    f"Suspicious self-comparison: '{left_src}' compared to itself",
                    f"Comparing '{left_src}' against itself is almost always a typo or always-constant condition.",
                    "Logic branch may always evaluate to True or False.",
                    "Verify the intended variable or expression on the right-hand side.",
                )

            # B. Common off-by-one boundary hint (`age > 18`)
            if (
                isinstance(op, ast.Gt)
                and isinstance(node.left, ast.Name)
                and "age" in node.left.id.lower()
                and isinstance(node.comparators[0], ast.Constant)
                and node.comparators[0].value == 18
            ):
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.MEDIUM,
                    0.80,
                    "Possible off-by-one boundary condition (`age > 18`)",
                    "Using `>` excludes age 18 itself; if 18 is meant to be included, `>=` is required.",
                    "Users aged exactly 18 are rejected by this check.",
                    "Verify the specification and change `>` to `>=` if the boundary is inclusive.",
                )

            # D. Comparing with None using == / !=
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(node.comparators[0], ast.Constant) and node.comparators[0].value is None:
                op_hint = "is None" if isinstance(op, ast.Eq) else "is not None"
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.LOW,
                    0.90,
                    f"Use '{op_hint}' instead of equality comparison with None",
                    "Custom `__eq__` implementations can alter equality behavior when comparing to None.",
                    "Can produce unexpected results with custom objects or ORM columns.",
                    f"Replace with `{left_src} {op_hint}` (unless building a SQLAlchemy filter expression).",
                )

        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        # B. Duplicate conditions in if / elif chain
        seen_conditions: set[str] = set()
        curr: ast.AST | None = node
        while isinstance(curr, ast.If):
            cond_src = ast.unparse(curr.test)
            if cond_src in seen_conditions:
                self._add(
                    curr,
                    FindingCategory.BUG,
                    FindingSeverity.HIGH,
                    0.96,
                    f"Duplicate condition in if/elif chain: '{cond_src}'",
                    "This branch repeats an earlier condition and is therefore unreachable.",
                    "Dead branch indicates a likely copy-paste or logical mistake.",
                    "Fix the condition expression or remove the duplicate branch.",
                    end_line=curr.lineno,
                )
            else:
                seen_conditions.add(cond_src)
            if len(curr.orelse) == 1 and isinstance(curr.orelse[0], ast.If):
                curr = curr.orelse[0]
            else:
                break
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # C. eval / exec usage
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            self._add(
                node,
                FindingCategory.SECURITY,
                FindingSeverity.CRITICAL,
                0.95,
                f"Dangerous call to built-in '{node.func.id}()'",
                f"Using '{node.func.id}()' executes arbitrary code and is a critical security risk on untrusted input.",
                "Remote code execution if any part of the argument is influenced by user input.",
                "Use safe alternatives such as `ast.literal_eval()`, `json.loads()`, or explicit dispatch tables.",
            )

        # D. Chaining method/attribute directly on dict.get(...) without None guard
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            inner = node.func.value
            if isinstance(inner.func, ast.Attribute) and inner.func.attr == "get":
                receiver = ast.unparse(inner.func.value).lower().rsplit(".", 1)[-1]
                is_http_client = receiver in {"requests", "httpx", "client", "session", "self_client", "api", "http"}
                # Skip HTTP `.get(url)` calls and safe calls with a non-None literal default like `.get("k", "").upper()`
                has_safe_default = (
                    len(inner.args) >= 2
                    and not (isinstance(inner.args[1], ast.Constant) and inner.args[1].value is None)
                )
                if not is_http_client and not has_safe_default:
                    self._add(
                        node,
                        FindingCategory.BUG,
                        FindingSeverity.MEDIUM,
                        0.82,
                        f"Possible AttributeError chaining '.{node.func.attr}()' on '.get()'",
                        "`.get()` returns None when the key is missing; calling a method directly on its result raises AttributeError.",
                        "Runtime crash when the dictionary key is absent or maps to None.",
                        "Provide a non-None default value (e.g., `.get(key, '')`) or check for None before calling the method.",
                    )

        # C. `os.makedirs(os.path.dirname(path), ...)` crashes on flat filenames (dirname == "").
        call_src = ast.unparse(node.func)
        if call_src in {"os.makedirs", "makedirs"} and node.args:
            first_src = ast.unparse(node.args[0])
            if ("os.path.dirname(" in first_src or "dirname(" in first_src) and " or " not in first_src:
                self._add(
                    node,
                    FindingCategory.BUG,
                    FindingSeverity.MEDIUM,
                    0.91,
                    "os.makedirs(os.path.dirname(...)) fails on flat filenames",
                    "`os.path.dirname('model.h5')` returns an empty string `''`, causing `os.makedirs('', exist_ok=True)` to raise `FileNotFoundError`.",
                    "Runtime crash when a caller passes a filename without a directory prefix.",
                    "Guard with `parent = os.path.dirname(path)` and `if parent: os.makedirs(parent, exist_ok=True)` (or `os.makedirs(parent or '.', exist_ok=True)`).",
                )

        # D. Flask `data = request.get_json(silent=True) or {}; data.get('k', '').strip()` crashes if JSON is a list or field is null/non-string.
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"strip", "lower", "upper", "split", "replace"}:
            val = node.func.value
            if (
                isinstance(val, ast.Call)
                and isinstance(val.func, ast.Attribute)
                and val.func.attr == "get"
                and isinstance(val.func.value, ast.Name)
            ):
                dict_var = val.func.value.id
                if f"{dict_var.lower()} = request.get_json" in self._current_func_source and f"isinstance({dict_var.lower()}, dict)" not in self._current_func_source:
                    self._add(
                        node,
                        FindingCategory.BUG,
                        FindingSeverity.MEDIUM,
                        0.84,
                        f"Unchecked JSON payload type before '{dict_var}.get(...).{node.func.attr}()'",
                        "`request.get_json()` can return a JSON list or a key mapped to `null`/number/object, causing `AttributeError` when calling `.get()` or string methods directly.",
                        "Malformed JSON requests can trigger unhandled HTTP 500 errors.",
                        f"Verify `isinstance({dict_var}, dict)` and check `isinstance(val, str)` before calling `.{node.func.attr}()`.",
                    )

        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        # F. Nested loop matching O(n * m)
        is_outer = self._loop_depth == 0
        if is_outer:
            self._outer_loop_line = node.lineno
        self._loop_depth += 1
        if self._loop_depth == 2 and _contains_equality_compare(node):
            self.findings.append(
                FindingSchema(
                    file=self.file_path,
                    line_start=max(self._outer_loop_line or node.lineno, 1),
                    line_end=max(node.end_lineno or node.lineno, node.lineno, 1),
                    category=FindingCategory.OPTIMIZATION,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.85,
                    title="Nested loop performs equality matching (O(n * m))",
                    description="An inner loop compares values against the outer loop item, causing quadratic time complexity.",
                    impact="Performance degrades rapidly as either collection grows.",
                    evidence=self._snippet(node.lineno),
                    recommendation="Pre-index one collection in a dictionary or set for O(1) average lookup time.",
                )
            )
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        is_outer = self._loop_depth == 0
        if is_outer:
            self._outer_loop_line = node.lineno
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1


_BROKEN_JINJA_REPLACE_RE = re.compile(
    r"""replace\(\s*(['"])([^'"]+)\1\s*,\s*(['"])<([a-z][a-z0-9]*)(?:\s[^>]*)?>\3\s*\)\s*\|\s*replace\(\s*\1\2\1\s*,\s*(['"])</\4>\5\s*\)""",
    re.IGNORECASE,
)
_LATEX_DELIM_RE = re.compile(r"\\\(|\\\[")
_EXTENDS_RE = re.compile(r"""\{%\s*extends\s+(['"])([^'"]+)\1\s*%\}""")
_RAW_MD_BOLD_RE = re.compile(r"\*\*[A-Za-z][A-Za-z0-9 _-]{1,40}\*\*")


def _template_has_math_library(repo_root: Path, source: str, file_path: str) -> bool:
    low = source.lower()
    if "mathjax" in low or "katex" in low:
        return True
    ext_match = _EXTENDS_RE.search(source)
    if ext_match:
        parent_name = ext_match.group(2)
        parent_path = (repo_root / Path(file_path).parent / parent_name).resolve()
        if parent_path.is_file() and parent_path.is_relative_to(repo_root.resolve()):
            try:
                p_low = parent_path.read_text(encoding="utf-8", errors="ignore").lower()
                return "mathjax" in p_low or "katex" in p_low
            except OSError:
                return False
    return False


def _analyze_html_template_bugs(repo_root: Path, source: str, file_path: str) -> list[FindingSchema]:
    """Detect deterministic HTML/Jinja2 rendering bugs (unclosed replace tags, unrendered LaTeX, raw markdown)."""
    findings: list[FindingSchema] = []
    lines = source.splitlines()
    has_math = _template_has_math_library(repo_root, source, file_path) if _LATEX_DELIM_RE.search(source) else True
    latex_reported = False
    in_script_or_style = False

    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if "<script" in low or "<style" in low:
            if "</script>" not in low and "</style>" not in low:
                in_script_or_style = True
            continue
        if in_script_or_style:
            if "</script>" in low or "</style>" in low:
                in_script_or_style = False
            continue

        # 1. Broken chained Jinja2 `replace('**', '<strong>') | replace('**', '</strong>')`
        rep_match = _BROKEN_JINJA_REPLACE_RE.search(line)
        if rep_match:
            token, tag = rep_match.group(2), rep_match.group(4)
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=idx,
                    line_end=idx,
                    category=FindingCategory.BUG,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.96,
                    title=f"Broken Jinja2 chained replace emits unclosed '<{tag}>' tags",
                    description=(
                        f"The first `replace('{token}', '<{tag}>')` replaces ALL occurrences of '{token}', "
                        f"so the second `replace('{token}', '</{tag}>')` never matches and leaves unclosed `<{tag}>` tags in the DOM."
                    ),
                    impact="Corrupts page formatting and bolds/styles all subsequent elements until the browser auto-closes the tag.",
                    evidence=line.strip()[:200],
                    recommendation="Parse markdown with a dedicated safe helper (escaping untrusted text first) or use a regex/paired substitution.",
                )
            )

        # 2. Raw LaTeX delimiters without MathJax / KaTeX loaded
        if not has_math and not latex_reported and _LATEX_DELIM_RE.search(line):
            latex_reported = True
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=idx,
                    line_end=idx,
                    category=FindingCategory.BUG,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.90,
                    title="LaTeX math delimiters rendered without MathJax/KaTeX",
                    description="Template contains `\\(...\\)` or `\\[...\\]` math delimiters, but neither MathJax nor KaTeX is loaded in this template or its parent layout.",
                    impact="Users see raw LaTeX markup instead of formatted equations.",
                    evidence=line.strip()[:200],
                    recommendation="Include MathJax or KaTeX in the base template, or replace with plain HTML/Unicode formatting.",
                )
            )

        # 3. Literal markdown bold `**word**` inside HTML body prose (outside Jinja expressions)
        no_jinja = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", "", line)
        no_tags = re.sub(r"<[^>]+>", "", no_jinja)
        if _RAW_MD_BOLD_RE.search(no_tags):
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=idx,
                    line_end=idx,
                    category=FindingCategory.BUG,
                    severity=FindingSeverity.LOW,
                    confidence=0.88,
                    title="Literal markdown '**...**' rendered as raw text in HTML",
                    description="Markdown bold syntax appears directly in HTML body prose and will render as literal asterisks.",
                    impact="Degraded UI polish; users see `**word**` instead of bold text.",
                    evidence=line.strip()[:200],
                    recommendation="Replace `**text**` with `<strong>text</strong>` in the HTML template.",
                )
            )

    return findings


def _analyze_js_ts_ast_bugs(
    source: str,
    pf: ParsedFileInfo,
    lines: list[str],
) -> list[FindingSchema]:
    """Tree-sitter AST checks for JS/TS loose equality, multiline empty catch, and real nested loops."""
    from app.analyzers.tree_sitter_analyzer import _get_parser, _node_text

    findings: list[FindingSchema] = []

    # Always run multiline empty catch regex as a lightweight complement (works even if parser unavailable).
    multiline_catch = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\n\s*\}")
    for match in multiline_catch.finditer(source):
        line_no = source[: match.start()].count("\n") + 1
        findings.append(
            FindingSchema(
                file=pf.path,
                line_start=line_no,
                line_end=line_no + 1,
                category=FindingCategory.BUG,
                severity=FindingSeverity.MEDIUM,
                confidence=0.92,
                title="Empty catch block swallows errors silently",
                description="Exceptions caught here are discarded with no logging, rethrow, or fallback handling.",
                impact="Failures become invisible, making debugging difficult.",
                evidence=match.group(0).replace("\n", " ")[:200],
                recommendation="Log the error with context (e.g., console.warn) and preserve safe fallback behavior — only rethrow if the operation is critical.",
            )
        )

    parser = _get_parser(pf.language)
    if parser is None:
        return findings

    src_bytes = source.encode("utf-8", errors="ignore")
    tree = parser.parse(src_bytes)
    loop_types = {"for_statement", "for_in_statement", "while_statement", "do_statement"}

    def _walk_ast(node, outer_loop_line: int | None, outer_loop_var: str) -> None:
        # 1. True AST `binary_expression` loose equality (`==` / `!=`), never matching strings, URLs, or regex literals.
        if node.type == "binary_expression":
            op_node = node.child_by_field_name("operator")
            left_node = node.child_by_field_name("left")
            right_node = node.child_by_field_name("right")
            if op_node is not None and left_node is not None and right_node is not None:
                op_txt = _node_text(op_node, src_bytes).strip()
                left_txt = _node_text(left_node, src_bytes).strip()
                right_txt = _node_text(right_node, src_bytes).strip()
                if op_txt in {"==", "!="} and left_txt not in {"null", "undefined"} and right_txt not in {"null", "undefined"}:
                    ln = node.start_point[0] + 1
                    findings.append(
                        FindingSchema(
                            file=pf.path,
                            line_start=ln,
                            line_end=node.end_point[0] + 1,
                            category=FindingCategory.BUG,
                            severity=FindingSeverity.LOW,
                            confidence=0.85,
                            title="Loose equality operator (== / !=) used",
                            description="JavaScript loose equality performs implicit type coercion, which can cause subtle bugs.",
                            impact="Values of different types may compare equal unexpectedly (e.g., '0' == false).",
                            evidence=lines[ln - 1].strip()[:200] if 1 <= ln <= len(lines) else _node_text(node, src_bytes)[:200],
                            recommendation="Use strict equality (=== / !==) unless intentional nullish checking is required.",
                        )
                    )

        # 2. Nested loop detection via AST (skip O(N) tree traversal `for (m of section.members)` and tiny string-repeat loops).
        if node.type in loop_types:
            ln = node.start_point[0] + 1
            node_text = _node_text(node, src_bytes)
            header = node_text.splitlines()[0] if node_text else ""
            if outer_loop_line is None:
                var_m = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+(?:of|in)\b", header)
                next_var = var_m.group(1) if var_m else ""
                for child in node.children:
                    _walk_ast(child, ln, next_var)
                return
            is_child_traversal = bool(
                outer_loop_var and re.search(rf"\bof\s+{re.escape(outer_loop_var)}\.[A-Za-z_$]", header)
            )
            is_simple_string_repeat = bool(
                re.fullmatch(r"\s*for\s*\([^)]*\)\s*[A-Za-z_$][\w$]*\s*\+=\s*['\"][^'\"]{1,6}['\"]\s*;?\s*", node_text)
            )
            if not is_child_traversal and not is_simple_string_repeat:
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=outer_loop_line,
                        line_end=ln,
                        category=FindingCategory.OPTIMIZATION,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.78,
                        title="Nested loop detected (potential O(n*m) complexity)",
                        description="A loop nested inside another loop can scale poorly on large inputs.",
                        impact="Execution time grows quadratically as input sizes increase.",
                        evidence=lines[ln - 1].strip()[:200] if 1 <= ln <= len(lines) else header[:200],
                        recommendation="Consider indexing the inner collection with a Map or Set for O(1) lookups.",
                    )
                )
            return

        for child in node.children:
            _walk_ast(child, outer_loop_line, outer_loop_var)

    _walk_ast(tree.root_node, None, "")
    return findings


def _load_env_example_values(repo_root: Path) -> dict[str, str]:
    """Load simple non-comment KEY=VALUE defaults from `.env.example` for mismatch detection."""
    env_file = repo_root / ".env.example"
    if not env_file.is_file():
        return {}
    values: dict[str, str] = {}
    try:
        raw = env_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, rest = stripped.split("=", 1)
        val = rest.split("#", 1)[0].strip().strip("'\"")
        if re.fullmatch(r"[A-Z][A-Z0-9_]+", key.strip()) and val and not val.startswith(("{", "http")):
            values[key.strip()] = val
    return values


def _is_ellipsis(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def _contains_equality_compare(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Compare) and any(isinstance(op, ast.Eq) for op in child.ops):
            return True
    return False


def _collect_zero_guarded_vars(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Identify variable names checked against 0 anywhere in an if/assert/conditional guard."""
    guarded: set[str] = set()
    for node in ast.walk(func_node):
        if isinstance(node, (ast.If, ast.IfExp, ast.Assert)):
            for sub in ast.walk(node.test):
                if isinstance(sub, ast.Compare) and len(sub.ops) == 1 and len(sub.comparators) == 1:
                    op = sub.ops[0]
                    # Only equality/inequality or strict `> 0` guarantee non-zero (not `< 0` alone!).
                    if isinstance(op, (ast.Eq, ast.NotEq, ast.Gt, ast.Is, ast.IsNot)):
                        if isinstance(sub.comparators[0], ast.Constant) and sub.comparators[0].value in (0, 0.0) and isinstance(sub.left, ast.Name):
                            guarded.add(sub.left.id)
                        elif isinstance(sub.left, ast.Constant) and sub.left.value in (0, 0.0) and isinstance(sub.comparators[0], ast.Name):
                            guarded.add(sub.comparators[0].id)
                elif isinstance(sub, ast.UnaryOp) and isinstance(sub.op, ast.Not) and isinstance(sub.operand, ast.Name):
                    guarded.add(sub.operand.id)
                elif isinstance(sub, ast.Name) and node.test is sub:
                    guarded.add(sub.id)
    return guarded
