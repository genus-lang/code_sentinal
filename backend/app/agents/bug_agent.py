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

            if pf.role not in {"source", "test"}:
                continue

            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                source = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if pf.language == "python" and not pf.syntax_errors:
                findings.extend(self._analyze_python_ast(source, pf))
            elif pf.language in {"javascript", "typescript", "tsx"}:
                findings.extend(self._analyze_js_ts(source, pf))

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

    def _analyze_js_ts(self, source: str, pf: ParsedFileInfo) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        lines = source.splitlines()

        empty_catch_re = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
        eval_re = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
        loose_eq_re = re.compile(r"(?<![=!])={2}(?!=)|!(?==)=(?!=)")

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

            # Strip string literals before checking loose equality to avoid false positives in strings/URLs.
            line_no_strings = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", '""', line)
            # Skip null/undefined loose equality idiom (`x == null`, `x != null`).
            if loose_eq_re.search(line_no_strings) and "null" not in line_no_strings and "undefined" not in line_no_strings:
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.BUG,
                        severity=FindingSeverity.LOW,
                        confidence=0.72,
                        title="Loose equality operator (== / !=) used",
                        description="JavaScript loose equality performs implicit type coercion, which can cause subtle bugs.",
                        impact="Values of different types may compare equal unexpectedly (e.g., '0' == false).",
                        evidence=stripped[:200],
                        recommendation="Use strict equality (=== / !==) unless intentional nullish checking is required.",
                    )
                )

        # Multi-line empty catch detection: `catch (...) {\n}`
        multiline_catch = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\n\s*\}")
        for match in multiline_catch.finditer(source):
            line_no = source[: match.start()].count("\n") + 1
            if not any(f.line_start == line_no and "catch" in f.title.lower() for f in findings):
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

        # Simple nested loop check in JS/TS.
        for_depth = 0
        outer_line = 0
        brace_stack: list[bool] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            is_for = bool(re.match(r"^(?:for|while)\s*\(", stripped))
            opens = line.count("{")
            closes = line.count("}")
            if is_for:
                if for_depth == 0:
                    outer_line = idx
                for_depth += 1
                if for_depth == 2:
                    findings.append(
                        FindingSchema(
                            file=pf.path,
                            line_start=outer_line,
                            line_end=idx,
                            category=FindingCategory.OPTIMIZATION,
                            severity=FindingSeverity.MEDIUM,
                            confidence=0.72,
                            title="Nested loop detected (potential O(n*m) complexity)",
                            description="A loop nested inside another loop can scale poorly on large inputs.",
                            impact="Execution time grows quadratically as input sizes increase.",
                            evidence=stripped[:200],
                            recommendation="Consider indexing the inner collection with a Map or Set for O(1) lookups.",
                        )
                    )
            for _ in range(opens):
                brace_stack.append(is_for)
                is_for = False
            for _ in range(closes):
                if brace_stack and brace_stack.pop():
                    for_depth = max(for_depth - 1, 0)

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

        # C. Unchecked division by a parameter (e.g., `def divide(a, b): return a / b`)
        param_names = {a.arg for a in node.args.args if a.arg not in {"self", "cls"}}
        guarded_vars = _collect_zero_guarded_vars(node)
        for child in ast.walk(node):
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
                # Skip safe calls with a non-None literal default like `.get("k", "").upper()`
                has_safe_default = (
                    len(inner.args) >= 2
                    and not (isinstance(inner.args[1], ast.Constant) and inner.args[1].value is None)
                )
                if not has_safe_default:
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
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1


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
                if isinstance(sub, ast.Compare):
                    right_is_zero = any(
                        isinstance(c, ast.Constant) and c.value in (0, 0.0)
                        for c in sub.comparators
                    )
                    if right_is_zero and isinstance(sub.left, ast.Name):
                        guarded.add(sub.left.id)
                elif isinstance(sub, ast.UnaryOp) and isinstance(sub.op, ast.Not) and isinstance(sub.operand, ast.Name):
                    guarded.add(sub.operand.id)
    return guarded
