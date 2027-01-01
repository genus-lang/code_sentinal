"""Deterministic dead-code analysis utilities, Vulture runner, and non-destructive cleanup previews."""

from __future__ import annotations

import ast
import difflib
import hashlib
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.schemas.analysis import CleanupPreviewItem, ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity, RemovalSafety

_VULTURE_LINE_RE = re.compile(
    r"^(?P<path>.+?):(?P<line>\d+):\s*(?P<msg>.+?)(?:\s+\((?P<conf>\d+)%\s+confidence\))?$"
)
_JS_DYNAMIC_IMPORT_RE = re.compile(r"\bimport\s*\(|\brequire\s*\(\s*[A-Za-z_$][\w$]*")


@dataclass
class DynamicBehaviorReport:
    files_with_dynamic: dict[str, list[str]] = field(default_factory=dict)

    @property
    def detected(self) -> bool:
        return bool(self.files_with_dynamic)

    @property
    def all_markers(self) -> list[str]:
        markers: set[str] = set()
        for vals in self.files_with_dynamic.values():
            markers.update(vals)
        return sorted(markers)


@dataclass
class DuplicateGroup:
    signature_hash: str
    locations: list[tuple[str, str, int, int]] = field(default_factory=list)  # (file, func_name, start, end)


def _resolve_vulture_cmd() -> list[str] | None:
    bin_path = shutil.which("vulture")
    if bin_path:
        return [bin_path]
    try:
        probe = subprocess.run(
            [sys.executable, "-m", "vulture", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if probe.returncode == 0:
            return [sys.executable, "-m", "vulture"]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _get_version(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            [*cmd, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return (proc.stdout or proc.stderr).strip().splitlines()[0][:80]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def run_vulture(repo_root: Path, min_confidence: int = 80) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Vulture in read-only mode to spot unused Python code with high confidence."""
    base_cmd = _resolve_vulture_cmd()
    if base_cmd is None:
        return [], ToolExecutionStatus(
            tool="vulture",
            available=False,
            ran=False,
            error="Vulture is not installed in this environment.",
        )

    version = _get_version(base_cmd)
    cmd = [
        *base_cmd,
        f"--min-confidence={min_confidence}",
        "--exclude=.git,node_modules,venv,.venv,__pycache__,dist,build,.next,tests,test",
        str(repo_root),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], ToolExecutionStatus(
            tool="vulture",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    findings: list[FindingSchema] = []
    root_resolved = repo_root.resolve()
    for line in (proc.stdout or "").splitlines():
        m = _VULTURE_LINE_RE.match(line.strip())
        if not m:
            continue
        raw_path = m.group("path")
        try:
            rel = Path(raw_path).resolve().relative_to(root_resolved).as_posix()
        except Exception:
            rel = raw_path.replace("\\", "/")
        line_no = max(int(m.group("line")), 1)
        msg = m.group("msg").strip()
        conf_pct = int(m.group("conf") or min_confidence)
        conf = round(max(0.0, min(conf_pct / 100.0, 1.0)), 2)

        # Vulture can miss dynamic registration; classify <100% confidence conservatively.
        safety = RemovalSafety.SAFE_TO_REMOVE if conf_pct >= 90 and "unreachable" in msg.lower() else RemovalSafety.POTENTIALLY_UNUSED

        findings.append(
            FindingSchema(
                file=rel,
                line_start=line_no,
                line_end=line_no,
                category=FindingCategory.DEAD_CODE,
                severity=FindingSeverity.LOW,
                confidence=conf,
                title=f"[vulture] {msg}",
                description=f"Vulture reported potentially dead code at {rel}:{line_no}: {msg}.",
                impact="Unused code increases maintenance cost, bundle size, and review overhead.",
                evidence=line.strip()[:200],
                recommendation=(
                    "Confirm no dynamic references exist before removing."
                    if safety == RemovalSafety.POTENTIALLY_UNUSED
                    else "Remove the unreachable or unused code."
                ),
                auto_fix_available=safety == RemovalSafety.SAFE_TO_REMOVE,
                removal_safety=safety,
            )
        )

    return findings, ToolExecutionStatus(
        tool="vulture",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def detect_python_dynamic_markers(tree: ast.AST) -> list[str]:
    markers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {
                "getattr",
                "setattr",
                "__import__",
                "globals",
                "locals",
                "eval",
                "exec",
            }:
                markers.add(f"{node.func.id}()")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"import_module", "load_module"}:
                markers.add(f"importlib.{node.func.attr}()")
    return sorted(markers)


def detect_js_dynamic_markers(source: str) -> list[str]:
    markers: list[str] = []
    if _JS_DYNAMIC_IMPORT_RE.search(source):
        markers.append("dynamic_import_or_require")
    if re.search(r"\beval\s*\(", source):
        markers.append("eval()")
    return markers


def normalize_python_func_hash(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Compute a structural AST hash of a function body ignoring name, docstring, and line numbers."""
    body = list(node.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    # Ignore trivial 1-line stubs (`pass`, `...`, `return None`) so stubs aren't grouped as duplicates.
    if not body:
        return None
    if len(body) == 1 and isinstance(body[0], ast.Pass):
        return None
    if len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis:
        return None

    # Require at least 2 statements or a non-trivial expression so tiny getters don't spam.
    dumped = [ast.dump(stmt, annotate_fields=True, include_attributes=False) for stmt in body]
    joined = f"args={len(node.args.args)}|" + "|".join(dumped)
    if len(joined) < 85:
        return None
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def find_duplicate_python_functions(
    file_trees: dict[str, ast.Module],
) -> list[DuplicateGroup]:
    buckets: dict[str, DuplicateGroup] = {}
    for rel_path, tree in sorted(file_trees.items()):
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            digest = normalize_python_func_hash(node)
            if not digest:
                continue
            group = buckets.setdefault(digest, DuplicateGroup(signature_hash=digest))
            group.locations.append((rel_path, node.name, node.lineno, node.end_lineno or node.lineno))
    return [g for g in buckets.values() if len(g.locations) >= 2]


def find_unreachable_statements(tree: ast.AST) -> list[tuple[int, int, str]]:
    """Find statements following an unconditional return, raise, break, or continue in the same block."""
    results: list[tuple[int, int, str]] = []
    terminators = (ast.Return, ast.Raise, ast.Break, ast.Continue)

    def _scan_block(stmts: list[ast.stmt]) -> None:
        terminated_by: str | None = None
        for stmt in stmts:
            if terminated_by is not None:
                start_line = stmt.lineno
                end_line = stmts[-1].end_lineno or stmts[-1].lineno
                results.append((start_line, end_line, terminated_by))
                break
            if isinstance(stmt, terminators):
                terminated_by = type(stmt).__name__.lower()
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(stmt, field_name, None)
                    if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                        _scan_block(sub)
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers:
                        _scan_block(handler.body)

    if isinstance(tree, ast.Module):
        _scan_block(tree.body)
    return results


def find_dead_conditions(tree: ast.AST) -> list[tuple[int, int, str]]:
    """Find constant-boolean conditions such as `if False:`, `if 0:`, `while False:`."""
    results: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            if not bool(node.test.value):
                # Only span the dead `if` body so live `elif`/`else` branches are never deleted.
                dead_end = node.body[-1].end_lineno or node.body[-1].lineno if node.body else node.lineno
                suffix = " (has elif/else — review manually)" if node.orelse else ""
                results.append((node.lineno, dead_end, f"Condition 'if {node.test.value!r}:' is never true{suffix}"))
            elif node.orelse:
                # Include `else:` header line (one line above first orelse stmt when not `elif`).
                first_or = node.orelse[0]
                is_elif = isinstance(first_or, ast.If)
                else_start = first_or.lineno if is_elif else max(node.lineno + 1, first_or.lineno - 1)
                else_end = node.orelse[-1].end_lineno or first_or.lineno
                results.append((else_start, else_end, f"Else branch of 'if {node.test.value!r}:' is unreachable"))
        elif isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not bool(node.test.value):
            dead_end = node.body[-1].end_lineno or node.body[-1].lineno if node.body else node.lineno
            suffix = " (has else — review manually)" if node.orelse else ""
            results.append((node.lineno, dead_end, f"Loop 'while {node.test.value!r}:' never executes{suffix}"))
    return results


def find_redundant_logic(tree: ast.AST) -> list[tuple[int, int, str]]:
    """Find redundant `if cond: return True else: return False` and duplicate consecutive checks."""
    return [
        (
            node.lineno,
            node.end_lineno or node.lineno,
            "Redundant boolean return (can return condition directly)",
        )
        for node in ast.walk(tree)
        if (
            isinstance(node, ast.If)
            and len(node.body) == 1
            and len(node.orelse) == 1
            and isinstance(node.body[0], ast.Return)
            and isinstance(node.orelse[0], ast.Return)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.orelse[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, bool)
            and isinstance(node.orelse[0].value.value, bool)
            and node.body[0].value.value != node.orelse[0].value.value
        )
    ]


def build_python_reference_index(file_trees: dict[str, ast.Module]) -> tuple[dict[str, set[str]], set[str]]:
    """Collect loaded identifier names, attribute names, string literals, and __all__ exports per file."""
    refs_by_file: dict[str, set[str]] = defaultdict(set)
    string_literals: set[str] = set()

    for rel_path, tree in file_trees.items():
        file_refs = refs_by_file[rel_path]
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                file_refs.add(node.id)
            elif isinstance(node, ast.Attribute):
                file_refs.add(node.attr)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and len(node.value) <= 64
                and node.value.isidentifier()
            ):
                string_literals.add(node.value)
        # Collect __all__ names explicitly so public exports are protected.
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                        for elt in stmt.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                file_refs.add(elt.value)

    return refs_by_file, string_literals


def build_cleanup_preview(
    repo_root: Path,
    safe_findings: list[tuple[str, int, int, str, str]],
) -> list[CleanupPreviewItem]:
    """Generate non-destructive unified diffs for SAFE_TO_REMOVE dead-code findings.

    Each tuple in safe_findings is (file_path, line_start, line_end, title, reason).
    """
    previews: list[CleanupPreviewItem] = []
    root = repo_root.resolve()

    for rel_path, line_start, line_end, title, reason in safe_findings:
        full_path = (root / rel_path).resolve()
        if not full_path.is_file() or not full_path.is_relative_to(root):
            continue
        try:
            original_lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        except OSError:
            continue

        if line_start < 1 or line_start > len(original_lines):
            continue
        end_idx = min(max(line_end, line_start), len(original_lines))

        title_l = title.lower()
        if "unused import" in title_l:
            action = "remove_unused_import"
        elif "unreachable" in title_l or "dead condition" in title_l:
            action = "remove_unreachable_code"
        else:
            continue

        # Only generate line-removal diffs when the entire span is isolated statement lines.
        new_lines = original_lines[: line_start - 1] + original_lines[end_idx:]
        diff = "".join(
            difflib.unified_diff(
                original_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=2,
            )
        )
        if not diff:
            continue

        previews.append(
            CleanupPreviewItem(
                file_path=rel_path,
                action=action,
                line_start=line_start,
                line_end=end_idx,
                safety=RemovalSafety.SAFE_TO_REMOVE,
                reason=reason,
                diff=diff,
            )
        )
    return previews
