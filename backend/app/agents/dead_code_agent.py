"""Agent 3: Dead Code & Unnecessary Code Removal Agent.

Detects:
- Unused imports (Python + JS/TS)
- Unused variables (Python)
- Unused functions & classes (cross-file reference analysis)
- Duplicate functions (AST-normalized structural hashing)
- Unreachable code after unconditional return/raise/break/continue (Python + JS/TS)
- Dead constant conditions (`if False:`, `if True:` with `else`, `while False:`)
- Redundant boolean logic (`if cond: return True else: return False`)
- Unused declared dependencies (requirements.txt / pyproject.toml / package.json)

Uses 3-tier safety classification:
- SAFE_TO_REMOVE: strong deterministic evidence; candidate for automated patch
- POTENTIALLY_UNUSED: uncertain/dynamic/exported references; require human approval
- UNSAFE_TO_REMOVE: referenced elsewhere, route/entry-point/callback/test; protected
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from app.analyzers.dead_code_analyzer import (
    DynamicBehaviorReport,
    build_python_reference_index,
    detect_js_dynamic_markers,
    detect_python_dynamic_markers,
    find_dead_conditions,
    find_duplicate_python_functions,
    find_redundant_logic,
    find_unreachable_statements,
    run_vulture,
)
from app.schemas.analysis import DeadCodeSummary, ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity, RemovalSafety
from app.schemas.repository import ParsedFileInfo, RepositoryContextMap

# Packages commonly used as runtime servers, CLI tools, type stubs, or plugins rather than direct imports.
_IGNORED_UNUSED_PY_DEPS: frozenset[str] = frozenset(
    {
        "uvicorn",
        "gunicorn",
        "pytest",
        "pytest-asyncio",
        "pytest-cov",
        "ruff",
        "mypy",
        "pyright",
        "flake8",
        "black",
        "isort",
        "bandit",
        "vulture",
        "semgrep",
        "python-multipart",
        "werkzeug",
        "psycopg",
        "psycopg2",
        "psycopg2-binary",
        "asyncpg",
        "alembic",
        "wheel",
        "setuptools",
        "pip",
        "httptools",
        "watchfiles",
        "uvloop",
    }
)

_PY_DIST_TO_IMPORT: dict[str, set[str]] = {
    "pillow": {"pil"},
    "opencv-python": {"cv2"},
    "opencv-python-headless": {"cv2"},
    "pyyaml": {"yaml"},
    "beautifulsoup4": {"bs4"},
    "scikit-learn": {"sklearn"},
    "python-dotenv": {"dotenv"},
    "python-dateutil": {"dateutil"},
    "pyjwt": {"jwt"},
    "python-jose": {"jose"},
    "pydantic-settings": {"pydantic_settings"},
    "tree-sitter": {"tree_sitter"},
    "tree-sitter-python": {"tree_sitter_python"},
    "tree-sitter-javascript": {"tree_sitter_javascript"},
    "tree-sitter-typescript": {"tree_sitter_typescript"},
}

_IGNORED_UNUSED_JS_DEPS: frozenset[str] = frozenset(
    {
        "typescript",
        "eslint",
        "prettier",
        "tailwindcss",
        "postcss",
        "autoprefixer",
        "jest",
        "vitest",
        "next",
        "vite",
        "expo",
        "react-native",
        "react-dom",
        "sharp",
        "tsx",
        "ts-node",
        "nodemon",
        "reflect-metadata",
        "passport",
        "pino-pretty",
        "pino-http",
        "prom-client",
        "cron",
        "@sentry/node",
        "@nestjs-modules/mailer",
        "@nest-lab/throttler-storage-redis",
    }
)


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


class DeadCodeAgent:
    """Identifies unused, duplicate, unreachable, and redundant code with 3-tier safety grading."""

    def analyze(
        self,
        repo_root: Path,
        context_map: RepositoryContextMap,
        run_vulture_tool: bool = True,
    ) -> tuple[list[FindingSchema], list[ToolExecutionStatus], DeadCodeSummary]:
        findings: list[FindingSchema] = []
        tool_statuses: list[ToolExecutionStatus] = []
        summary = DeadCodeSummary()

        py_trees: dict[str, ast.Module] = {}
        py_sources: dict[str, list[str]] = {}
        js_sources: dict[str, str] = {}
        dynamic_report = DynamicBehaviorReport()

        # 1. Load & parse source/test files.
        for pf in context_map.files:
            if pf.role not in {"source", "test"}:
                continue
            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                src = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if pf.language == "python" and not pf.syntax_errors:
                try:
                    tree = ast.parse(src, filename=pf.path)
                except SyntaxError:
                    continue
                py_trees[pf.path] = tree
                py_sources[pf.path] = src.splitlines()
                dyn = detect_python_dynamic_markers(tree)
                if dyn:
                    dynamic_report.files_with_dynamic[pf.path] = dyn
            elif pf.language in {"javascript", "typescript", "tsx"}:
                js_sources[pf.path] = src
                dyn = detect_js_dynamic_markers(src)
                if dyn:
                    dynamic_report.files_with_dynamic[pf.path] = dyn

        summary.dynamic_behavior_detected = dynamic_report.detected
        summary.dynamic_markers = dynamic_report.all_markers

        # 2. Build cross-file reference index across ALL Python files (source + tests!).
        refs_by_file, string_literals = build_python_reference_index(py_trees)
        all_imported_py_modules = _collect_all_python_imports(context_map, repo_root=repo_root)
        all_imported_js_pkgs = _collect_all_js_imports(context_map)
        route_handlers = {(r.file, r.handler) for r in context_map.routes}
        entry_points = set(context_map.entry_points)
        db_model_keys = set(context_map.db_models)
        files_by_path = {f.path: f for f in context_map.files}

        # 3. Analyze each Python SOURCE file.
        for rel_path, tree in sorted(py_trees.items()):
            pf = files_by_path.get(rel_path)
            if pf is None or pf.role != "source":
                continue
            lines = py_sources[rel_path]
            is_init = rel_path.endswith("__init__.py")
            local_refs = refs_by_file.get(rel_path, set())
            other_refs: set[str] = set()
            for o_path, o_set in refs_by_file.items():
                if o_path != rel_path:
                    other_refs.update(o_set)

            # A. Unused imports (Python)
            if not is_init:
                type_checking_lines = _collect_type_checking_lines(tree)
                for imp_node in _iter_top_imports(tree):
                    if isinstance(imp_node, ast.ImportFrom) and imp_node.module == "__future__":
                        continue
                    if imp_node.lineno in type_checking_lines:
                        continue
                    line_txt = lines[imp_node.lineno - 1] if 1 <= imp_node.lineno <= len(lines) else ""
                    if "noqa" in line_txt.lower():
                        continue
                    for alias in imp_node.names:
                        if alias.name == "*":
                            continue
                        bound = alias.asname or alias.name.split(".")[0]
                        if bound.startswith("_"):
                            continue
                        if bound not in local_refs:
                            findings.append(
                                FindingSchema(
                                    file=rel_path,
                                    line_start=imp_node.lineno,
                                    line_end=imp_node.end_lineno or imp_node.lineno,
                                    category=FindingCategory.DEAD_CODE,
                                    severity=FindingSeverity.LOW,
                                    confidence=0.97,
                                    title=f"Unused import '{bound}'",
                                    description=f"'{bound}' is imported in {rel_path} but never referenced in the module.",
                                    impact="Clutters imports, slows startup slightly, and can mask missing dependencies.",
                                    evidence=line_txt.strip()[:200],
                                    recommendation=f"Remove the unused import '{bound}'.",
                                    auto_fix_available=True,
                                    removal_safety=RemovalSafety.SAFE_TO_REMOVE,
                                )
                            )
                            summary.unused_imports += 1

            # B. Unused local variables inside functions
            for fn_node in ast.walk(tree):
                if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    unused_vars = _find_unused_local_vars(fn_node)
                    for var_name, v_line in unused_vars:
                        findings.append(
                            FindingSchema(
                                file=rel_path,
                                line_start=v_line,
                                line_end=v_line,
                                category=FindingCategory.DEAD_CODE,
                                severity=FindingSeverity.LOW,
                                confidence=0.92,
                                title=f"Unused local variable '{var_name}'",
                                description=f"Local variable '{var_name}' in '{fn_node.name}()' is assigned but never read.",
                                impact="Dead assignment adds noise and may indicate an incomplete calculation.",
                                evidence=lines[v_line - 1].strip()[:200] if 1 <= v_line <= len(lines) else var_name,
                                recommendation=f"Remove '{var_name}' or prefix with '_' if intentionally unused.",
                                auto_fix_available=False,
                                removal_safety=RemovalSafety.SAFE_TO_REMOVE,
                            )
                        )
                        summary.unused_variables += 1

            # C. Unused top-level functions & classes (cross-file protected!)
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = stmt.name
                    protected = (
                        name.startswith("_")
                        or name == "main"
                        or (rel_path, name) in route_handlers
                        or (rel_path in entry_points and name in {"app", "handler", "lambda_handler"})
                        or bool(stmt.decorator_list)
                        or name in other_refs
                        or name in local_refs
                    )
                    if protected:
                        if name in other_refs or (rel_path, name) in route_handlers:
                            summary.unsafe_to_remove_protected += 1
                        continue

                    uncertain = dynamic_report.detected or name in string_literals
                    safety = RemovalSafety.POTENTIALLY_UNUSED if uncertain else RemovalSafety.SAFE_TO_REMOVE
                    conf = 0.68 if uncertain else 0.90
                    reason_extra = (
                        " Dynamic dispatch or string references were detected in this repository."
                        if uncertain
                        else " No static or cross-file references were found."
                    )
                    findings.append(
                        FindingSchema(
                            file=rel_path,
                            line_start=stmt.lineno,
                            line_end=stmt.end_lineno or stmt.lineno,
                            category=FindingCategory.DEAD_CODE,
                            severity=FindingSeverity.LOW,
                            confidence=conf,
                            title=f"Unused function '{name}()'",
                            description=f"Function '{name}()' appears to have no callers across the analyzed repository.{reason_extra}",
                            impact="Unused functions bloat the codebase and mislead maintainers.",
                            evidence=lines[stmt.lineno - 1].strip()[:200] if 1 <= stmt.lineno <= len(lines) else f"def {name}(...)",
                            recommendation=(
                                "Verify no external consumer, callback, or reflection calls this function before deleting."
                                if safety == RemovalSafety.POTENTIALLY_UNUSED
                                else f"Remove unused function '{name}()'."
                            ),
                            auto_fix_available=safety == RemovalSafety.SAFE_TO_REMOVE,
                            removal_safety=safety,
                        )
                    )
                    summary.unused_functions += 1

                elif isinstance(stmt, ast.ClassDef):
                    name = stmt.name
                    base_names = [ast.unparse(b).split(".")[-1] for b in stmt.bases]
                    protected = (
                        name.startswith("_")
                        or f"{rel_path}:{name}" in db_model_keys
                        or bool(stmt.decorator_list)
                        or any(b in {"Exception", "BaseException", "BaseModel", "Enum", "TypedDict", "Protocol"} for b in base_names)
                        or name in other_refs
                        or name in local_refs
                    )
                    if protected:
                        if name in other_refs or f"{rel_path}:{name}" in db_model_keys:
                            summary.unsafe_to_remove_protected += 1
                        continue

                    uncertain = dynamic_report.detected or name in string_literals
                    safety = RemovalSafety.POTENTIALLY_UNUSED if uncertain else RemovalSafety.SAFE_TO_REMOVE
                    conf = 0.65 if uncertain else 0.88
                    findings.append(
                        FindingSchema(
                            file=rel_path,
                            line_start=stmt.lineno,
                            line_end=stmt.end_lineno or stmt.lineno,
                            category=FindingCategory.DEAD_CODE,
                            severity=FindingSeverity.LOW,
                            confidence=conf,
                            title=f"Unused class '{name}'",
                            description=f"Class '{name}' has no references across analyzed source or test files.",
                            impact="Dead classes add unnecessary abstraction and maintenance overhead.",
                            evidence=lines[stmt.lineno - 1].strip()[:200] if 1 <= stmt.lineno <= len(lines) else f"class {name}",
                            recommendation=(
                                "Confirm it is not part of a public API or plugin registry before removing."
                                if safety == RemovalSafety.POTENTIALLY_UNUSED
                                else f"Remove unused class '{name}'."
                            ),
                            auto_fix_available=safety == RemovalSafety.SAFE_TO_REMOVE,
                            removal_safety=safety,
                        )
                    )
                    summary.unused_classes += 1

            # D. Unreachable code
            for start_l, end_l, term in find_unreachable_statements(tree):
                findings.append(
                    FindingSchema(
                        file=rel_path,
                        line_start=start_l,
                        line_end=end_l,
                        category=FindingCategory.DEAD_CODE,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.98,
                        title=f"Unreachable code after '{term}'",
                        description=f"Statements on lines {start_l}-{end_l} can never execute because an unconditional '{term}' precedes them.",
                        impact="Dead code can conceal bugs or outdated assumptions.",
                        evidence=lines[start_l - 1].strip()[:200] if 1 <= start_l <= len(lines) else term,
                        recommendation="Remove the unreachable statements or fix the control flow above them.",
                        auto_fix_available=True,
                        removal_safety=RemovalSafety.SAFE_TO_REMOVE,
                    )
                )
                summary.unreachable_blocks += 1

            # E. Dead constant conditions
            for start_l, end_l, msg in find_dead_conditions(tree):
                has_branch = "review manually" in msg
                findings.append(
                    FindingSchema(
                        file=rel_path,
                        line_start=start_l,
                        line_end=end_l,
                        category=FindingCategory.DEAD_CODE,
                        severity=FindingSeverity.LOW,
                        confidence=0.95,
                        title=f"Dead condition: {msg}",
                        description=f"Constant boolean branch detected at lines {start_l}-{end_l}: {msg}.",
                        impact="Dead branches obscure intended logic and add maintenance debt.",
                        evidence=lines[start_l - 1].strip()[:200] if 1 <= start_l <= len(lines) else msg,
                        recommendation="Remove the dead branch or replace the constant with the intended predicate.",
                        auto_fix_available=not has_branch,
                        removal_safety=RemovalSafety.POTENTIALLY_UNUSED if has_branch else RemovalSafety.SAFE_TO_REMOVE,
                    )
                )
                summary.dead_conditions += 1

            # F. Redundant logic
            for start_l, end_l, msg in find_redundant_logic(tree):
                findings.append(
                    FindingSchema(
                        file=rel_path,
                        line_start=start_l,
                        line_end=end_l,
                        category=FindingCategory.OPTIMIZATION,
                        severity=FindingSeverity.INFO,
                        confidence=0.92,
                        title=msg,
                        description="Returning literal True/False inside an if/else can be simplified to returning the boolean expression directly.",
                        impact="Slightly verbose control flow.",
                        evidence=lines[start_l - 1].strip()[:200] if 1 <= start_l <= len(lines) else msg,
                        recommendation="Simplify to `return bool(<condition>)` or `return <condition>`.",
                        auto_fix_available=False,
                        removal_safety=RemovalSafety.POTENTIALLY_UNUSED,
                    )
                )
                summary.redundant_logic += 1

        # 4. Duplicate Python functions across the whole repo (source files only)
        source_trees = {p: t for p, t in py_trees.items() if files_by_path.get(p) and files_by_path[p].role == "source"}
        for dup in find_duplicate_python_functions(source_trees):
            primary_file, primary_name, _, _ = dup.locations[0]
            for dup_file, dup_name, start_l, end_l in dup.locations[1:]:
                findings.append(
                    FindingSchema(
                        file=dup_file,
                        line_start=start_l,
                        line_end=end_l,
                        category=FindingCategory.DEAD_CODE,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.91,
                        title=f"Duplicate function '{dup_name}()' matches '{primary_name}()' in {primary_file}",
                        description=(
                            f"Function '{dup_name}()' has an identical AST structure to "
                            f"'{primary_name}()' in '{primary_file}'."
                        ),
                        impact="Duplicated logic causes drift when bugs are fixed in only one copy.",
                        evidence=f"AST hash={dup.signature_hash}; matches {primary_file}:{primary_name}",
                        recommendation=f"Consolidate into a single shared helper and reuse '{primary_name}()'.",
                        auto_fix_available=False,
                        removal_safety=RemovalSafety.POTENTIALLY_UNUSED,
                    )
                )
                summary.duplicate_functions += 1

        # 5. JS/TS lightweight dead-code checks (unused imports & unreachable lines after return/throw)
        for rel_path, src in sorted(js_sources.items()):
            pf = files_by_path.get(rel_path)
            if pf is None or pf.role != "source":
                continue
            js_findings, js_imports, js_unreach = _analyze_js_dead_code(src, pf)
            findings.extend(js_findings)
            summary.unused_imports += js_imports
            summary.unreachable_blocks += js_unreach

        # 5b. Unreferenced static JS files in server-rendered template apps (e.g. Flask `templates/` + `static/js/*.js`).
        findings.extend(_find_unreferenced_static_js(repo_root, context_map))

        # 6. Unused declared dependencies (only when source files exist for that ecosystem).
        if source_trees:
            dep_findings = _find_unused_python_dependencies(context_map, all_imported_py_modules)
            findings.extend(dep_findings)
            summary.unused_dependencies += len(dep_findings)
        if any(files_by_path.get(p) and files_by_path[p].role == "source" for p in js_sources):
            js_dep_findings = _find_unused_js_dependencies(context_map, all_imported_js_pkgs)
            findings.extend(js_dep_findings)
            summary.unused_dependencies += len(js_dep_findings)

        # 7. Optional Vulture runner.
        tool_statuses.append(
            ToolExecutionStatus(
                tool="codesentinel-dead-code",
                available=True,
                ran=True,
                version="0.4.0",
                findings_count=len(findings),
            )
        )
        if run_vulture_tool and source_trees:
            v_findings, v_status = run_vulture(repo_root)
            findings.extend(v_findings)
            tool_statuses.append(v_status)

        # Tally 3-tier summary accurately across dead-code findings only.
        dc_items = [f for f in findings if f.category == FindingCategory.DEAD_CODE]
        summary.total_candidates = len(dc_items)
        summary.safe_to_remove = sum(
            1 for f in dc_items if f.removal_safety == RemovalSafety.SAFE_TO_REMOVE
        )
        summary.potentially_unused = sum(
            1 for f in dc_items if f.removal_safety == RemovalSafety.POTENTIALLY_UNUSED
        )

        return findings, tool_statuses, summary


def _iter_top_imports(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node


def _collect_type_checking_lines(tree: ast.Module) -> set[int]:
    lines: set[int] = set()
    for node in tree.body:
        if isinstance(node, ast.If):
            test_src = ast.unparse(node.test)
            if "TYPE_CHECKING" in test_src:
                for stmt in node.body:
                    lines.add(stmt.lineno)
    return lines


def _find_unused_local_vars(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, int]]:
    assigned: dict[str, int] = {}
    loaded: set[str] = set()
    global_or_nonlocal: set[str] = set()

    def _collect_locals(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                # Only gather loads from nested scopes (closures may read outer locals).
                for sub in ast.walk(child):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                        loaded.add(sub.id)
                continue
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                global_or_nonlocal.update(child.names)
                continue
            if isinstance(child, ast.Name):
                if isinstance(child.ctx, ast.Store) and not child.id.startswith("_"):
                    assigned.setdefault(child.id, child.lineno)
                elif isinstance(child.ctx, ast.Load):
                    loaded.add(child.id)
            _collect_locals(child)

    _collect_locals(fn_node)
    return [
        (name, line)
        for name, line in sorted(assigned.items(), key=lambda x: x[1])
        if name not in loaded and name not in global_or_nonlocal
    ]


def _collect_all_python_imports(
    context_map: RepositoryContextMap,
    repo_root: Path | None = None,
) -> set[str]:
    roots: set[str] = set()
    for pf in context_map.files:
        if pf.language != "python":
            continue
        for imp in pf.imports:
            if imp.module:
                roots.add(imp.module.split(".")[0].lower())
    if repo_root is not None:
        roots.update(_collect_notebook_python_imports(repo_root, context_map))
    return roots


def _collect_notebook_python_imports(repo_root: Path, context_map: RepositoryContextMap) -> set[str]:
    """Extract top-level imported modules from Jupyter notebook (.ipynb) code cells."""
    import json

    roots: set[str] = set()
    resolved_root = repo_root.resolve()
    for pf in context_map.files:
        if not pf.path.lower().endswith(".ipynb"):
            continue
        nb_path = (repo_root / pf.path).resolve()
        if not nb_path.is_file() or not nb_path.is_relative_to(resolved_root):
            continue
        try:
            data = json.loads(nb_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        for cell in data.get("cells") or []:
            if not isinstance(cell, dict) or cell.get("cell_type") != "code":
                continue
            src = "".join(cell.get("source") or []) if isinstance(cell.get("source"), list) else str(cell.get("source") or "")
            for line in src.splitlines():
                m = re.match(r"^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)", line)
                if m:
                    roots.add(m.group(1).lower())
    return roots


def _collect_all_js_imports(context_map: RepositoryContextMap) -> set[str]:
    pkgs: set[str] = set()
    for pf in context_map.files:
        if pf.language not in {"javascript", "typescript", "tsx"}:
            continue
        for imp in pf.imports:
            if not imp.module or imp.is_relative:
                continue
            raw = imp.module
            pkg = "/".join(raw.split("/")[:2]) if raw.startswith("@") else raw.split("/")[0]
            pkgs.add(pkg.lower())
    return pkgs


def _find_unused_python_dependencies(
    context_map: RepositoryContextMap,
    imported_roots: set[str],
) -> list[FindingSchema]:
    findings: list[FindingSchema] = []
    stdlib = sys.stdlib_module_names
    seen: set[str] = set()
    # Libraries dynamically imported by ML frameworks (e.g., Keras loads .h5 models via h5py).
    runtime_ml_deps: set[str] = set()
    if imported_roots & {"tensorflow", "keras", "tf_keras"}:
        runtime_ml_deps.add("h5py")

    for manifest in context_map.manifests:
        if manifest.kind not in {"requirements.txt", "pyproject.toml"}:
            continue
        for dep in manifest.dependencies:
            if "\x00" in dep:
                continue
            norm = _norm_pkg(dep)
            if not norm or norm in seen or norm in _IGNORED_UNUSED_PY_DEPS or norm in runtime_ml_deps or norm in stdlib:
                continue
            seen.add(norm)
            candidates = {norm, norm.replace("-", "_")}
            candidates.update(_PY_DIST_TO_IMPORT.get(norm, set()))
            if any(c in imported_roots for c in candidates):
                continue
            findings.append(
                FindingSchema(
                    file=manifest.file_path,
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.DEAD_CODE,
                    severity=FindingSeverity.LOW,
                    confidence=0.68,
                    title=f"Potentially unused Python dependency '{dep}'",
                    description=(
                        f"Package '{dep}' is declared in {manifest.file_path} but no matching import was found "
                        "in analyzed Python source or test files."
                    ),
                    impact="Unused dependencies increase install time, image size, and attack surface.",
                    evidence=f"Declared in {manifest.file_path}",
                    recommendation="Confirm it is not used as a runtime plugin, CLI tool, or optional driver before removing.",
                    auto_fix_available=False,
                    removal_safety=RemovalSafety.POTENTIALLY_UNUSED,
                )
            )
    return findings


def _find_unused_js_dependencies(
    context_map: RepositoryContextMap,
    imported_pkgs: set[str],
) -> list[FindingSchema]:
    findings: list[FindingSchema] = []
    seen: set[str] = set()
    for manifest in context_map.manifests:
        if manifest.kind != "package.json":
            continue
        for dep in manifest.dependencies:
            lower = dep.lower()
            if lower in seen or lower in _IGNORED_UNUSED_JS_DEPS or lower.startswith("@types/"):
                continue
            seen.add(lower)
            if lower in imported_pkgs:
                continue
            findings.append(
                FindingSchema(
                    file=manifest.file_path,
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.DEAD_CODE,
                    severity=FindingSeverity.LOW,
                    confidence=0.66,
                    title=f"Potentially unused JS/TS dependency '{dep}'",
                    description=f"Package '{dep}' is listed in {manifest.file_path} dependencies but never imported statically.",
                    impact="Increases node_modules size and potential supply-chain exposure.",
                    evidence=f"Declared in {manifest.file_path}",
                    recommendation="Check build scripts, config files, and dynamic imports before uninstalling.",
                    auto_fix_available=False,
                    removal_safety=RemovalSafety.POTENTIALLY_UNUSED,
                )
            )
    return findings


def _find_unreferenced_static_js(
    repo_root: Path,
    context_map: RepositoryContextMap,
) -> list[FindingSchema]:
    """Flag unreferenced `static/js/*.js` files in server-rendered template apps (e.g., Flask/Django)."""
    template_files = [
        pf.path for pf in context_map.files if pf.path.lower().endswith((".html", ".htm", ".jinja", ".jinja2"))
    ]
    static_js_files = [
        pf.path
        for pf in context_map.files
        if pf.path.lower().startswith("static/js/") and pf.path.lower().endswith(".js")
    ]
    if not template_files or not static_js_files:
        return []

    combined_parts: list[tuple[str, str]] = []
    for pf in context_map.files:
        if pf.path.lower().endswith((".html", ".htm", ".jinja", ".jinja2", ".py", ".js", ".ts", ".tsx")):
            full = (repo_root / pf.path).resolve()
            if full.is_file() and full.is_relative_to(repo_root.resolve()):
                try:
                    combined_parts.append((pf.path, full.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    continue

    findings: list[FindingSchema] = []
    for js_path in static_js_files:
        basename = Path(js_path).name
        referenced = any(
            path != js_path and basename in content for path, content in combined_parts
        )
        if not referenced:
            findings.append(
                FindingSchema(
                    file=js_path,
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.DEAD_CODE,
                    severity=FindingSeverity.LOW,
                    confidence=0.80,
                    title=f"Unreferenced static script '{basename}'",
                    description=f"'{js_path}' is never referenced in any HTML template, Python file, or script in this repository.",
                    impact="Dead client-side assets add clutter and can mislead developers updating the wrong file.",
                    evidence=f"No references to '{basename}' found across {len(template_files)} template(s).",
                    recommendation=f"Verify '{basename}' is not loaded dynamically at runtime, then remove it or consolidate it into the active script.",
                    auto_fix_available=False,
                    removal_safety=RemovalSafety.POTENTIALLY_UNUSED,
                )
            )
    return findings


def _analyze_js_dead_code(source: str, pf: ParsedFileInfo) -> tuple[list[FindingSchema], int, int]:
    findings: list[FindingSchema] = []
    unused_imports = 0
    unreachable = 0
    lines = source.splitlines()

    # Check unused named/default imports by searching token occurrences outside import lines.
    import_lines = {imp.line for imp in pf.imports}
    body_text = "\n".join(ln for idx, ln in enumerate(lines, start=1) if idx not in import_lines)
    is_jsx_file = pf.path.lower().endswith((".jsx", ".tsx"))
    for imp in pf.imports:
        for name in imp.names:
            if not name or name.startswith("_") or name == "*":
                continue
            if not re.search(rf"\b{re.escape(name)}\b", body_text):
                # Default `import React from 'react'` is required under classic JSX transforms
                # and is optional style cleanup under `react-jsx`; never label it SAFE_TO_REMOVE.
                if name == "React" and is_jsx_file:
                    continue
                findings.append(
                    FindingSchema(
                        file=pf.path,
                        line_start=imp.line,
                        line_end=imp.line,
                        category=FindingCategory.DEAD_CODE,
                        severity=FindingSeverity.LOW,
                        confidence=0.88,
                        title=f"Unused import '{name}'",
                        description=f"'{name}' is imported from '{imp.module}' but does not appear elsewhere in {pf.path}.",
                        impact="Adds unnecessary bundle/import overhead.",
                        evidence=lines[imp.line - 1].strip()[:200] if 1 <= imp.line <= len(lines) else name,
                        recommendation=f"Remove unused import '{name}'.",
                        auto_fix_available=True,
                        removal_safety=RemovalSafety.SAFE_TO_REMOVE,
                    )
                )
                unused_imports += 1

    # Detect obvious unreachable statement immediately after return/throw (skip hoisted function declarations).
    for idx in range(len(lines) - 1):
        curr = lines[idx]
        nxt = lines[idx + 1]
        c_strip = curr.strip()
        n_strip = nxt.strip()
        if not n_strip or n_strip.startswith(("}", "//", "/*", "*", "case ", "default:", "catch", "finally", "function ", "async function ")):
            continue
        c_indent = len(curr) - len(curr.lstrip())
        n_indent = len(nxt) - len(nxt.lstrip())
        if c_indent == n_indent and re.match(r"^(?:return\b.*;|throw\b.*;)$", c_strip):
            findings.append(
                FindingSchema(
                    file=pf.path,
                    line_start=idx + 2,
                    line_end=idx + 2,
                    category=FindingCategory.DEAD_CODE,
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.86,
                    title="Unreachable code after return/throw",
                    description="This line immediately follows an unconditional return or throw at the same indentation.",
                    impact="Code will never execute.",
                    evidence=n_strip[:200],
                    recommendation="Remove the unreachable statement.",
                    auto_fix_available=True,
                    removal_safety=RemovalSafety.SAFE_TO_REMOVE,
                )
            )
            unreachable += 1

    return findings, unused_imports, unreachable
