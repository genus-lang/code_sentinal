"""Agent 6: Isolated Execution & Patch Validation Agent (Phase 7).

Workflow (Section 7):
1. Copy repository into two temporary isolated workspaces (original & patched).
2. Run deterministic syntax check on original vs. patched file.
3. Run static analysis (Ruff) on original vs. patched copy (detect newly introduced lint/bug issues).
4. Run security scan (Bandit) on original vs. patched copy (detect security regressions).
5. Run existing tests inside the hardened Docker sandbox (never directly on host unless opted in).
6. Run targeted edge-case checks (e.g., divide(10, 0) raises ValueError, mutable default isolation).
7. Compare original vs. modified behavior, flag regressions, record TestResult rows, and emit
   an honest ValidationReport with explicit uncertainty disclosure.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from app.agents.refactoring_agent import check_syntax
from app.analyzers.security_analyzer import run_bandit
from app.analyzers.static_analyzer import run_ruff
from app.core.config import Settings, get_settings
from app.models.entities import Finding, Patch
from app.sandbox.docker_runner import DockerSandboxRunner, copy_repo_safely
from app.schemas.finding import ValidationStatus
from app.schemas.validation import ValidatePatchRequest, ValidationCheckComparison


@dataclass
class RecordedTest:
    test_name: str
    execution_status: str  # PASS | FAIL | ERROR | SKIPPED
    execution_time: float | None = None
    error_message: str | None = None


@dataclass
class ValidationExecutionOutcome:
    sandbox_mode: str  # docker | local_trusted_dev | static_only
    docker_available: bool
    validation_status: ValidationStatus
    accepted_candidate: bool
    syntax_check_passed: bool
    static_analysis_passed: bool | None
    security_check_passed: bool | None
    tests_passed: bool | None
    regressions_detected: int
    improvements_detected: int
    comparisons: list[ValidationCheckComparison] = field(default_factory=list)
    recorded_tests: list[RecordedTest] = field(default_factory=list)


class ValidationAgent:
    """Validates candidate patches against isolated original and modified copies."""

    def __init__(
        self,
        settings: Settings | None = None,
        sandbox_runner: DockerSandboxRunner | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.sandbox = sandbox_runner or DockerSandboxRunner(self.settings)

    def validate(
        self,
        repo_root: Path,
        patch: Patch,
        finding: Finding,
        request: ValidatePatchRequest | None = None,
    ) -> ValidationExecutionOutcome:
        req = request or ValidatePatchRequest()
        src_root = repo_root.resolve()
        probe = self.sandbox.probe_docker()
        docker_ready = probe.daemon_running and probe.image_available

        comparisons: list[ValidationCheckComparison] = []
        recorded_tests: list[RecordedTest] = []
        sandbox_mode = "static_only"

        tmp_base = Path(tempfile.mkdtemp(prefix="codesentinel_validate_"))
        try:
            orig_dir = tmp_base / "original"
            mod_dir = tmp_base / "modified"
            copy_repo_safely(src_root, orig_dir)
            copy_repo_safely(src_root, mod_dir)

            target_rel = Path(finding.file_path)
            if target_rel.is_absolute() or ".." in target_rel.parts:
                raise ValueError("Invalid target path in finding.")
            mod_target = (mod_dir / target_rel).resolve()
            if not mod_target.is_relative_to(mod_dir.resolve()):
                raise ValueError("Path traversal blocked in validation copy.")
            mod_target.parent.mkdir(parents=True, exist_ok=True)
            mod_target.write_text(patch.modified_code, encoding="utf-8")

            # 1. Syntax check (original vs modified).
            orig_syntax = check_syntax(finding.file_path, patch.original_code)
            mod_syntax = check_syntax(finding.file_path, patch.modified_code)
            comparisons.append(
                _compare_bool("syntax_check", orig_syntax, mod_syntax, "Python AST / syntax verification")
            )
            recorded_tests.append(
                RecordedTest(
                    test_name="syntax_check",
                    execution_status="PASS" if mod_syntax else "FAIL",
                    execution_time=0.0,
                    error_message=None if mod_syntax else "Modified file failed syntax verification.",
                )
            )
            if not mod_syntax:
                return ValidationExecutionOutcome(
                    sandbox_mode="static_only",
                    docker_available=docker_ready,
                    validation_status=ValidationStatus.FAILED,
                    accepted_candidate=False,
                    syntax_check_passed=False,
                    static_analysis_passed=None,
                    security_check_passed=None,
                    tests_passed=None,
                    regressions_detected=1 if orig_syntax else 0,
                    improvements_detected=0,
                    comparisons=comparisons,
                    recorded_tests=recorded_tests,
                )

            is_python = finding.file_path.endswith(".py")
            static_passed: bool | None = None
            security_passed: bool | None = None
            tests_passed: bool | None = None

            # 2. Static analysis (Ruff) — compare finding count on the patched file.
            if req.run_static_analysis and is_python:
                orig_ruff, orig_r_status = run_ruff(orig_dir) if req.compare_with_original else ([], None)
                mod_ruff, mod_r_status = run_ruff(mod_dir)
                if mod_r_status.ran:
                    orig_count = sum(1 for f in orig_ruff if f.file == finding.file_path)
                    mod_count = sum(1 for f in mod_ruff if f.file == finding.file_path)
                    # Pass if patch did not introduce new Ruff diagnostics.
                    static_passed = mod_count <= orig_count if (orig_r_status and orig_r_status.ran) else mod_count == 0
                    comparisons.append(
                        ValidationCheckComparison(
                            check_name="static_analysis_ruff",
                            original_status=f"{orig_count} issues" if (orig_r_status and orig_r_status.ran) else "SKIPPED",
                            modified_status=f"{mod_count} issues",
                            regressed=bool(orig_r_status and orig_r_status.ran and mod_count > orig_count),
                            improved=bool(orig_r_status and orig_r_status.ran and mod_count < orig_count),
                            detail=f"Ruff findings on {finding.file_path}: {orig_count} -> {mod_count}",
                        )
                    )
                    recorded_tests.append(
                        RecordedTest(
                            test_name="static_analysis_ruff",
                            execution_status="PASS" if static_passed else "FAIL",
                            error_message=None if static_passed else f"Ruff issues increased ({orig_count} -> {mod_count}).",
                        )
                    )

            # 3. Security analysis (Bandit) — ensure patch does not introduce new vulnerabilities.
            if req.run_security_check and is_python:
                orig_b, orig_b_status = run_bandit(orig_dir) if req.compare_with_original else ([], None)
                mod_b, mod_b_status = run_bandit(mod_dir)
                if mod_b_status.ran:
                    orig_sc = sum(1 for f in orig_b if f.file == finding.file_path)
                    mod_sc = sum(1 for f in mod_b if f.file == finding.file_path)
                    security_passed = mod_sc <= orig_sc if (orig_b_status and orig_b_status.ran) else mod_sc == 0
                    comparisons.append(
                        ValidationCheckComparison(
                            check_name="security_scan_bandit",
                            original_status=f"{orig_sc} issues" if (orig_b_status and orig_b_status.ran) else "SKIPPED",
                            modified_status=f"{mod_sc} issues",
                            regressed=bool(orig_b_status and orig_b_status.ran and mod_sc > orig_sc),
                            improved=bool(orig_b_status and orig_b_status.ran and mod_sc < orig_sc),
                            detail=f"Bandit issues on {finding.file_path}: {orig_sc} -> {mod_sc}",
                        )
                    )
                    recorded_tests.append(
                        RecordedTest(
                            test_name="security_scan_bandit",
                            execution_status="PASS" if security_passed else "FAIL",
                            error_message=None if security_passed else f"Bandit issues increased ({orig_sc} -> {mod_sc}).",
                        )
                    )

            # 4. Existing pytest suite in isolated sandbox.
            has_py_tests = _has_python_tests(mod_dir)
            if req.run_tests and has_py_tests:
                pytest_cmd = ["pytest", "-q", "-p", "no:cacheprovider", "--tb=short"]
                mod_res = self.sandbox.run_in_sandbox(mod_dir, pytest_cmd)
                if mod_res.sandbox_mode == "unavailable":
                    recorded_tests.append(
                        RecordedTest(
                            test_name="pytest_suite",
                            execution_status="SKIPPED",
                            execution_time=0.0,
                            error_message=mod_res.error,
                        )
                    )
                    comparisons.append(
                        ValidationCheckComparison(
                            check_name="pytest_suite",
                            original_status="SKIPPED",
                            modified_status="SKIPPED",
                            detail=mod_res.error or "Sandbox unavailable.",
                        )
                    )
                else:
                    sandbox_mode = mod_res.sandbox_mode
                    orig_res = (
                        self.sandbox.run_in_sandbox(orig_dir, pytest_cmd)
                        if req.compare_with_original
                        else None
                    )
                    orig_ok = orig_res.exit_code == 0 if orig_res else True
                    mod_ok = mod_res.exit_code == 0
                    tests_passed = mod_ok

                    comparisons.append(
                        ValidationCheckComparison(
                            check_name="pytest_suite",
                            original_status=("PASS" if orig_ok else "FAIL") if orig_res else "SKIPPED",
                            modified_status="PASS" if mod_ok else "FAIL",
                            regressed=bool(orig_res and orig_ok and not mod_ok),
                            improved=bool(orig_res and not orig_ok and mod_ok),
                            detail=_summarize_pytest_output(mod_res.stdout, mod_res.stderr),
                        )
                    )
                    recorded_tests.append(
                        RecordedTest(
                            test_name="pytest_suite",
                            execution_status="PASS" if mod_ok else ("ERROR" if mod_res.timed_out else "FAIL"),
                            execution_time=mod_res.duration_seconds,
                            error_message=None if mod_ok else (mod_res.error or _summarize_pytest_output(mod_res.stdout, mod_res.stderr)),
                        )
                    )

            # 5. Targeted edge-case validation inside sandbox (e.g., divide(10, 0), mutable defaults).
            if req.run_edge_case_checks and is_python:
                edge_script = _build_edge_case_script(finding, patch.original_code, patch.modified_code)
                if edge_script:
                    mod_edge = self.sandbox.run_in_sandbox(mod_dir, ["python", "-c", edge_script])
                    if mod_edge.sandbox_mode == "unavailable":
                        recorded_tests.append(
                            RecordedTest(
                                test_name="edge_case_probe",
                                execution_status="SKIPPED",
                                error_message=mod_edge.error,
                            )
                        )
                    else:
                        sandbox_mode = mod_edge.sandbox_mode
                        orig_edge = (
                            self.sandbox.run_in_sandbox(orig_dir, ["python", "-c", edge_script])
                            if req.compare_with_original
                            else None
                        )
                        orig_data = _parse_edge_json(orig_edge.stdout) if orig_edge else []
                        mod_data = _parse_edge_json(mod_edge.stdout)
                        orig_by_name = {d["name"]: d["status"] for d in orig_data}
                        for item in mod_data:
                            t_name = item["name"]
                            m_st = item["status"]
                            o_st = orig_by_name.get(t_name, "UNKNOWN")
                            improved = o_st in {"FAIL", "ERROR"} and m_st == "PASS"
                            regressed = o_st == "PASS" and m_st != "PASS"
                            comparisons.append(
                                ValidationCheckComparison(
                                    check_name=t_name,
                                    original_status=o_st,
                                    modified_status=m_st,
                                    regressed=regressed,
                                    improved=improved,
                                    detail=item.get("detail", ""),
                                )
                            )
                            recorded_tests.append(
                                RecordedTest(
                                    test_name=t_name,
                                    execution_status="PASS" if m_st == "PASS" else "FAIL",
                                    execution_time=mod_edge.duration_seconds,
                                    error_message=None if m_st == "PASS" else item.get("detail"),
                                )
                            )
                            if m_st != "PASS" and (regressed or (o_st not in {"ERROR", "UNKNOWN"})) and tests_passed is not False:
                                tests_passed = False

            regressions = sum(1 for c in comparisons if c.regressed)
            improvements = sum(1 for c in comparisons if c.improved)

            any_hard_fail = (
                (static_passed is False)
                or (security_passed is False)
                or (tests_passed is False)
                or regressions > 0
            )
            any_skipped = any(t.execution_status == "SKIPPED" for t in recorded_tests)

            if any_hard_fail:
                final_status = ValidationStatus.FAILED
                accepted = False
            elif any_skipped:
                final_status = ValidationStatus.PARTIAL
                accepted = False
            else:
                final_status = ValidationStatus.PASSED
                accepted = True

            return ValidationExecutionOutcome(
                sandbox_mode=sandbox_mode,
                docker_available=docker_ready,
                validation_status=final_status,
                accepted_candidate=accepted,
                syntax_check_passed=mod_syntax,
                static_analysis_passed=static_passed,
                security_check_passed=security_passed,
                tests_passed=tests_passed,
                regressions_detected=regressions,
                improvements_detected=improvements,
                comparisons=comparisons,
                recorded_tests=recorded_tests,
            )
        finally:
            shutil.rmtree(tmp_base, ignore_errors=True)


def _compare_bool(
    check_name: str,
    orig_ok: bool,
    mod_ok: bool,
    detail: str,
) -> ValidationCheckComparison:
    return ValidationCheckComparison(
        check_name=check_name,
        original_status="PASS" if orig_ok else "FAIL",
        modified_status="PASS" if mod_ok else "FAIL",
        regressed=orig_ok and not mod_ok,
        improved=(not orig_ok) and mod_ok,
        detail=detail,
    )


def _has_python_tests(root: Path) -> bool:
    from app.core.security import should_ignore_dir

    for _cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not should_ignore_dir(d)]
        if any((f.startswith("test_") and f.endswith(".py")) or f.endswith("_test.py") for f in files):
            return True
    return False


def _summarize_pytest_output(stdout: str, stderr: str) -> str:
    combined = (stdout or "").strip() or (stderr or "").strip()
    if not combined:
        return "No test output captured."
    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    return lines[-1][:250] if lines else "No test output captured."


def _parse_edge_json(stdout: str) -> list[dict]:
    text = (stdout or "").strip()
    if not text:
        return []
    for line in reversed(text.splitlines()):
        if line.startswith("["):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, list):
                    return parsed
            except json.JSONDecodeError:
                pass
    return []


def _find_enclosing_function(source: str, target_line: int) -> str | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = node.end_lineno or node.lineno
            if node.lineno <= target_line <= end and len(node.args.args) >= 1:
                return node.name
    return None


def _build_edge_case_script(finding: Finding, original_code: str, _modified_code: str) -> str | None:
    """Build a small read-only probe script for supported bug patterns (runs ONLY in sandbox)."""
    title_l = finding.title.lower()
    mod_name = finding.file_path.removesuffix(".py").replace("/", ".")

    if "division by zero" in title_l:
        fn_name = _find_enclosing_function(original_code, finding.line_start)
        if not fn_name or not re.match(r"^[A-Za-z_]\w*$", fn_name):
            return None
        return (
            "import importlib, json\n"
            f"m = importlib.import_module({mod_name!r})\n"
            f"fn = getattr(m, {fn_name!r})\n"
            "results = []\n"
            "for a, b in [(10, 2), (10, 5), (0, 5)]:\n"
            "    try:\n"
            "        res = fn(a, b)\n"
            "        ok = abs(res - (a / b)) < 1e-9\n"
            "        results.append({'name': f'edge_{fn.__name__}({a},{b})', 'status': 'PASS' if ok else 'FAIL', 'detail': f'returned {res}'})\n"
            "    except Exception as exc:\n"
            "        results.append({'name': f'edge_{fn.__name__}({a},{b})', 'status': 'ERROR', 'detail': repr(exc)})\n"
            "try:\n"
            "    fn(10, 0)\n"
            "    results.append({'name': f'edge_{fn.__name__}(10,0)', 'status': 'FAIL', 'detail': 'Did not raise on zero denominator'})\n"
            "except ValueError:\n"
            "    results.append({'name': f'edge_{fn.__name__}(10,0)', 'status': 'PASS', 'detail': 'Raised expected ValueError'})\n"
            "except ZeroDivisionError:\n"
            "    results.append({'name': f'edge_{fn.__name__}(10,0)', 'status': 'FAIL', 'detail': 'Unhandled ZeroDivisionError'})\n"
            "except Exception as exc:\n"
            "    results.append({'name': f'edge_{fn.__name__}(10,0)', 'status': 'FAIL', 'detail': repr(exc)})\n"
            "print(json.dumps(results))\n"
        )

    if "mutable default" in title_l:
        fn_name = _find_enclosing_function(original_code, finding.line_start)
        if not fn_name or not re.match(r"^[A-Za-z_]\w*$", fn_name):
            return None
        return (
            "import importlib, json\n"
            f"m = importlib.import_module({mod_name!r})\n"
            f"fn = getattr(m, {fn_name!r})\n"
            "try:\n"
            "    r1 = fn()\n"
            "    r2 = fn()\n"
            "    isolated = (r1 is not r2) if isinstance(r1, (list, dict, set)) else (r1 == r2)\n"
            "    print(json.dumps([{'name': f'edge_{fn.__name__}_mutable_default', 'status': 'PASS' if isolated else 'FAIL', 'detail': f'r1={r1!r}, r2={r2!r}'}]))\n"
            "except Exception as exc:\n"
            "    print(json.dumps([{'name': f'edge_{fn.__name__}_mutable_default', 'status': 'ERROR', 'detail': repr(exc)}]))\n"
        )

    return None
