"""Deterministic static analysis runners (Ruff, optional Semgrep).

Never runs untrusted code — only invokes static-analysis linters as isolated
read-only subprocesses with timeouts and `shell=False`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.security_analyzer import is_non_crypto_random_usage
from app.schemas.analysis import ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity

SUBPROCESS_TIMEOUT_SECONDS = 60


@dataclass
class StaticAnalysisResult:
    findings: list[FindingSchema] = field(default_factory=list)
    tool_statuses: list[ToolExecutionStatus] = field(default_factory=list)


def _resolve_ruff_cmd() -> list[str] | None:
    ruff_bin = shutil.which("ruff")
    if ruff_bin:
        return [ruff_bin]
    # Fallback to `python -m ruff` so venv installs work even when Scripts/ isn't on PATH.
    try:
        probe = subprocess.run(
            [sys.executable, "-m", "ruff", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if probe.returncode == 0:
            return [sys.executable, "-m", "ruff"]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _get_tool_version(cmd: list[str]) -> str | None:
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


def _to_rel_posix(raw_filename: str, repo_root: Path) -> str:
    try:
        return Path(raw_filename).resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return raw_filename.replace("\\", "/")


def _map_ruff_rule(code: str, rel_path: str = "") -> tuple[FindingCategory, FindingSeverity, float]:
    """Map Ruff rule prefixes to standardized CodeSentinel category, severity, and confidence."""
    upper = code.upper()
    if upper in {"INVALID-SYNTAX"} or upper.startswith("E9"):
        return FindingCategory.SYNTAX, FindingSeverity.CRITICAL, 1.0
    if upper in {"F401", "F841", "F601"}:
        return FindingCategory.DEAD_CODE, FindingSeverity.LOW, 0.96
    if upper == "F811" and rel_path.lower().endswith(".ipynb"):
        return FindingCategory.DEAD_CODE, FindingSeverity.LOW, 0.85
    if upper.startswith("F82"):  # Undefined names (F821, F822, F823)
        return FindingCategory.BUG, FindingSeverity.HIGH, 0.97
    if upper == "E722":  # Bare except
        return FindingCategory.BUG, FindingSeverity.HIGH, 0.95
    if upper == "B905":  # zip() without strict= is a minor compatibility/style warning
        return FindingCategory.BUG, FindingSeverity.LOW, 0.82
    if upper.startswith("B"):  # flake8-bugbear
        high_bugbear = {"B006", "B007", "B008", "B012", "B014", "B018", "B023", "B026", "B030", "B033"}
        sev = FindingSeverity.HIGH if upper in high_bugbear else FindingSeverity.MEDIUM
        return FindingCategory.BUG, sev, 0.90
    if upper.startswith("SIM"):
        return FindingCategory.OPTIMIZATION, FindingSeverity.LOW, 0.82
    if upper == "S311":  # Non-cryptographic PRNG — low severity unless actually used for security
        return FindingCategory.SECURITY, FindingSeverity.LOW, 0.78
    if upper.startswith("S"):  # flake8-bandit security rules
        return FindingCategory.SECURITY, FindingSeverity.HIGH, 0.88
    if upper.startswith("PERF"):
        return FindingCategory.OPTIMIZATION, FindingSeverity.MEDIUM, 0.85
    if upper.startswith("F"):
        return FindingCategory.BUG, FindingSeverity.MEDIUM, 0.90
    return FindingCategory.BUG, FindingSeverity.LOW, 0.80


def run_ruff(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Ruff in JSON mode with safe read-only flags."""
    base_cmd = _resolve_ruff_cmd()
    if base_cmd is None:
        return [], ToolExecutionStatus(
            tool="ruff",
            available=False,
            ran=False,
            error="Ruff is not installed in this environment.",
        )

    version = _get_tool_version(base_cmd)
    cmd = [
        *base_cmd,
        "check",
        "--output-format",
        "json",
        "--no-cache",
        "--select",
        "E,F,B,PERF,SIM,S",
        "--ignore",
        "E501,S101",  # Ignore line-length noise & assert in tests
        "--exclude",
        ".git,node_modules,venv,.venv,__pycache__,dist,build,.next",
        str(repo_root),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], ToolExecutionStatus(
            tool="ruff",
            available=True,
            ran=False,
            version=version,
            error="Ruff timed out.",
        )
    except OSError as exc:
        return [], ToolExecutionStatus(
            tool="ruff",
            available=True,
            ran=False,
            version=version,
            error=str(exc),
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        if proc.returncode not in (0, 1):
            err = (proc.stderr or "Ruff failed with no output.").strip()[:300]
            return [], ToolExecutionStatus(
                tool="ruff",
                available=True,
                ran=False,
                version=version,
                error=err,
            )
        return [], ToolExecutionStatus(tool="ruff", available=True, ran=True, version=version, findings_count=0)

    try:
        raw_items = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return [], ToolExecutionStatus(
            tool="ruff",
            available=True,
            ran=False,
            version=version,
            error=f"Failed to parse Ruff JSON output: {exc}",
        )

    findings: list[FindingSchema] = []
    for item in raw_items:
        code = str(item.get("code") or "RUFF")
        message = str(item.get("message") or "Ruff diagnostic")
        loc = item.get("location") or {}
        end_loc = item.get("end_location") or loc
        line_start = max(int(loc.get("row") or 1), 1)
        line_end = max(int(end_loc.get("row") or line_start), line_start)
        rel_path = _to_rel_posix(str(item.get("filename") or ""), repo_root)
        fix = item.get("fix")
        category, severity, confidence = _map_ruff_rule(code, rel_path)

        # Skip S101/S311/noisy security rules inside test files.
        is_test_file = rel_path.startswith("tests/") or "/tests/" in rel_path or Path(rel_path).name.startswith("test_")
        if is_test_file and code.upper().startswith("S"):
            continue
        if code.upper() == "S311" and is_non_crypto_random_usage(repo_root, rel_path, line_start):
            continue

        findings.append(
            FindingSchema(
                file=rel_path,
                line_start=line_start,
                line_end=line_end,
                category=category,
                severity=severity,
                confidence=confidence,
                title=f"[{code}] {message}",
                description=f"Ruff rule {code} flagged this location: {message}",
                impact=_ruff_impact(category, code),
                evidence=f"Static linter ruff ({version or 'unknown'}) reported rule {code} at line {line_start}.",
                recommendation=(fix.get("message") if isinstance(fix, dict) else None)
                or f"Review and resolve Ruff rule {code}.",
                auto_fix_available=bool(fix),
            )
        )

    return findings, ToolExecutionStatus(
        tool="ruff",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def _ruff_impact(category: FindingCategory, code: str) -> str:
    if category == FindingCategory.SYNTAX:
        return "The file cannot be parsed or executed until the syntax error is fixed."
    if category == FindingCategory.SECURITY:
        return f"Potential security weakness detected by static rule {code}."
    if category == FindingCategory.DEAD_CODE:
        return "Unused code increases maintenance burden and clutter."
    if category == FindingCategory.OPTIMIZATION:
        return "Suboptimal construct may hurt readability or runtime efficiency."
    return "May cause unexpected runtime errors or incorrect program behavior."


def run_semgrep(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Semgrep if available on PATH (optional deterministic multi-language analyzer)."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=False,
            ran=False,
            error="Semgrep is not installed on PATH (optional for Phase 2).",
        )

    version = _get_tool_version([semgrep_bin])
    cmd = [
        semgrep_bin,
        "scan",
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--exclude=.git",
        "--exclude=node_modules",
        "--exclude=.venv",
        "--exclude=venv",
        "--exclude=__pycache__",
        "--exclude=dist",
        "--exclude=build",
        "--exclude=.next",
        "--config",
        "p/default",
        str(repo_root),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=True,
            ran=False,
            version=version,
            error="Semgrep scan timed out.",
        )
    except OSError as exc:
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=True,
            ran=False,
            version=version,
            error=str(exc),
        )

    if proc.returncode not in (0, 1) and not (proc.stdout or "").strip():
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=True,
            ran=False,
            version=version,
            error=(proc.stderr or f"Semgrep exited with code {proc.returncode}").strip()[:250],
        )

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=True,
            ran=False,
            version=version,
            error=f"Invalid Semgrep JSON output: {exc}",
        )
    if not isinstance(payload, dict):
        return [], ToolExecutionStatus(
            tool="semgrep",
            available=True,
            ran=False,
            version=version,
            error="Semgrep returned unexpected non-object JSON.",
        )

    findings: list[FindingSchema] = []
    for res in payload.get("results", []):
        extra = res.get("extra") or {}
        sev_raw = str(extra.get("severity") or "WARNING").upper()
        severity = {
            "ERROR": FindingSeverity.HIGH,
            "WARNING": FindingSeverity.MEDIUM,
            "INFO": FindingSeverity.LOW,
        }.get(sev_raw, FindingSeverity.MEDIUM)
        check_id = str(res.get("check_id") or "semgrep")
        short_id = check_id.split(".")[-1]
        is_security = "security" in check_id.lower() or "injection" in check_id.lower() or "xss" in check_id.lower()
        start_line = max(int((res.get("start") or {}).get("line") or 1), 1)
        end_line = max(int((res.get("end") or {}).get("line") or start_line), start_line)
        rel_path = _to_rel_posix(str(res.get("path") or ""), repo_root)
        message = str(extra.get("message") or short_id)

        findings.append(
            FindingSchema(
                file=rel_path,
                line_start=start_line,
                line_end=end_line,
                category=FindingCategory.SECURITY if is_security else FindingCategory.BUG,
                severity=severity,
                confidence=0.88,
                title=f"[semgrep:{short_id}] {message[:120]}",
                description=message,
                impact="Flagged by Semgrep static pattern matching.",
                evidence=str(extra.get("lines") or "").strip()[:300],
                recommendation=str((extra.get("metadata") or {}).get("fix") or "Review and remediate the matched pattern."),
                auto_fix_available=bool(extra.get("fix")),
            )
        )

    return findings, ToolExecutionStatus(
        tool="semgrep",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def run_static_analysis(repo_root: Path, has_python: bool = True) -> StaticAnalysisResult:
    result = StaticAnalysisResult()
    if has_python:
        ruff_findings, ruff_status = run_ruff(repo_root)
        result.findings.extend(ruff_findings)
        result.tool_statuses.append(ruff_status)

    semgrep_findings, semgrep_status = run_semgrep(repo_root)
    result.findings.extend(semgrep_findings)
    result.tool_statuses.append(semgrep_status)
    return result
