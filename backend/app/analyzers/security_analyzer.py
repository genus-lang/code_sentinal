"""Security tool runners (Bandit + optional Gitleaks, pip-audit, npm audit) and secret redaction."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from app.schemas.analysis import ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity

SUBPROCESS_TIMEOUT_SECONDS = 90


def redact_secret(value: str) -> str:
    """Redact sensitive values so raw secrets are never persisted or echoed."""
    stripped = value.strip()
    if len(stripped) <= 8:
        return "[REDACTED]"
    return f"{stripped[:4]}...{stripped[-2:]}"


def _resolve_python_tool(name: str) -> list[str] | None:
    bin_path = shutil.which(name)
    if bin_path:
        return [bin_path]
    try:
        probe = subprocess.run(
            [sys.executable, "-m", name, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if probe.returncode == 0:
            return [sys.executable, "-m", name]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _get_version(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run([*cmd, "--version"], capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode == 0:
            return (proc.stdout or proc.stderr).strip().splitlines()[0][:80]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _to_rel_posix(raw_path: str, repo_root: Path) -> str:
    try:
        return Path(raw_path).resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return raw_path.replace("\\", "/")


def _map_bandit_severity(raw: str) -> FindingSeverity:
    return {
        "HIGH": FindingSeverity.HIGH,
        "MEDIUM": FindingSeverity.MEDIUM,
        "LOW": FindingSeverity.LOW,
    }.get(raw.upper(), FindingSeverity.MEDIUM)


def _map_bandit_confidence(raw: str) -> float:
    return {"HIGH": 0.92, "MEDIUM": 0.78, "LOW": 0.62}.get(raw.upper(), 0.75)


def run_bandit(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Bandit static security scanner in read-only JSON mode."""
    base_cmd = _resolve_python_tool("bandit")
    if base_cmd is None:
        return [], ToolExecutionStatus(
            tool="bandit",
            available=False,
            ran=False,
            error="Bandit is not installed in this environment.",
        )

    version = _get_version(base_cmd)
    cmd = [
        *base_cmd,
        "-r",
        str(repo_root),
        "-f",
        "json",
        "-q",
        "-x",
        ".git,node_modules,venv,.venv,__pycache__,dist,build,.next,tests,test",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], ToolExecutionStatus(
            tool="bandit",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return [], ToolExecutionStatus(tool="bandit", available=True, ran=True, version=version, findings_count=0)

    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return [], ToolExecutionStatus(
            tool="bandit",
            available=True,
            ran=False,
            version=version,
            error=f"Invalid Bandit JSON output: {exc}",
        )

    findings: list[FindingSchema] = []
    for item in payload.get("results", []):
        test_id = str(item.get("test_id") or "B000")
        # Skip assert_used (B101) noise in case non-test files use asserts lightly.
        if test_id == "B101":
            continue
        rel_path = _to_rel_posix(str(item.get("filename") or ""), repo_root)
        line_no = max(int(item.get("line_number") or 1), 1)
        end_line = max(line_no, int(item.get("end_col_offset") and line_no or line_no))
        issue_text = str(item.get("issue_text") or "Bandit security warning")
        cwe = (item.get("issue_cwe") or {}).get("id")
        cwe_label = f" (CWE-{cwe})" if cwe else ""
        severity = _map_bandit_severity(str(item.get("issue_severity") or "MEDIUM"))
        confidence = _map_bandit_confidence(str(item.get("issue_confidence") or "MEDIUM"))
        raw_code = str(item.get("code") or "").strip()[:220]
        # Avoid echoing raw secret literals reported by B105/B106/B107.
        evidence = (
            "[REDACTED potential credential assignment]"
            if test_id in {"B105", "B106", "B107"}
            else raw_code
        )

        findings.append(
            FindingSchema(
                file=rel_path,
                line_start=line_no,
                line_end=end_line,
                category=FindingCategory.SECURITY,
                severity=severity,
                confidence=confidence,
                title=f"[bandit:{test_id}] {issue_text[:120]}{cwe_label}",
                description=f"Bandit rule {test_id}{cwe_label}: {issue_text}",
                impact="Potential security vulnerability identified by static security analysis.",
                evidence=evidence,
                recommendation=str(item.get("more_info") or f"Review and remediate Bandit rule {test_id}."),
                auto_fix_available=False,
            )
        )

    return findings, ToolExecutionStatus(
        tool="bandit",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def run_gitleaks(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Gitleaks secret scanner if available on PATH (always redacts matches)."""
    bin_path = shutil.which("gitleaks")
    if not bin_path:
        return [], ToolExecutionStatus(
            tool="gitleaks",
            available=False,
            ran=False,
            error="Gitleaks is not installed on PATH (optional; built-in secret scanner ran).",
        )

    version = _get_version([bin_path])
    cmd = [
        bin_path,
        "detect",
        "--no-git",
        "--source",
        str(repo_root),
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--redact",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], ToolExecutionStatus(
            tool="gitleaks",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return [], ToolExecutionStatus(tool="gitleaks", available=True, ran=True, version=version, findings_count=0)

    try:
        items = json.loads(stdout)
    except json.JSONDecodeError:
        return [], ToolExecutionStatus(
            tool="gitleaks",
            available=True,
            ran=False,
            version=version,
            error="Failed to parse Gitleaks JSON output.",
        )

    findings: list[FindingSchema] = []
    for item in items if isinstance(items, list) else []:
        rel = _to_rel_posix(str(item.get("File") or ""), repo_root)
        line_no = max(int(item.get("StartLine") or 1), 1)
        rule = str(item.get("RuleID") or "secret")
        findings.append(
            FindingSchema(
                file=rel,
                line_start=line_no,
                line_end=line_no,
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.CRITICAL,
                confidence=0.95,
                title=f"[gitleaks:{rule}] Hardcoded secret detected",
                description=f"Gitleaks matched rule '{rule}' (value redacted).",
                impact="Exposed secrets allow unauthorized access to accounts, APIs, or infrastructure.",
                evidence=f"Rule {rule} at {rel}:{line_no} [REDACTED]",
                recommendation="Revoke/rotate the secret immediately and load credentials from environment variables or a secret manager.",
            )
        )

    return findings, ToolExecutionStatus(
        tool="gitleaks",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def run_pip_audit(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run optional pip-audit against requirements.txt (network-dependent)."""
    base_cmd = _resolve_python_tool("pip_audit") or ([shutil.which("pip-audit")] if shutil.which("pip-audit") else None)
    if base_cmd is None or base_cmd == [None]:
        return [], ToolExecutionStatus(
            tool="pip-audit",
            available=False,
            ran=False,
            error="pip-audit is not installed (optional dependency vulnerability audit).",
        )

    req_file = repo_root / "requirements.txt"
    if not req_file.is_file():
        return [], ToolExecutionStatus(
            tool="pip-audit",
            available=True,
            ran=False,
            error="No root requirements.txt found.",
        )

    version = _get_version(base_cmd)
    cmd = [*base_cmd, "-r", str(req_file), "-f", "json", "--progress-spinner", "off"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT_SECONDS, check=False)
        payload = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return [], ToolExecutionStatus(
            tool="pip-audit",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    findings: list[FindingSchema] = []
    for dep in payload.get("dependencies", []):
        pkg_name = str(dep.get("name") or "package")
        pkg_ver = str(dep.get("version") or "?")
        for vuln in dep.get("vulns", []):
            vuln_id = str(vuln.get("id") or "VULN")
            fix_vers = ", ".join(vuln.get("fix_versions") or []) or "latest patched release"
            desc = str(vuln.get("description") or f"Known vulnerability {vuln_id}")[:600]
            findings.append(
                FindingSchema(
                    file="requirements.txt",
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    confidence=0.98,
                    title=f"Vulnerable dependency '{pkg_name}=={pkg_ver}' ({vuln_id})",
                    description=desc,
                    impact="Known CVEs in third-party packages can expose the application to exploitation.",
                    evidence=f"pip-audit flagged {pkg_name}=={pkg_ver} for {vuln_id}",
                    recommendation=f"Upgrade '{pkg_name}' to {fix_vers}.",
                )
            )

    return findings, ToolExecutionStatus(
        tool="pip-audit",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def run_npm_audit(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run optional npm audit when package-lock.json exists (network-dependent)."""
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return [], ToolExecutionStatus(
            tool="npm-audit",
            available=False,
            ran=False,
            error="npm is not installed on PATH.",
        )
    if not (repo_root / "package-lock.json").is_file():
        return [], ToolExecutionStatus(
            tool="npm-audit",
            available=True,
            ran=False,
            error="No root package-lock.json found.",
        )

    version = _get_version([npm_bin])
    try:
        proc = subprocess.run(
            [npm_bin, "audit", "--json", "--package-lock-only"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        payload = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return [], ToolExecutionStatus(
            tool="npm-audit",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    findings: list[FindingSchema] = []
    vulns = payload.get("vulnerabilities") or {}
    if isinstance(vulns, dict):
        for pkg, info in vulns.items():
            if not isinstance(info, dict):
                continue
            sev_raw = str(info.get("severity") or "moderate").upper()
            severity = {
                "CRITICAL": FindingSeverity.CRITICAL,
                "HIGH": FindingSeverity.HIGH,
                "MODERATE": FindingSeverity.MEDIUM,
                "LOW": FindingSeverity.LOW,
            }.get(sev_raw, FindingSeverity.MEDIUM)
            findings.append(
                FindingSchema(
                    file="package.json",
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.SECURITY,
                    severity=severity,
                    confidence=0.95,
                    title=f"Vulnerable npm dependency '{pkg}' ({sev_raw})",
                    description=f"npm audit reported a {sev_raw.lower()} severity vulnerability affecting '{pkg}'.",
                    impact="Dependency vulnerabilities can lead to supply-chain or runtime exploits.",
                    evidence=f"npm audit package={pkg}, range={info.get('range', '?')}",
                    recommendation="Run `npm audit fix` or upgrade the package to a patched version.",
                )
            )

    return findings, ToolExecutionStatus(
        tool="npm-audit",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def run_osv_scanner(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run Google OSV-Scanner across all detected lockfiles/manifests and normalize into FindingSchema."""
    bin_path = shutil.which("osv-scanner")
    if not bin_path:
        return [], ToolExecutionStatus(
            tool="osv-scanner",
            available=False,
            ran=False,
            error="osv-scanner is not installed on PATH.",
        )

    version = _get_version([bin_path])
    cmd = [bin_path, "scan", "--format", "json", "--recursive", str(repo_root)]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        raw_out = (proc.stdout or "").strip()
        payload = json.loads(raw_out) if raw_out.startswith("{") else {}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return [], ToolExecutionStatus(
            tool="osv-scanner",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    findings: list[FindingSchema] = []
    results = payload.get("results") or []
    if isinstance(results, list):
        for res in results:
            if not isinstance(res, dict):
                continue
            source_info = res.get("source") or {}
            rel_file = _to_rel_posix(str(source_info.get("path") or "dependencies"), repo_root)
            for pkg_entry in res.get("packages") or []:
                if not isinstance(pkg_entry, dict):
                    continue
                pkg_meta = pkg_entry.get("package") or {}
                pkg_name = str(pkg_meta.get("name") or "unknown")
                pkg_ver = str(pkg_meta.get("version") or "?")
                for vuln in pkg_entry.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    vid = str(vuln.get("id") or "OSV")
                    summary = str(vuln.get("summary") or vuln.get("details") or "Known dependency vulnerability").strip()
                    db_spec = vuln.get("database_specific") or {}
                    sev_raw = str(db_spec.get("severity") or "MEDIUM").upper()
                    severity = {
                        "CRITICAL": FindingSeverity.CRITICAL,
                        "HIGH": FindingSeverity.HIGH,
                        "MODERATE": FindingSeverity.MEDIUM,
                        "MEDIUM": FindingSeverity.MEDIUM,
                        "LOW": FindingSeverity.LOW,
                    }.get(sev_raw, FindingSeverity.MEDIUM)
                    findings.append(
                        FindingSchema(
                            file=rel_file,
                            line_start=1,
                            line_end=1,
                            category=FindingCategory.SECURITY,
                            severity=severity,
                            confidence=0.95,
                            title=f"[osv:{vid}] Vulnerable dependency '{pkg_name}@{pkg_ver}'",
                            description=summary[:600],
                            impact="Known vulnerability in a third-party dependency may allow exploitation.",
                            evidence=f"OSV-Scanner matched {vid} in {pkg_name}@{pkg_ver} ({rel_file})",
                            recommendation=f"Upgrade '{pkg_name}' to a patched version referenced by {vid}.",
                            detection_sources=["OSV_SCANNER"],
                        )
                    )

    return findings, ToolExecutionStatus(
        tool="osv-scanner",
        available=True,
        ran=True,
        version=version,
        findings_count=len(findings),
    )


def looks_like_placeholder(value: str) -> bool:
    lower = value.strip().lower()
    if not lower or len(lower) < 4:
        return True
    placeholders = (
        "changeme",
        "change-me",
        "replace-me",
        "replace_me",
        "example",
        "placeholder",
        "your_",
        "your-",
        "<your",
        "xxx",
        "dummy",
        "fake",
        "test",
        "localhost",
        "none",
        "null",
    )
    return any(p in lower for p in placeholders) or bool(re.fullmatch(r"\*+", lower))
