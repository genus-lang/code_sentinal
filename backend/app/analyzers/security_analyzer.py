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
            encoding="utf-8",
            errors="replace",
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


def _to_rel_posix(raw_path: str, repo_root: Path) -> str:
    try:
        return Path(raw_path).resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return raw_path.replace("\\", "/")


def is_non_crypto_random_usage(repo_root: Path, rel_path: str, line_no: int) -> bool:
    """Return True when S311/B311 flags pseudo-random usage clearly meant for ML/UI/augmentation, not crypto."""
    full_path = (repo_root / rel_path).resolve()
    if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
        return False
    try:
        raw = full_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False

    lower_all = raw.lower()
    # For notebooks, scan raw text directly; for .py files, inspect a window around line_no.
    if rel_path.lower().endswith(".ipynb"):
        window = lower_all
    else:
        lines = raw.splitlines()
        lo = max(0, line_no - 12)
        hi = min(len(lines), line_no + 8)
        window = "\n".join(lines[lo:hi]).lower()

    crypto_terms = (
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "otp",
        "nonce",
        "salt",
        "csrf",
        "session_id",
        "auth",
        "pin",
        "crypt",
        "hmac",
        "signature",
        "private_key",
        "recovery_code",
    )
    if any(re.search(rf"\b{term}\b", window) for term in crypto_terms):
        return False

    ml_import_terms = (
        "tensorflow",
        "torch",
        "keras",
        "sklearn",
        "scikit-learn",
        "numpy",
        "matplotlib",
        "imageenhance",
        "cv2",
        "albumentations",
        "torchvision",
        "imgaug",
        "pillow",
        "from pil",
    )
    ml_context_terms = (
        "augment",
        "brightness",
        "contrast",
        "jitter",
        "flip",
        "transpose",
        "dropout",
        "shuffle",
        "sample(",
        "batch",
        "epoch",
        "dataset",
        "training",
        "random.uniform(",
        "random.gauss(",
        "random.normalvariate(",
    )
    has_ml_import = any(term in lower_all for term in ml_import_terms)
    has_ml_context = any(term in window for term in ml_context_terms)
    return has_ml_import and has_ml_context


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
            encoding="utf-8",
            errors="replace",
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
        if proc.returncode not in (0, 1):
            return [], ToolExecutionStatus(
                tool="bandit",
                available=True,
                ran=False,
                version=version,
                error=(proc.stderr or f"Bandit exited with code {proc.returncode}").strip()[:250],
            )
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
        if test_id == "B311" and is_non_crypto_random_usage(repo_root, rel_path, line_no):
            continue
        line_range = item.get("line_range") or []
        end_line = max(line_no, max((int(x) for x in line_range if isinstance(x, int)), default=line_no))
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


_GITLEAKS_IGNORED_SEGMENTS: frozenset[str] = frozenset(
    {".next", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage", ".cache"}
)


def _is_git_tracked(repo_root: Path, rel_path: str) -> bool | None:
    """Return True if tracked in git, False if untracked/ignored, or None if not a git repo."""
    if not (repo_root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "--error-unmatch", rel_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None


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
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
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
        if proc.returncode not in (0, 1):
            return [], ToolExecutionStatus(
                tool="gitleaks",
                available=True,
                ran=False,
                version=version,
                error=(proc.stderr or f"Gitleaks exited with code {proc.returncode}").strip()[:250],
            )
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
        path_parts = set(Path(rel).parts)
        if path_parts & _GITLEAKS_IGNORED_SEGMENTS:
            continue
        # Local untracked/gitignored .env files are runtime config, not leaked repo secrets.
        # If a .env file IS committed to git (or there is no .git metadata), keep flagging it!
        name_low = Path(rel).name
        if (
            (name_low == ".env" or name_low.startswith(".env."))
            and not name_low.endswith(".example")
            and _is_git_tracked(repo_root, rel) is False
        ):
            continue
        line_no = max(int(item.get("StartLine") or 1), 1)
        rule = str(item.get("RuleID") or "secret")
        # Ignore the well-known stock NestJS README Shields.io sample badge token URL.
        if rule == "generic-api-key" and rel.lower().endswith("readme.md"):
            try:
                candidate = (repo_root / rel).resolve()
                if candidate.is_file() and candidate.is_relative_to(repo_root.resolve()):
                    readme_lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
                    line_txt = readme_lines[line_no - 1] if 1 <= line_no <= len(readme_lines) else ""
                    if "img.shields.io/circleci/" in line_txt and "nestjs/nest" in line_txt:
                        continue
            except OSError:
                pass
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
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode not in (0, 1) and not (proc.stdout or "").strip():
            return [], ToolExecutionStatus(
                tool="pip-audit",
                available=True,
                ran=False,
                version=version,
                error=(proc.stderr or f"pip-audit exited with code {proc.returncode}").strip()[:250],
            )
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
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict) or (payload.get("error") and not payload.get("vulnerabilities")):
            err_obj = payload.get("error") if isinstance(payload, dict) else None
            msg = str((err_obj or {}).get("summary") or err_obj or "npm audit failed.")[:250]
            return [], ToolExecutionStatus(tool="npm-audit", available=True, ran=False, version=version, error=msg)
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


def run_pnpm_audit(repo_root: Path) -> tuple[list[FindingSchema], ToolExecutionStatus]:
    """Run optional pnpm audit when pnpm-lock.yaml exists (network-dependent)."""
    pnpm_bin = shutil.which("pnpm")
    if not pnpm_bin:
        return [], ToolExecutionStatus(
            tool="pnpm-audit",
            available=False,
            ran=False,
            error="pnpm is not installed on PATH.",
        )
    if not (repo_root / "pnpm-lock.yaml").is_file():
        return [], ToolExecutionStatus(
            tool="pnpm-audit",
            available=True,
            ran=False,
            error="No root pnpm-lock.yaml found.",
        )

    version = _get_version([pnpm_bin])
    try:
        proc = subprocess.run(
            [pnpm_bin, "audit", "--json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        raw_out = (proc.stdout or "").strip()
        if not raw_out and proc.returncode not in (0, 1):
            return [], ToolExecutionStatus(
                tool="pnpm-audit",
                available=True,
                ran=False,
                version=version,
                error=(proc.stderr or f"pnpm audit exited with code {proc.returncode}").strip()[:250],
            )
        payload = json.loads(raw_out) if raw_out.startswith("{") else {}
        if not isinstance(payload, dict) or (payload.get("error") and not payload.get("advisories")):
            return [], ToolExecutionStatus(
                tool="pnpm-audit",
                available=True,
                ran=False,
                version=version,
                error=str((payload or {}).get("error") or "pnpm audit returned invalid JSON.")[:250],
            )
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return [], ToolExecutionStatus(
            tool="pnpm-audit",
            available=True,
            ran=False,
            version=version,
            error=str(exc)[:250],
        )

    findings: list[FindingSchema] = []
    advisories = payload.get("advisories") or {}
    if isinstance(advisories, dict):
        for adv_id, info in advisories.items():
            if not isinstance(info, dict):
                continue
            pkg = str(info.get("module_name") or "package")
            sev_raw = str(info.get("severity") or "moderate").upper()
            severity = {
                "CRITICAL": FindingSeverity.CRITICAL,
                "HIGH": FindingSeverity.HIGH,
                "MODERATE": FindingSeverity.MEDIUM,
                "LOW": FindingSeverity.LOW,
            }.get(sev_raw, FindingSeverity.MEDIUM)
            title_txt = str(info.get("title") or f"Vulnerability {adv_id}").strip()
            patched = str(info.get("patched_versions") or "latest patched version")
            findings.append(
                FindingSchema(
                    file="pnpm-lock.yaml",
                    line_start=1,
                    line_end=1,
                    category=FindingCategory.SECURITY,
                    severity=severity,
                    confidence=0.95,
                    title=f"[pnpm:{adv_id}] Vulnerable dependency '{pkg}' ({sev_raw})",
                    description=title_txt[:600],
                    impact="Known vulnerabilities in third-party packages can expose the app to exploitation.",
                    evidence=f"pnpm audit advisory={adv_id}, module={pkg}, vulnerable={info.get('vulnerable_versions', '?')}",
                    recommendation=f"Upgrade '{pkg}' to {patched}.",
                    detection_sources=["PNPM_AUDIT"],
                )
            )

    return findings, ToolExecutionStatus(
        tool="pnpm-audit",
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
            encoding="utf-8",
            errors="replace",
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
        raw_out = (proc.stdout or "").strip()
        if not raw_out and proc.returncode not in (0, 1):
            return [], ToolExecutionStatus(
                tool="osv-scanner",
                available=True,
                ran=False,
                version=version,
                error=(proc.stderr or f"osv-scanner exited with code {proc.returncode}").strip()[:250],
            )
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
    stripped = value.strip()
    lower = stripped.lower()
    if not lower or len(lower) < 4:
        return True
    # Masked UI strings such as '••••••••', '●●●●', '****', '····', 'xxxx'
    if re.fullmatch(r"[*•●·▪xX\-_]+", stripped):
        return True
    exact_placeholders = {
        "changeme",
        "change-me",
        "change_me",
        "replace-me",
        "replace_me",
        "example",
        "placeholder",
        "dummy",
        "fake",
        "test",
        "testing",
        "localhost",
        "none",
        "null",
        "todo",
        "tbd",
        "sample",
        "password",
        "secret",
    }
    if lower in exact_placeholders:
        return True
    prefix_placeholders = (
        "your_",
        "your-",
        "<your",
        "changeme",
        "change-me",
        "change_me",
        "replace-me",
        "replace_me",
        "example_",
        "example-",
        "placeholder",
        "dummy_",
        "dummy-",
        "fake_",
        "fake-",
        "xxx",
    )
    if lower.startswith(prefix_placeholders):
        return True
    tokens = [t for t in re.split(r"[\s_\-./:]+", lower) if t]
    return bool(tokens) and all(t in exact_placeholders or re.fullmatch(r"[*•●·▪x]+", t) for t in tokens)
