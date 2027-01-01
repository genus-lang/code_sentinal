"""Agent 4: Security Review Agent.

Detects:
- SQL Injection (CWE-89)
- Cross-Site Scripting / XSS (CWE-79)
- Hardcoded credentials & exposed secrets (CWE-798) — always redacted in output
- Insecure authentication / JWT misconfiguration (CWE-347)
- Broken authorization hints on sensitive routes (CWE-862)
- Insecure deserialization (pickle, yaml.load, marshal, shelve) (CWE-502)
- Path traversal risks (CWE-22)
- Weak cryptography (MD5, SHA1, insecure random for secrets) (CWE-327)
- Sensitive data exposure in logs/prints (CWE-532)
- Command injection (shell=True, os.system, child_process.exec) (CWE-78)
- TLS verification disabled (verify=False) (CWE-295)
- Optional Bandit, Gitleaks, pip-audit, and npm audit integration
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from app.analyzers.security_analyzer import (
    looks_like_placeholder,
    redact_secret,
    run_bandit,
    run_gitleaks,
    run_npm_audit,
    run_osv_scanner,
    run_pip_audit,
    run_pnpm_audit,
)
from app.schemas.analysis import SecuritySummary, ToolExecutionStatus
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity
from app.schemas.repository import RepositoryContextMap

# High-precision secret token patterns (always redacted before emission).
_SECRET_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("API Secret Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
)

_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b(?P<name>[a-z0-9_]*(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|jwt_secret)[a-z0-9_]*)\b
    \s*[:=]\s*
    (?P<quote>['"])(?P<val>[^'"]{6,})(?P=quote)
    """
)

_SQL_KEYWORD_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|MERGE)\b", re.IGNORECASE)
_SENSITIVE_LOG_VAR_RE = re.compile(
    r"(?:password|passwd|secret|token|api_key|apikey|authorization|credit_card|cvv|ssn)",
    re.IGNORECASE,
)
_AUTH_GUARD_HINTS = (
    "depends",
    "current_user",
    "auth",
    "role",
    "permission",
    "jwt",
    "login_required",
    "verify_token",
    "require_",
    "security",
)
_SENSITIVE_ROUTE_HINTS = ("/admin", "/delete", "/users/", "/payment", "/billing", "/transfer", "/account")
_PATH_INPUT_HINTS = ("filename", "file_path", "filepath", "user_path", "req.", "request.", "query", "params")
_PATH_SAFE_GUARDS = ("is_relative_to", "basename", "secure_filename", "startswith(base", "realpath")


class SecurityReviewAgent:
    """Hybrid security auditing agent combining AST checks, secret scanning, and Bandit/Gitleaks/audits."""

    def analyze(
        self,
        repo_root: Path,
        context_map: RepositoryContextMap,
        run_external_tools: bool = True,
        run_dependency_audits: bool = False,
    ) -> tuple[list[FindingSchema], list[ToolExecutionStatus], SecuritySummary]:
        findings: list[FindingSchema] = []
        tool_statuses: list[ToolExecutionStatus] = []

        for pf in context_map.files:
            lower_name = Path(pf.path).name.lower()
            is_template = pf.path.lower().endswith((".html", ".htm", ".jinja", ".jinja2"))
            # Skip template env files and docs for secret-assignment rules, still scan source/config/templates.
            if not is_template and pf.role not in {"source", "config"}:
                continue
            if lower_name.startswith(".env.example"):
                continue

            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                raw_bytes = full_path.read_bytes()
                if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                    source = raw_bytes.decode("utf-16", errors="ignore")
                elif raw_bytes.startswith(b"\xef\xbb\xbf"):
                    source = raw_bytes.decode("utf-8-sig", errors="ignore")
                else:
                    source = raw_bytes.decode("utf-8", errors="ignore")
            except OSError:
                continue

            if is_template:
                findings.extend(_analyze_template_security(source, pf.path))
                continue

            findings.extend(self._scan_secrets(source, pf.path))

            if pf.role != "source":
                continue

            if pf.language == "python" and not pf.syntax_errors:
                findings.extend(self._analyze_python_security(source, pf.path))
            elif pf.language in {"javascript", "typescript", "tsx"}:
                findings.extend(self._analyze_js_security(source, pf.path))

        tool_statuses.append(
            ToolExecutionStatus(
                tool="codesentinel-security",
                available=True,
                ran=True,
                version="0.5.0",
                findings_count=len(findings),
            )
        )

        if run_external_tools:
            if "python" in context_map.languages:
                b_findings, b_status = run_bandit(repo_root)
                findings.extend(b_findings)
                tool_statuses.append(b_status)

            g_findings, g_status = run_gitleaks(repo_root)
            findings.extend(g_findings)
            tool_statuses.append(g_status)

            if run_dependency_audits:
                osv_findings, osv_status = run_osv_scanner(repo_root)
                findings.extend(osv_findings)
                tool_statuses.append(osv_status)
                if any(m.kind == "requirements.txt" for m in context_map.manifests):
                    p_findings, p_status = run_pip_audit(repo_root)
                    findings.extend(p_findings)
                    tool_statuses.append(p_status)
                if any(m.kind == "package.json" for m in context_map.manifests):
                    if (repo_root / "pnpm-lock.yaml").is_file() and not (repo_root / "package-lock.json").is_file():
                        pn_findings, pn_status = run_pnpm_audit(repo_root)
                        findings.extend(pn_findings)
                        tool_statuses.append(pn_status)
                    else:
                        n_findings, n_status = run_npm_audit(repo_root)
                        findings.extend(n_findings)
                        tool_statuses.append(n_status)

        summary = build_security_summary(findings)
        return findings, tool_statuses, summary

    def _scan_secrets(self, source: str, file_path: str) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        lines = source.splitlines()
        seen_lines: set[int] = set()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//")):
                continue

            matched_token = False
            for label, pattern in _SECRET_TOKEN_PATTERNS:
                m = pattern.search(line)
                if m:
                    seen_lines.add(idx)
                    matched_token = True
                    findings.append(
                        FindingSchema(
                            file=file_path,
                            line_start=idx,
                            line_end=idx,
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.CRITICAL,
                            confidence=0.97,
                            title=f"Hardcoded secret exposed: {label} (CWE-798)",
                            description=f"A credential matching '{label}' appears hardcoded in source control (value redacted).",
                            impact="Anyone with repository access can compromise the associated account or service.",
                            evidence=f"Detected {label}: {redact_secret(m.group(0))}",
                            recommendation="Revoke and rotate this credential immediately, then load it via environment variables or a secret manager.",
                        )
                    )
                    break

            if matched_token or idx in seen_lines:
                continue

            assign = _SECRET_ASSIGN_RE.search(line)
            if assign:
                val = assign.group("val")
                var_name = assign.group("name")
                if looks_like_placeholder(val):
                    continue
                # Skip config keys specifying field/header/param names (e.g., `passwordField: 'password'`).
                if re.search(r"(?:field|param|header|column|selector|label|attr|prop|route|path)$", var_name, re.IGNORECASE):
                    continue
                # Skip common non-secret env-var lookups or field-name strings like `password = "password"`.
                low_line = line.lower()
                if (
                    val.lower() == var_name.lower()
                    or "getenv" in low_line
                    or "environ" in low_line
                    or "process.env" in low_line
                    or "import.meta.env" in low_line
                ):
                    continue
                # Skip browser storage key names (e.g., `const ACCESS_TOKEN_KEY = 'portfolio_admin_access'`).
                if (
                    var_name.upper().endswith("_KEY")
                    and re.fullmatch(r"[a-z][a-z0-9_.-]{2,48}", val)
                    and ("localstorage" in source.lower() or "sessionstorage" in source.lower())
                    and re.search(rf"(?:local|session)Storage\.(?:get|set|remove)Item\(\s*{re.escape(var_name)}\b", source)
                ):
                    continue
                # Skip schema/dict key descriptions with spaces (likely error messages).
                if " " in val and len(val.split()) >= 3:
                    continue
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.84,
                        title=f"Hardcoded credential assigned to '{var_name}' (CWE-798)",
                        description=f"Variable '{var_name}' is assigned a hardcoded literal string (value redacted).",
                        impact="Hardcoded passwords, tokens, or keys risk unauthorized access and complicate rotation.",
                        evidence=f"{var_name} = {redact_secret(val)}",
                        recommendation="Move this value to environment variables or a secret management vault.",
                    )
                )
        return findings

    def _analyze_python_security(self, source: str, file_path: str) -> list[FindingSchema]:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            return []
        visitor = _PythonSecurityVisitor(file_path, source.splitlines())
        visitor.visit(tree)
        return visitor.findings

    def _analyze_js_security(self, source: str, file_path: str) -> list[FindingSchema]:
        findings: list[FindingSchema] = []
        lines = source.splitlines()

        xss_re = re.compile(r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()")
        static_string_maps = _collect_static_js_object_literals(source)
        sql_interp_re = re.compile(r"\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)")
        cmd_re = re.compile(r"\bchild_process\.exec\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+)")
        crypto_re = re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)")
        path_re = re.compile(r"\b(?:readFile|readFileSync|sendFile)\s*\([^)]*(?:req\.query|req\.params|req\.body)")
        jwt_decode_re = re.compile(r"\bjwt\.decode\s*\(")

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "/*", "*")):
                continue

            if (
                xss_re.search(line)
                and not _is_safe_static_dom_write(line, idx - 1, lines, static_string_maps, source)
                and not _is_shadcn_chart_style_tag(source, lines, idx - 1)
            ):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.88,
                        title="Potential Cross-Site Scripting (XSS) sink (CWE-79)",
                        description="Rendering raw HTML strings can execute attacker-controlled JavaScript if input is unsanitized.",
                        impact="Session hijacking, credential theft, or defacement in user browsers.",
                        evidence=stripped[:200],
                        recommendation="Escape/sanitize HTML (e.g., DOMPurify) or use safe text rendering APIs.",
                    )
                )
            if sql_interp_re.search(line) and _SQL_KEYWORD_RE.search(line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        confidence=0.93,
                        title="SQL injection risk via interpolated query (CWE-89)",
                        description="Constructing SQL queries with template literals or string concatenation allows injection.",
                        impact="Attackers may read, modify, or delete arbitrary database data.",
                        evidence=stripped[:200],
                        recommendation="Use parameterized queries / prepared statements instead of string interpolation.",
                    )
                )
            if cmd_re.search(line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        confidence=0.92,
                        title="Command injection risk in child_process.exec (CWE-78)",
                        description="Passing interpolated strings to a shell execution call enables OS command injection.",
                        impact="Arbitrary command execution on the host server.",
                        evidence=stripped[:200],
                        recommendation="Use `execFile` or `spawn` with an argument array and avoid shell interpolation.",
                    )
                )
            if crypto_re.search(line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.90,
                        title="Weak cryptographic hash algorithm (MD5/SHA1) (CWE-327)",
                        description="MD5 and SHA1 are vulnerable to collision attacks and unsuitable for security uses.",
                        impact="Weakened integrity checks and password/token security.",
                        evidence=stripped[:200],
                        recommendation="Use SHA-256/SHA-512 for digests and bcrypt/argon2/scrypt for passwords.",
                    )
                )
            if path_re.search(line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.88,
                        title="Potential path traversal from request input (CWE-22)",
                        description="Request parameters are passed directly into a file access call.",
                        impact="Attackers could read arbitrary files (e.g., ../../etc/passwd).",
                        evidence=stripped[:200],
                        recommendation="Validate canonical paths remain within an allowed base directory.",
                    )
                )
            if jwt_decode_re.search(line) and "verify" not in line.lower():
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.78,
                        title="Insecure JWT decoding without verification (CWE-347)",
                        description="`jwt.decode()` reads claims without validating the token signature.",
                        impact="Attackers can forge arbitrary claims and impersonate users.",
                        evidence=stripped[:200],
                        recommendation="Use `jwt.verify()` with an explicit algorithm allowlist.",
                    )
                )
            if re.search(r"\bconsole\.log\s*\(", line) and _console_log_has_dynamic_sensitive_arg(line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.80,
                        title="Sensitive data exposure in console output (CWE-532)",
                        description="A potentially sensitive identifier (password/token/secret) is logged.",
                        impact="Secrets may leak into centralized logs, CI output, or browser consoles.",
                        evidence=stripped[:200],
                        recommendation="Remove sensitive fields from log statements or mask them before logging.",
                    )
                )

            # Hardcoded secret fallback: `process.env.JWT_SECRET || 'change-me-access'` (even placeholder-looking literals are dangerous fallbacks!)
            secret_fb = re.search(
                r"""\bprocess\.env\.([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_?KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*(?:\|\||\?\?)\s*(['"])([^'"]{3,})\2""",
                line,
            )
            if secret_fb and secret_fb.group(3).strip():
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.92,
                        title=f"Hardcoded fallback secret for '{secret_fb.group(1)}' (CWE-798)",
                        description=f"If `{secret_fb.group(1)}` is unset at runtime, the app silently falls back to a hardcoded literal secret.",
                        impact="Allows token forgery or unauthorized access whenever the environment variable is missing.",
                        evidence=f"process.env.{secret_fb.group(1)} || {redact_secret(secret_fb.group(3))}",
                        recommendation=f"Fail fast on startup if `{secret_fb.group(1)}` is missing instead of using a default literal.",
                    )
                )

            # Insecure PRNG (`Math.random()`) used for security tokens, OTPs, secrets, or session IDs.
            if "Math.random(" in line and re.search(
                r"(?:otp|token|secret|password|passwd|nonce|salt|csrf|session|verification|\bpin\b|reset_?code|auth_?code)",
                line,
                re.IGNORECASE,
            ):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.90,
                        title="Insecure PRNG (Math.random) used for security value (CWE-330)",
                        description="`Math.random()` is not cryptographically secure and can be predicted by attackers.",
                        impact="OTPs, reset codes, or tokens can be guessed to hijack user accounts.",
                        evidence=stripped[:200],
                        recommendation="Use `crypto.randomInt()` or `crypto.randomBytes()` instead of `Math.random()`.",
                    )
                )

            # Access token leaked in redirect URL query string (`res.redirect('...?token=${accessToken}')`).
            if re.search(r"\.redirect\s*\(", line) and re.search(r"[?&](?:token|access_?token|jwt|secret)=", line, re.IGNORECASE):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.88,
                        title="Access token passed in redirect URL query string (CWE-598)",
                        description="Returning bearer/access tokens inside redirect URL query parameters exposes them to browser history, Referer headers, and proxy logs.",
                        impact="Token theft via logs, browser history, or third-party scripts.",
                        evidence=stripped[:200],
                        recommendation="Set an HttpOnly Secure cookie or use a short-lived single-use authorization code exchange.",
                    )
                )

            # TLS certificate validation disabled in JS/TS (`rejectUnauthorized: false`)
            if re.search(r"\brejectUnauthorized\s*:\s*false\b", line):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.95,
                        title="TLS certificate verification disabled (`rejectUnauthorized: false`) (CWE-295)",
                        description="Disabling TLS certificate verification exposes connections to man-in-the-middle (MITM) attacks.",
                        impact="Credentials and payloads transmitted over TLS can be intercepted or tampered with.",
                        evidence=stripped[:200],
                        recommendation="Remove `rejectUnauthorized: false` and configure the trusted CA certificate instead.",
                    )
                )

        # File-level NestJS / Express security checks
        findings.extend(_analyze_js_node_architecture_security(source, file_path, lines))
        return findings


class _PythonSecurityVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[FindingSchema] = []
        self._unsafe_sql_vars: dict[str, int] = {}
        self._tainted_filename_vars: set[str] = set()
        self._unsafe_upload_paths: dict[str, int] = {}

    def _snippet(self, line_no: int) -> str:
        return self.lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(self.lines) else ""

    def _add(
        self,
        node: ast.AST,
        severity: FindingSeverity,
        confidence: float,
        title: str,
        description: str,
        impact: str,
        recommendation: str,
        evidence_override: str | None = None,
    ) -> None:
        line = max(getattr(node, "lineno", 1), 1)
        end = max(getattr(node, "end_lineno", line) or line, line)
        self.findings.append(
            FindingSchema(
                file=self.file_path,
                line_start=line,
                line_end=end,
                category=FindingCategory.SECURITY,
                severity=severity,
                confidence=confidence,
                title=title,
                description=description,
                impact=impact,
                evidence=evidence_override if evidence_override is not None else self._snippet(line),
                recommendation=recommendation,
            )
        )

    def _track_assignment(self, target_names: list[str], value_node: ast.AST | None, lineno: int) -> None:
        if value_node is None or not target_names:
            return
        # Track tainted SQL strings built via f-string, %, .format(), or concatenation.
        if _is_dynamic_sql_expr(value_node):
            for name in target_names:
                self._unsafe_sql_vars[name] = lineno

        val_src = ast.unparse(value_node)
        val_low = val_src.lower()
        # Only consider filename sanitized when it's explicitly wrapped by secure_filename()/basename()
        # OR replaced solely by a generated UUID with no raw `.filename` / tainted var concatenated.
        is_wrapped_safe = (
            isinstance(value_node, ast.Call)
            and any(g in ast.unparse(value_node.func).lower() for g in ("secure_filename", "basename"))
        )
        is_pure_uuid = ("uuid.uuid4" in val_low or "uuid4(" in val_low) and ".filename" not in val_low and not any(
            isinstance(sub, ast.Name) and sub.id in self._tainted_filename_vars for sub in ast.walk(value_node)
        )
        is_sanitized = is_wrapped_safe or is_pure_uuid

        if not is_sanitized and (".filename" in val_low or "request.files" in val_low):
            for name in target_names:
                self._tainted_filename_vars.add(name)
        elif is_sanitized:
            for name in target_names:
                self._tainted_filename_vars.discard(name)
                self._unsafe_upload_paths.pop(name, None)

        if not is_sanitized and (
            "os.path.join" in val_low
            or (isinstance(value_node, ast.BinOp) and isinstance(value_node.op, ast.Div))
        ):
            uses_tainted = ".filename" in val_low or any(
                isinstance(sub, ast.Name) and sub.id in self._tainted_filename_vars for sub in ast.walk(value_node)
            )
            if uses_tainted:
                for name in target_names:
                    self._unsafe_upload_paths[name] = lineno

    def visit_Assign(self, node: ast.Assign) -> None:
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        self._track_assignment(names, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self._track_assignment([node.target.id], node.value, node.lineno)
        self.generic_visit(node)

    def _visit_func_scoped(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._check_route_authorization(node)
        prev_sql = self._unsafe_sql_vars
        prev_tainted = self._tainted_filename_vars
        prev_paths = self._unsafe_upload_paths
        self._unsafe_sql_vars = {}
        self._tainted_filename_vars = set()
        self._unsafe_upload_paths = {}
        try:
            self.generic_visit(node)
        finally:
            self._unsafe_sql_vars = prev_sql
            self._tainted_filename_vars = prev_tainted
            self._unsafe_upload_paths = prev_paths

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func_scoped(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func_scoped(node)

    def _check_route_authorization(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            method = dec.func.attr.lower()
            if method not in {"get", "post", "put", "delete", "patch", "route"}:
                continue
            route_path = ""
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                route_path = dec.args[0].value.lower()
            is_sensitive = method == "delete" or any(h in route_path for h in _SENSITIVE_ROUTE_HINTS)
            if not is_sensitive:
                continue
            func_src = ast.unparse(node).lower()
            if any(guard in func_src for guard in _AUTH_GUARD_HINTS):
                continue
            self._add(
                node,
                FindingSeverity.MEDIUM,
                0.68,
                f"Potentially missing authorization check on route '{method.upper()} {route_path}' (CWE-862)",
                f"Route handler '{node.name}()' performs a sensitive operation with no obvious auth/permission dependency.",
                "Unauthenticated or unauthorized callers might access or mutate protected resources.",
                "Verify authentication and role/ownership checks are enforced (e.g., FastAPI `Depends(get_current_user)`).",
            )
            return

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _dotted_name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        # 1. SQL Injection
        if attr in {"execute", "executemany", "raw", "exec_driver_sql"} and node.args:
            first_arg = node.args[0]
            if _is_dynamic_sql_expr(first_arg) or (
                isinstance(first_arg, ast.Name) and first_arg.id in self._unsafe_sql_vars
            ):
                self._add(
                    node,
                    FindingSeverity.CRITICAL,
                    0.95,
                    "SQL injection risk in database query (CWE-89)",
                    "A dynamically constructed SQL string (f-string / format / concatenation) is passed to query execution.",
                    "Attackers can manipulate query logic to read, modify, or delete database records.",
                    "Use parameterized queries (e.g., `cursor.execute('SELECT * FROM users WHERE username = ?', (username,))`).",
                )

        # 2. XSS hints in Python (Markup / html f-strings)
        if call_name in {"Markup", "markupsafe.Markup", "flask.Markup"} and node.args and not isinstance(node.args[0], ast.Constant):
            self._add(
                node,
                FindingSeverity.HIGH,
                0.85,
                "Potential XSS via unescaped Markup() content (CWE-79)",
                "Wrapping dynamic content in `Markup()` bypasses template auto-escaping.",
                "Cross-site scripting if untrusted input reaches this value.",
                "Escape user input with `markupsafe.escape()` or render through auto-escaped templates.",
            )

        # 3. Insecure authentication / JWT verification disabled
        if call_name.endswith("jwt.decode") or (attr == "decode" and "jwt" in call_name.lower()):
            call_src = ast.unparse(node).lower()
            if "verify_signature': false" in call_src or 'verify_signature": false' in call_src or "verify=false" in call_src:
                self._add(
                    node,
                    FindingSeverity.CRITICAL,
                    0.96,
                    "Insecure JWT decoding: signature verification disabled (CWE-347)",
                    "JWT signature verification is explicitly disabled during token decoding.",
                    "Attackers can forge arbitrary tokens and bypass authentication completely.",
                    "Enable signature verification and specify an explicit allowed `algorithms=[...]` list.",
                )
            else:
                alg_kw = next((kw.value for kw in node.keywords if kw.arg == "algorithms"), None)
                allows_none = False
                if isinstance(alg_kw, (ast.List, ast.Tuple, ast.Set)):
                    allows_none = any(
                        isinstance(elt, ast.Constant)
                        and isinstance(elt.value, str)
                        and elt.value.lower() == "none"
                        for elt in alg_kw.elts
                    )
                elif isinstance(alg_kw, ast.Constant) and isinstance(alg_kw.value, str) and alg_kw.value.lower() == "none":
                    allows_none = True
                if allows_none:
                    self._add(
                        node,
                        FindingSeverity.CRITICAL,
                        0.94,
                        "Insecure JWT 'none' algorithm permitted (CWE-347)",
                        "Allowing the 'none' JWT algorithm lets attackers submit unsigned tokens.",
                        "Complete authentication bypass.",
                        "Restrict algorithms strictly to strong signed algorithms (e.g., `['HS256']` or `['RS256']`).",
                    )

        # 4. Insecure deserialization
        if call_name in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.loads", "shelve.open"}:
            self._add(
                node,
                FindingSeverity.HIGH,
                0.93,
                f"Insecure deserialization using '{call_name}()' (CWE-502)",
                f"`{call_name}()` can execute arbitrary code when deserializing untrusted data.",
                "Remote code execution if input originates outside a fully trusted boundary.",
                "Prefer safe serialization formats such as JSON or Pydantic validation.",
            )
        elif call_name in {"yaml.load", "yaml.unsafe_load"}:
            loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            loader_src = ast.unparse(loader_kw) if loader_kw else ""
            if call_name == "yaml.unsafe_load" or "SafeLoader" not in loader_src:
                self._add(
                    node,
                    FindingSeverity.HIGH,
                    0.94,
                    f"Unsafe YAML deserialization via '{call_name}()' (CWE-502)",
                    "`yaml.load()` without `SafeLoader` allows arbitrary Python object instantiation.",
                    "Remote code execution on crafted YAML input.",
                    "Use `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.",
                )

        # 5. Path traversal
        if call_name in {"open", "pathlib.Path"} and node.args:
            arg_src = ast.unparse(node.args[0]).lower()
            line_src = self._snippet(node.lineno).lower()
            if any(h in arg_src for h in _PATH_INPUT_HINTS) and not any(g in line_src for g in _PATH_SAFE_GUARDS):
                self._add(
                    node,
                    FindingSeverity.HIGH,
                    0.78,
                    f"Potential path traversal in '{call_name}()' (CWE-22)",
                    "Dynamic file path input is passed without an obvious canonicalization or containment check.",
                    "Attackers may use `../` segments to read or overwrite files outside the intended directory.",
                    "Resolve paths with `.resolve()` and verify `target.is_relative_to(base_dir)`.",
                )

        # 6. Weak cryptography
        if call_name in {"hashlib.md5", "hashlib.sha1"}:
            used_for_sec_false = any(
                kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            if not used_for_sec_false:
                self._add(
                    node,
                    FindingSeverity.MEDIUM,
                    0.92,
                    f"Weak cryptographic hash '{call_name}()' (CWE-327)",
                    f"`{call_name}` is cryptographically broken and vulnerable to collision attacks.",
                    "Weakened integrity, signature, or password protection.",
                    "Use `hashlib.sha256()`, or `argon2`/`bcrypt`/`scrypt` for password hashing.",
                )

        # 7. Command injection
        if call_name == "os.system" or call_name.startswith("os.popen"):
            self._add(
                node,
                FindingSeverity.HIGH,
                0.91,
                f"Unsafe shell command execution via '{call_name}()' (CWE-78)",
                f"`{call_name}()` invokes a system shell and is prone to command injection.",
                "Arbitrary OS command execution if dynamic input is included.",
                "Use `subprocess.run([...], shell=False)` with an explicit argument list.",
            )
        elif call_name.startswith("subprocess.") and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            self._add(
                node,
                FindingSeverity.HIGH,
                0.94,
                f"Command injection risk: '{call_name}(..., shell=True)' (CWE-78)",
                "Executing subprocesses with `shell=True` interprets shell metacharacters.",
                "Arbitrary OS command execution if any argument is tainted.",
                "Pass arguments as a list and set `shell=False`.",
            )

        # 8. TLS verification disabled
        if call_name.startswith(("requests.", "httpx.")) and any(
            kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in node.keywords
        ):
            self._add(
                node,
                FindingSeverity.HIGH,
                0.96,
                f"TLS certificate verification disabled in '{call_name}()' (CWE-295)",
                "Setting `verify=False` disables SSL/TLS certificate validation.",
                "Exposes traffic to man-in-the-middle (MITM) interception and tampering.",
                "Remove `verify=False` and configure trusted CA certificates properly.",
            )

        # 9. Sensitive data exposure in logs/prints
        if (
            (call_name == "print" or attr in {"info", "debug", "warning", "error", "critical", "exception"})
            and any(_SENSITIVE_LOG_VAR_RE.search(ast.unparse(a)) for a in node.args)
            # Ignore pure static messages that don't interpolate variables (e.g., logger.error("Invalid token")).
            and any(not isinstance(a, ast.Constant) for a in node.args)
        ):
            self._add(
                node,
                FindingSeverity.MEDIUM,
                0.82,
                "Sensitive data exposure in log/print statement (CWE-532)",
                "A variable whose name suggests a credential, token, or secret appears to be logged or printed.",
                "Secrets may leak into log aggregators, terminal history, or monitoring tools.",
                "Redact sensitive values before logging or omit them entirely.",
            )

        # 10. Unrestricted file upload / unsafe filename path (CWE-22 / CWE-434)
        if attr == "save" and node.args:
            arg0 = node.args[0]
            arg_src = ast.unparse(arg0).lower()
            is_unsafe_arg = (
                (isinstance(arg0, ast.Name) and arg0.id in self._unsafe_upload_paths)
                or (
                    "os.path.join" in arg_src
                    and not any(g in arg_src for g in _PATH_SAFE_GUARDS)
                    and (
                        ".filename" in arg_src
                        or any(
                            isinstance(sub, ast.Name) and sub.id in self._tainted_filename_vars
                            for sub in ast.walk(arg0)
                        )
                    )
                )
            )
            if is_unsafe_arg:
                self._add(
                    node,
                    FindingSeverity.HIGH,
                    0.92,
                    "Unrestricted file upload / unsafe filename path (CWE-22, CWE-434)",
                    "An uploaded file is saved using an unsanitized client-supplied filename with no visible path containment or extension allowlist.",
                    "Attackers may overwrite arbitrary files via path traversal (`../`) or upload dangerous `.html`/`.svg`/executable files enabling stored XSS.",
                    "Sanitize filenames with `werkzeug.utils.secure_filename()`, validate extensions/MIME types against an allowlist, and save under a generated UUID filename.",
                )

        # 11. Flask debug=True (CWE-94 / CWE-489) — catches cross-module `from main import app; app.run(debug=True)`.
        if attr == "run" and any(
            kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            self._add(
                node,
                FindingSeverity.HIGH,
                0.90,
                "Flask debug mode enabled (`debug=True`) (CWE-94)",
                "Running a Flask server with `debug=True` exposes the interactive Werkzeug debugger, which can allow arbitrary code execution if reachable.",
                "Remote code execution if exposed beyond a trusted local developer session.",
                "Disable `debug=True` in production (e.g., drive it from an environment variable defaulting to `False`).",
            )

        # 12. API credential passed in URL query string (CWE-598).
        if call_name.startswith(("requests.", "httpx.")):
            url_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "url"), None)
            if url_node is not None and _url_contains_query_secret(url_node):
                self._add(
                    node,
                    FindingSeverity.MEDIUM,
                    0.86,
                    "API credential passed in URL query string (CWE-598)",
                    "A secret/API key appears to be interpolated directly into a request URL query parameter.",
                    "URLs are routinely recorded in proxy logs, server access logs, browser histories, and exception messages.",
                    "Send API credentials in an HTTP header (e.g., `x-goog-api-key` or `Authorization`) instead of the URL query string.",
                )

        self.generic_visit(node)


_QUERY_SECRET_RE = re.compile(r"[?&](?:key|api[_-]?key|apikey|token|access_token|secret)=", re.IGNORECASE)
_JINJA_SAFE_RE = re.compile(r"\{\{[^}]*\|\s*safe\b[^}]*\}\}", re.IGNORECASE)
_STATIC_OBJ_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{([^}]{1,4000})\}", re.DOTALL)
_STATIC_KV_RE = re.compile(
    r"""^\s*(?:['"]?[A-Za-z0-9_$-]+['"]?)\s*:\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|(?!\$\{)[^`\\])*`)\s*$"""
)


def _split_top_level_commas(body: str) -> list[str]:
    """Split a JS object literal body on commas outside quotes/backticks."""
    entries: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in body:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if quote is not None:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            cur.append(ch)
        elif ch == ",":
            entry = "".join(cur).strip()
            if entry:
                entries.append(entry)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        entries.append(tail)
    return entries


def _collect_static_js_object_literals(source: str) -> set[str]:
    """Find JS object-literal constants whose values are strictly static strings without `${...}`."""
    static_objs: set[str] = set()
    for match in _STATIC_OBJ_RE.finditer(source):
        name, body = match.group(1), match.group(2)
        entries = _split_top_level_commas(body)
        if entries and all(_STATIC_KV_RE.match(entry) for entry in entries):
            static_objs.add(name)
    return static_objs


def _is_safe_static_dom_write(
    line: str,
    line_idx: int,
    lines: list[str],
    static_objs: set[str],
    source: str = "",
) -> bool:
    """Return True if an `innerHTML=` / `outerHTML=` assignment only writes a static literal or static map entry."""
    if "dangerouslySetInnerHTML" in line or "document.write" in line:
        return False
    m = re.search(r"\b(?:innerHTML|outerHTML)\s*=\s*(.*)$", line)
    if not m:
        return False
    rhs = m.group(1).strip()

    # Empty string reset: `el.innerHTML = "";`
    if re.fullmatch(r"""(?:""|''|``)\s*;?""", rhs):
        return True

    # Single-line quoted string literal: `el.innerHTML = "<b>OK</b>";`
    if re.fullmatch(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*;?""", rhs):
        return True

    # Backtick template literal (single or multi-line) with NO `${...}` interpolation.
    if rhs.startswith("`"):
        collected = rhs[1:]
        cur_idx = line_idx
        while cur_idx < len(lines):
            # Look for closing unescaped backtick.
            close_pos = None
            i = 0
            while i < len(collected):
                if collected[i] == "\\":
                    i += 2
                    continue
                if collected[i] == "`":
                    close_pos = i
                    break
                i += 1
            if close_pos is not None:
                inner = collected[:close_pos]
                trailing = collected[close_pos + 1 :].strip()
                return "${" not in inner and trailing in {"", ";"}
            cur_idx += 1
            if cur_idx - line_idx > 40 or cur_idx >= len(lines):
                return False
            collected += "\n" + lines[cur_idx]
        return False

    # Lookup into a verified all-static object literal (e.g., `captions[viewMode]`),
    # only when that map is not mutated dynamically elsewhere in the file.
    lookup = re.fullmatch(r"""([A-Za-z_$][\w$]*)\s*\[[^\]]+\]\s*;?""", rhs)
    if lookup and lookup.group(1) in static_objs:
        name = lookup.group(1)
        is_mutated = bool(re.search(rf"\b{re.escape(name)}\s*\[[^\]]+\]\s*=", source))
        return not is_mutated
    return False


def _is_shadcn_chart_style_tag(source: str, lines: list[str], line_idx: int) -> bool:
    """Return True for canonical shadcn/ui `ChartStyle` `<style dangerouslySetInnerHTML>` CSS variable blocks."""
    line = lines[line_idx]
    if "dangerouslySetInnerHTML" not in line:
        return False
    prev_line = lines[line_idx - 1] if line_idx > 0 else ""
    if not ("<style" in line or "<style" in prev_line):
        return False
    window = "\n".join(lines[line_idx : min(len(lines), line_idx + 20)])
    # Must be the shadcn `THEMES` + `data-chart` + `--color-` CSS custom-property generator with no request input.
    return (
        "const THEMES" in source
        and "data-chart" in window
        and "--color-" in window
        and not re.search(r"\b(?:req|request|query|params|searchParams|document\.location|window\.location)\b", window)
    )


def _url_contains_query_secret(url_node: ast.AST) -> bool:
    if isinstance(url_node, ast.JoinedStr):
        literal_text = "".join(
            part.value for part in url_node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        return bool(_QUERY_SECRET_RE.search(literal_text))
    if isinstance(url_node, ast.BinOp) and isinstance(url_node.op, ast.Add):
        src = ast.unparse(url_node)
        return bool(_QUERY_SECRET_RE.search(src))
    return False


def _analyze_template_security(source: str, file_path: str) -> list[FindingSchema]:
    """Detect unsafe Jinja2 `| safe` rendering on dynamic expressions (CWE-79)."""
    findings: list[FindingSchema] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        match = _JINJA_SAFE_RE.search(line)
        if not match:
            continue
        expr = match.group(0)
        # Skip pure static string literals passed to `| safe`.
        if re.match(r"^\{\{\s*['\"][^'\"]*['\"]\s*\|\s*safe", expr):
            continue
        findings.append(
            FindingSchema(
                file=file_path,
                line_start=idx,
                line_end=idx,
                category=FindingCategory.SECURITY,
                severity=FindingSeverity.MEDIUM,
                confidence=0.78,
                title="Unescaped Jinja2 template output using '| safe' (CWE-79)",
                description="Applying `| safe` disables template auto-escaping and renders raw HTML directly.",
                impact="Cross-site scripting (XSS) if any untrusted data reaches this expression.",
                evidence=line.strip()[:200],
                recommendation="Remove `| safe` or sanitize/escape interpolated values with `markupsafe.escape()` / Bleach before marking HTML safe.",
            )
        )
    return findings


_SAFE_PUBLIC_MUTATION_HINTS = (
    "login",
    "register",
    "signup",
    "apply",
    "contact",
    "invite",
    "campus-visit",
    "partner",
    "create-order",
    "verify-payment",
    "message",
    "webhook",
    "subscribe",
    "logout",
    "reset",
    "forgot",
)


def _console_log_has_dynamic_sensitive_arg(line: str) -> bool:
    """Return True only if a `console.log(...)` call logs a dynamic variable/interpolation matching a sensitive name."""
    m = re.search(r"\bconsole\.log\s*\((.*)\)", line)
    if not m:
        return False
    args_src = m.group(1)
    # Collect non-literal code spans (outside '...' / "..." / `...`) plus `${...}` interpolations inside backticks.
    dynamic_parts: list[str] = []
    i = 0
    n = len(args_src)
    while i < n:
        ch = args_src[i]
        if ch in {"'", '"'}:
            quote = ch
            i += 1
            while i < n:
                if args_src[i] == "\\":
                    i += 2
                    continue
                if args_src[i] == quote:
                    i += 1
                    break
                i += 1
        elif ch == "`":
            i += 1
            while i < n:
                if args_src[i] == "\\":
                    i += 2
                    continue
                if args_src[i] == "`":
                    i += 1
                    break
                if args_src[i] == "$" and i + 1 < n and args_src[i + 1] == "{":
                    i += 2
                    depth = 1
                    start = i
                    while i < n and depth > 0:
                        if args_src[i] == "{":
                            depth += 1
                        elif args_src[i] == "}":
                            depth -= 1
                        i += 1
                    dynamic_parts.append(args_src[start : i - 1])
                    continue
                i += 1
        else:
            start = i
            while i < n and args_src[i] not in {"'", '"', "`"}:
                i += 1
            dynamic_parts.append(args_src[start:i])
    return any(_SENSITIVE_LOG_VAR_RE.search(part) for part in dynamic_parts)


def _analyze_js_node_architecture_security(
    source: str,
    file_path: str,
    lines: list[str],
) -> list[FindingSchema]:
    """High-precision security checks for NestJS/Express APIs, auth guards, CORS, and webhooks."""
    findings: list[FindingSchema] = []

    # 1. Permissive CORS (`origin: true` combined with `credentials: true`).
    for cors_m in re.finditer(r"(?:enableCors|cors)\s*\(\s*\{([^}]{0,400})\}", source, re.DOTALL):
        body = cors_m.group(1)
        if re.search(r"\borigin\s*:\s*true\b", body) and re.search(r"\bcredentials\s*:\s*true\b", body):
            line_no = source[: cors_m.start()].count("\n") + 1
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=line_no,
                    line_end=line_no,
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    confidence=0.91,
                    title="Permissive CORS reflects any origin with credentials enabled (CWE-942)",
                    description="Setting `origin: true` alongside `credentials: true` echoes arbitrary Origin headers while allowing cookies/Authorization headers.",
                    impact="Malicious websites can make authenticated cross-origin requests and read responses.",
                    evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else "origin: true, credentials: true",
                    recommendation="Replace `origin: true` with an explicit allowlist of trusted frontend origins.",
                )
            )

    # 2. Auth-guard bypass via unverified JWT base64 decode or `return true` inside catch block.
    is_guard = "CanActivate" in source or file_path.lower().endswith(".guard.ts")
    if is_guard:
        if re.search(r"Buffer\.from\([^)]+['\"]base64['\"]\)", source) and "request.user" in source:
            for idx, line in enumerate(lines, start=1):
                if "Buffer.from(" in line and "base64" in line:
                    findings.append(
                        FindingSchema(
                            file=file_path,
                            line_start=idx,
                            line_end=idx,
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.CRITICAL,
                            confidence=0.93,
                            title="Unverified JWT payload decoded into request.user (CWE-347)",
                            description="Manually base64-decoding a JWT payload without verifying its cryptographic signature trusts attacker-controlled claims.",
                            impact="Attackers can forge arbitrary user identities or admin emails.",
                            evidence=line.strip()[:200],
                            recommendation="Only attach `request.user` after cryptographic verification (e.g., `verifyIdToken` / `jwt.verify`).",
                        )
                    )
                    break
        for catch_m in re.finditer(r"\bcatch\s*(?:\([^)]*\))?\s*\{([\s\S]{0,1200}?)\n\s*\}", source):
            catch_body = catch_m.group(1)
            ret_m = re.search(r"\breturn\s+true\s*;", catch_body)
            if ret_m:
                line_no = source[: catch_m.start() + ret_m.start()].count("\n") + 1
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.CRITICAL,
                        confidence=0.95,
                        title="Auth guard fails open by returning true on verification error (CWE-287)",
                        description="This authentication guard catches token verification errors and returns `true`, bypassing authentication.",
                        impact="Complete authentication bypass if a forged or mismatched token triggers the fallback branch.",
                        evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else "return true;",
                        recommendation="Fail closed: always throw `UnauthorizedException` (or return `false`) when token verification fails.",
                    )
                )
                break

    # 3. NestJS `@Public()` on mutating controller endpoints without `@UseGuards(...)`.
    is_controller = "@Controller(" in source or file_path.lower().endswith(".controller.ts")
    if is_controller:
        class_pos = source.find("export class ")
        class_header = source[:class_pos] if class_pos != -1 else ""
        ctrl_match = re.search(r"@Controller\(\s*['\"]([^'\"]*)['\"]\s*\)", class_header)
        ctrl_prefix = (ctrl_match.group(1) if ctrl_match else "").lower().strip("/")
        class_is_public = "@Public()" in class_header
        class_has_guard = "@UseGuards(" in class_header
        method_re = re.compile(r"@(Post|Patch|Put|Delete)\(\s*(?:['\"]([^'\"]*)['\"])?\s*\)")
        for m in method_re.finditer(source):
            http_method = m.group(1).upper()
            sub_path = (m.group(2) or "").lower()
            full_route = f"{ctrl_prefix}/{sub_path.strip('/')}".strip("/")
            line_no = source[: m.start()].count("\n") + 1
            # Walk only contiguous decorator lines immediately above this route decorator.
            dec_lines: list[str] = [lines[line_no - 1]] if 1 <= line_no <= len(lines) else []
            cursor = line_no - 2
            while cursor >= 0 and lines[cursor].strip().startswith(("@", "//")):
                dec_lines.append(lines[cursor])
                cursor -= 1
            cursor = line_no
            while cursor < len(lines) and lines[cursor].strip().startswith("@"):
                dec_lines.append(lines[cursor])
                cursor += 1
            dec_window = "\n".join(dec_lines)
            is_public = ("@Public()" in dec_window) or class_is_public
            has_guard = ("@UseGuards(" in dec_window) or (class_has_guard and "@Public()" not in dec_window)
            if "webhook" in full_route:
                sig_check = re.search(
                    r"signature|hmac|constructevent|verifywebhook|x-webhook",
                    source,
                    re.IGNORECASE,
                )
                if not sig_check:
                    findings.append(
                        FindingSchema(
                            file=file_path,
                            line_start=line_no,
                            line_end=line_no,
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.CRITICAL,
                            confidence=0.86,
                            title=f"Webhook endpoint '{http_method} {sub_path}' lacks signature verification check (CWE-345)",
                            description="This public webhook handler accepts requests without passing or checking a webhook signature header in the controller.",
                            impact="Attackers can forge payment success or refund events to manipulate database state.",
                            evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else http_method,
                            recommendation="Verify the raw request body against the provider's HMAC signature header (e.g., `x-webhook-signature`) before processing.",
                        )
                    )
                continue
            if not is_public or has_guard:
                continue
            # Intentionally public root POST submission forms only (never suppress PUT/PATCH/DELETE or nested admin routes).
            route_segments = [s for s in full_route.split("/") if s]
            is_admin_route = any(s in {"admin", "admins", "internal", "system"} for s in route_segments)
            if (
                http_method == "POST"
                and not is_admin_route
                and any(seg in _SAFE_PUBLIC_MUTATION_HINTS for seg in route_segments)
            ):
                continue
            findings.append(
                FindingSchema(
                    file=file_path,
                    line_start=line_no,
                    line_end=line_no,
                    category=FindingCategory.SECURITY,
                    severity=FindingSeverity.HIGH,
                    confidence=0.88,
                    title=f"Unauthenticated @Public() mutating endpoint '@{m.group(1)}({sub_path or ''})' (CWE-862)",
                    description="This state-changing NestJS route opts out of global authentication via `@Public()` without applying a route guard.",
                    impact="Unauthenticated callers can create, modify, or delete protected records.",
                    evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else m.group(0),
                    recommendation="Remove `@Public()` or enforce an explicit auth + role guard on this endpoint.",
                )
            )

    # 4. Non-constant-time HMAC signature comparison (`===` / `!==` instead of `crypto.timingSafeEqual`).
    if "createHmac" in source and "timingSafeEqual" not in source:
        for idx, line in enumerate(lines, start=1):
            if re.search(r"\b(?:expectedSignature|signature|hmac|digest)\w*\s*(?:===|!==|==|!=)\s*\w*sig", line, re.IGNORECASE):
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.88,
                        title="Non-constant-time HMAC signature comparison (CWE-208)",
                        description="Comparing cryptographic HMAC signatures with `===`/`!==` can leak timing side-channel information.",
                        impact="Timing attacks may allow attackers to forge valid signatures incrementally.",
                        evidence=line.strip()[:200],
                        recommendation="Compare buffers of equal length using `crypto.timingSafeEqual()`.",
                    )
                )

    # 5. Hashing `JSON.stringify(req.body)` instead of raw request body bytes in webhook verification.
    if "createHmac" in source:
        for idx, line in enumerate(lines, start=1):
            if "JSON.stringify(req.body)" in line:
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.86,
                        title="Webhook HMAC computed over JSON.stringify(req.body) instead of raw body (CWE-345)",
                        description="Re-serializing parsed JSON can change key order or whitespace, breaking valid webhook signatures or enabling bypass edge cases.",
                        impact="Valid provider webhooks may be rejected or signature validation weakened.",
                        evidence=line.strip()[:200],
                        recommendation="Capture the raw request buffer (e.g., `express.raw({ type: 'application/json' })`) and verify HMAC over raw bytes.",
                    )
                )

    # 6. Express mixed-auth router: sensitive routes missing `authenticate` in a file that already uses `authenticate`.
    if file_path.lower().endswith((".routes.ts", ".routes.js")) and "authenticate" in source:
        resource_name = Path(file_path).name.lower()
        is_sensitive_resource = any(
            k in resource_name for k in ("donation", "order", "payment", "user", "admin", "invoice", "wallet", "billing")
        )
        if is_sensitive_resource and not re.search(r"router\.use\([^)]*authenticate", source):
            for idx, line in enumerate(lines, start=1):
                rm = re.match(r"^\s*router\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]", line)
                if not rm:
                    continue
                method, rpath = rm.group(1).upper(), rm.group(2).lower()
                if "authenticate" in line or "optionalAuth" in line or "public" in rpath or "campaign" in rpath or "webhook" in rpath:
                    continue
                if method in {"POST", "PUT", "PATCH", "DELETE"} or rpath in {"/", "/:id"}:
                    findings.append(
                        FindingSchema(
                            file=file_path,
                            line_start=idx,
                            line_end=idx,
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.HIGH,
                            confidence=0.84,
                            title=f"Unauthenticated sensitive Express route '{method} {rpath}' (CWE-862)",
                            description="Other routes in this sensitive router require `authenticate`, but this endpoint omits authentication middleware.",
                            impact="Unauthenticated callers may read private records or perform unauthorized mutations.",
                            evidence=line.strip()[:200],
                            recommendation="Add `authenticate` (and `requireRole(...)` if admin-only) middleware to this route.",
                        )
                    )

    # 7. NestJS sensitive controller mutations lacking role-based authorization (`@Roles` / `RolesGuard`).
    if is_controller:
        class_pos = source.find("export class ")
        class_header = source[:class_pos] if class_pos != -1 else ""
        ctrl_match = re.search(r"@Controller\(\s*['\"]([^'\"]*)['\"]\s*\)", class_header)
        ctrl_prefix = (ctrl_match.group(1) if ctrl_match else "").lower().strip("/")
        is_privileged_ctrl = any(
            seg in ctrl_prefix.split("/")
            for seg in ("admin", "admins", "certificate", "certificates", "system-settings", "settings", "roles")
        )
        file_has_role_check = bool(
            re.search(r"@Roles\(|RolesGuard|AdminGuard|user\.role|isAdmin|SUPER_ADMIN", source)
        )
        if is_privileged_ctrl and not file_has_role_check:
            method_re = re.compile(r"@(Post|Patch|Put|Delete)\(\s*(?:['\"]([^'\"]*)['\"])?\s*\)")
            for m in method_re.finditer(source):
                http_method = m.group(1).upper()
                sub_path = (m.group(2) or "").lower()
                line_no = source[: m.start()].count("\n") + 1
                dec_lines = [lines[line_no - 1]] if 1 <= line_no <= len(lines) else []
                cursor = line_no - 2
                while cursor >= 0 and lines[cursor].strip().startswith(("@", "//")):
                    dec_lines.append(lines[cursor])
                    cursor -= 1
                dec_window = "\n".join(dec_lines)
                if "@Public()" in dec_window or "webhook" in sub_path:
                    continue
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.HIGH,
                        confidence=0.80,
                        title=f"Missing role-based authorization on '{http_method} /{ctrl_prefix}' (CWE-862)",
                        description="This privileged controller mutates sensitive resources without any `@Roles(...)`, `RolesGuard`, or explicit role check in the file.",
                        impact="Any authenticated lower-privilege user could potentially invoke admin-only mutations.",
                        evidence=lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else m.group(0),
                        recommendation="Enforce explicit role authorization (e.g., `@UseGuards(RolesGuard)` and `@Roles('ADMIN')`).",
                    )
                )

    # 8. Upload validation relying solely on client-supplied MIME header (`file.mimetype.startsWith('image/')`).
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\bmimetype\.(?:startsWith|includes)\(\s*['\"]image/", line):
            win_lo = max(0, idx - 5)
            win_hi = min(len(lines), idx + 12)
            window = "\n".join(lines[win_lo:win_hi])
            has_content_check = bool(
                re.search(r"file-?type|fromBuffer|magic|extname|path\.extname|allow(?:ed)?Ext|svg|image/png|image/jpeg", window, re.IGNORECASE)
            )
            if not has_content_check:
                findings.append(
                    FindingSchema(
                        file=file_path,
                        line_start=idx,
                        line_end=idx,
                        category=FindingCategory.SECURITY,
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.82,
                        title="File upload validates client-controlled MIME prefix only (CWE-434)",
                        description="Checking `mimetype.startsWith('image/')` trusts the client-supplied `Content-Type` header and allows `image/svg+xml` (which can execute JavaScript).",
                        impact="Attackers may upload spoofed executables or malicious SVGs leading to stored XSS.",
                        evidence=line.strip()[:200],
                        recommendation="Validate an explicit safe allowlist (excluding SVG unless sanitized) plus magic-byte sniffing (e.g., `file-type`).",
                    )
                )

    # 9. Payment/donation flow missing positive amount validation (`<= 0` / `@IsPositive` / `@Min`).
    low_name = Path(file_path).name.lower()
    if any(k in low_name for k in ("donation", "payment", "order", "checkout", "billing")) and re.search(
        r"\b(?:cashfree|razorpay|stripe|paypal|createOrder|orders\.create)\b", source, re.IGNORECASE
    ):
        has_amount_guard = bool(
            re.search(
                r"\bamount\s*(?:<=|<)\s*[01]\b|\bamount\s*>\s*0\b|@IsPositive\(|@Min\(\s*[1-9]|Number\.isFinite\(\s*\w*amount|amount\s*===\s*0",
                source,
                re.IGNORECASE,
            )
        )
        if not has_amount_guard:
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\b(?:order_amount|amount)\s*[:=]\s*(?:dto\.|body\.|req\.body\.|input\.)?amount\b", line):
                    findings.append(
                        FindingSchema(
                            file=file_path,
                            line_start=idx,
                            line_end=idx,
                            category=FindingCategory.SECURITY,
                            severity=FindingSeverity.HIGH,
                            confidence=0.78,
                            title="Payment amount passed without positive bounds validation (CWE-840)",
                            description="A payment/order creation flow forwards `amount` to the gateway without an obvious `amount <= 0` / `@IsPositive()` / `@Min(1)` check in this file.",
                            impact="Zero or negative amounts could abuse checkout logic or trigger gateway/accounting anomalies.",
                            evidence=line.strip()[:200],
                            recommendation="Reject non-finite, zero, or negative amounts server-side (and compute authoritative totals from the server catalog when applicable).",
                        )
                    )
                    break

    return findings


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_dynamic_sql_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        text = "".join(p.value for p in node.values if isinstance(p, ast.Constant) and isinstance(p.value, str))
        return bool(_SQL_KEYWORD_RE.search(text))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        src = ast.unparse(node)
        return bool(_SQL_KEYWORD_RE.search(src))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        src = ast.unparse(node.func.value)
        return bool(_SQL_KEYWORD_RE.search(src))
    return False


def build_security_summary(findings: list[FindingSchema]) -> SecuritySummary:
    sec = [f for f in findings if f.category == FindingCategory.SECURITY]
    summary = SecuritySummary(total_issues=len(sec))

    for f in sec:
        if f.severity == FindingSeverity.CRITICAL:
            summary.critical_count += 1
        elif f.severity == FindingSeverity.HIGH:
            summary.high_count += 1
        elif f.severity == FindingSeverity.MEDIUM:
            summary.medium_count += 1
        else:
            summary.low_count += 1

        tl = f.title.lower()
        if "hardcoded" in tl or "secret" in tl or "gitleaks" in tl or re.search(r"\bcwe-798\b", tl):
            summary.hardcoded_secrets += 1
        elif "sql injection" in tl or re.search(r"\bcwe-89\b", tl):
            summary.sql_injection += 1
        elif "xss" in tl or "cross-site scripting" in tl or re.search(r"\bcwe-79\b", tl):
            summary.xss += 1
        elif "jwt" in tl or "authentication" in tl or re.search(r"\bcwe-347\b", tl):
            summary.insecure_auth += 1
        elif "authorization" in tl or re.search(r"\bcwe-862\b", tl):
            summary.broken_authorization += 1
        elif "deserialization" in tl or "pickle" in tl or "yaml" in tl or re.search(r"\bcwe-502\b", tl):
            summary.insecure_deserialization += 1
        elif "path traversal" in tl or re.search(r"\bcwe-22\b", tl):
            summary.path_traversal += 1
        elif "weak cryptographic" in tl or "md5" in tl or "sha1" in tl or re.search(r"\bcwe-327\b", tl):
            summary.weak_crypto += 1
        elif "sensitive data exposure" in tl or re.search(r"\bcwe-532\b", tl):
            summary.sensitive_data_exposure += 1
        elif "command injection" in tl or "shell" in tl or re.search(r"\bcwe-78\b", tl):
            summary.command_injection += 1
        elif "tls" in tl or "verify=false" in tl or re.search(r"\bcwe-295\b", tl):
            summary.tls_disabled += 1
        elif "vulnerable" in tl and "dependency" in tl:
            summary.dependency_vulnerabilities += 1

    return summary
