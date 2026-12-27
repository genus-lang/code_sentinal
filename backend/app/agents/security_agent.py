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
            # Skip template env files and docs for secret-assignment rules, still scan source/config.
            if pf.role not in {"source", "config"}:
                continue
            if Path(pf.path).name.lower().startswith(".env.example"):
                continue

            full_path = (repo_root / pf.path).resolve()
            if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
                continue
            try:
                source = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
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
        sql_interp_re = re.compile(r"\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)")
        cmd_re = re.compile(r"\bchild_process\.exec\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+)")
        crypto_re = re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)")
        path_re = re.compile(r"\b(?:readFile|readFileSync|sendFile)\s*\([^)]*(?:req\.query|req\.params|req\.body)")
        jwt_decode_re = re.compile(r"\bjwt\.decode\s*\(")

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "/*", "*")):
                continue

            if xss_re.search(line):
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
            if re.search(r"\bconsole\.log\s*\(", line) and _SENSITIVE_LOG_VAR_RE.search(line):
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

        return findings


class _PythonSecurityVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[FindingSchema] = []
        self._unsafe_sql_vars: dict[str, int] = {}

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

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track tainted SQL strings built via f-string, %, .format(), or concatenation.
        if _is_dynamic_sql_expr(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._unsafe_sql_vars[target.id] = node.lineno
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_route_authorization(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_route_authorization(node)
        self.generic_visit(node)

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
            elif "none" in call_src and "algorithm" in call_src:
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

        self.generic_visit(node)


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
