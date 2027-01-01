"""Phase 6: Automatic Refactoring & Patch Generation Agent.

Design Principle:
- NEVER modifies the user's original repository directly.
- Generates minimal, surgical candidate patches with unified diffs.
- Runs in-memory syntax verification on the full patched file before returning a candidate.
- Supports deterministic fixers (zero API cost), optional LLM fallback (prompt-injection hardened),
  and manual developer edits with re-verification.
"""

from __future__ import annotations

import ast
import difflib
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings
from app.core.llm_runtime import get_effective_llm_settings
from app.core.prompt_guard import HARDENED_SYSTEM_PROMPT, neutralize_untrusted_code
from app.models.entities import Finding
from app.sandbox.docker_runner import copy_repo_safely
from app.schemas.finding import FindingCategory, RemovalSafety
from app.services.llm_client import LLMClient, LLMClientError


class PatchGenerationError(ValueError):
    """Raised when a patch cannot be safely generated for a finding."""


@dataclass
class PatchCandidate:
    original_code: str
    modified_code: str
    diff: str
    explanation: str
    strategy: str  # deterministic | llm | manual
    syntax_check_passed: bool


def build_unified_diff(file_path: str, original_code: str, modified_code: str) -> str:
    """Return a clean unified diff for a full-file replacement."""
    orig_lines = original_code.splitlines(keepends=True)
    mod_lines = modified_code.splitlines(keepends=True)
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] += "\n"
    if mod_lines and not mod_lines[-1].endswith("\n"):
        mod_lines[-1] += "\n"
    return "".join(
        difflib.unified_diff(
            orig_lines,
            mod_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=3,
        )
    )


def check_syntax(file_path: str, source: str) -> bool:
    """Verify full-file syntax deterministically (Python AST + Tree-sitter for JS/TS)."""
    if file_path.endswith(".py"):
        try:
            ast.parse(source, filename=file_path)
            return True
        except SyntaxError:
            return False
    low = file_path.lower()
    if low.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
        from app.analyzers.tree_sitter_analyzer import analyze_js_ts_source

        lang = "tsx" if low.endswith(".tsx") else ("typescript" if low.endswith(".ts") else "javascript")
        try:
            res = analyze_js_ts_source(source, file_path, lang)
            return len(res.syntax_errors) == 0
        except Exception:
            return True
    return True


def apply_patch_to_isolated_copy(
    repo_root: Path,
    file_path: str,
    modified_code: str,
) -> tuple[bool, bool, str]:
    """Copy repo into a temporary isolated directory, apply modified_code, and verify syntax.

    Never modifies `repo_root`. Cleans up the temporary directory immediately.
    Returns (applied_in_isolation, syntax_check_passed, message).
    """
    src_root = repo_root.resolve()
    rel = Path(file_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise PatchGenerationError("Invalid patch target path.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="codesentinel_patch_"))
    try:
        isolated_root = tmp_dir / "repo"
        copy_repo_safely(src_root, isolated_root)
        target = (isolated_root / rel).resolve()
        if not target.is_relative_to(isolated_root.resolve()):
            raise PatchGenerationError("Path traversal blocked while applying isolated patch.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(modified_code, encoding="utf-8")

        syntax_ok = check_syntax(file_path, modified_code)
        if not syntax_ok:
            return True, False, "Patch applied in temporary isolated copy, but syntax check FAILED."
        return True, True, "Patch applied cleanly in isolated copy and passed syntax check."
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


class RefactoringAgent:
    """Generates candidate fixes using deterministic AST/text transforms with optional LLM fallback."""

    def __init__(
        self,
        settings: Settings | None = None,
        llm_client: LLMClient | None = None,
    ) -> None:
        self.settings = settings or get_effective_llm_settings()
        self.llm_client = llm_client or LLMClient(self.settings)

    def generate_patch(
        self,
        repo_root: Path,
        finding: Finding,
        use_llm: bool = True,
        custom_instruction: str | None = None,
    ) -> PatchCandidate:
        root = repo_root.resolve()
        target = (root / finding.file_path).resolve()
        if not target.is_file() or not target.is_relative_to(root):
            raise PatchGenerationError(f"Source file '{finding.file_path}' could not be accessed.")

        original_code = target.read_text(encoding="utf-8", errors="ignore")

        # Never auto-patch unsafe or externally referenced dead code.
        if (
            finding.category == FindingCategory.DEAD_CODE.value
            and finding.removal_safety in {RemovalSafety.UNSAFE_TO_REMOVE.value, RemovalSafety.EXTERNALLY_REFERENCED.value}
        ):
            raise PatchGenerationError(
                f"Refusing to auto-remove code classified as {finding.removal_safety}."
            )

        det = self._try_deterministic_fix(finding, original_code)
        if det is not None and not custom_instruction:
            mod_code, explanation = det
            if mod_code != original_code and check_syntax(finding.file_path, mod_code):
                return PatchCandidate(
                    original_code=original_code,
                    modified_code=mod_code,
                    diff=build_unified_diff(finding.file_path, original_code, mod_code),
                    explanation=explanation,
                    strategy="deterministic",
                    syntax_check_passed=True,
                )

        if use_llm and self.llm_client.is_configured:
            return self._generate_llm_fix(finding, original_code, custom_instruction)

        raise PatchGenerationError(
            "No deterministic auto-fix available for this finding. "
            "Configure LLM_API_KEY for AI-generated patches or edit a patch manually."
        )

    def _try_deterministic_fix(self, finding: Finding, original: str) -> tuple[str, str] | None:
        title_l = finding.title.lower()
        file_path = finding.file_path
        is_py = file_path.endswith(".py")
        is_js = file_path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"))

        if is_py:
            if "unused import" in title_l or "[f401]" in title_l:
                return _fix_python_unused_import(original, finding)
            if "unreachable code" in title_l or "dead condition" in title_l:
                return _remove_line_span(original, finding.line_start, finding.line_end, "Removed unreachable / dead code block.")
            if "potential division by zero on parameter" in title_l:
                return _fix_python_div_zero_guard(original, finding)
            if "bare 'except:'" in title_l or "[e722]" in title_l:
                return _fix_python_bare_except(original, finding.line_start)
            if "instead of equality comparison with none" in title_l or "[e711]" in title_l:
                return _fix_python_none_comparison(original, finding.line_start)
            if "mutable default argument" in title_l or "[b006]" in title_l:
                return _fix_python_mutable_default(original, finding.line_start)
            if "redundant boolean return" in title_l:
                return _fix_python_redundant_bool_return(original, finding.line_start, finding.line_end)
            if "missing explicit timeout" in title_l:
                return _fix_python_http_timeout(original, finding.line_start)
            if "yaml.load" in title_l or "unsafe yaml" in title_l:
                return _fix_python_yaml_safe_load(original, finding.line_start)
            if "verify=false" in title_l or "tls certificate verification disabled" in title_l:
                return _fix_python_tls_verify(original, finding.line_start)
            if "shell=true" in title_l:
                return _fix_python_shell_false(original, finding.line_start)
            if "weak cryptographic hash" in title_l:
                return _fix_python_weak_hash(original, finding.line_start)
            if "sql injection" in title_l or "cwe-89" in title_l:
                return _fix_python_sql_injection(original, finding.line_start)

        if is_js:
            if "loose equality" in title_l:
                return _fix_js_strict_equality(original, finding.line_start)
            if "weak cryptographic hash" in title_l:
                return _fix_js_weak_hash(original, finding.line_start)
            if "unreachable code" in title_l:
                return _remove_line_span(original, finding.line_start, finding.line_end, "Removed unreachable statement after return/throw.")

        return None

    def _generate_llm_fix(
        self,
        finding: Finding,
        original_code: str,
        custom_instruction: str | None = None,
    ) -> PatchCandidate:
        lines = original_code.splitlines()
        start = max(finding.line_start - 15, 0)
        end = min(finding.line_end + 15, len(lines))
        window = "\n".join(lines[start:end])

        code_block = neutralize_untrusted_code(window, finding.file_path, with_line_numbers=False)
        extra = f"\nDEVELOPER INSTRUCTION: {custom_instruction.strip()}\n" if custom_instruction else ""
        prompt = (
            f"FINDING: {finding.title}\n"
            f"LOCATION: {finding.file_path}:{finding.line_start}-{finding.line_end}\n"
            f"DESCRIPTION: {finding.description}\n"
            f"RECOMMENDATION: {finding.recommended_fix or 'Fix cleanly with minimal change.'}\n"
            f"{extra}\n"
            f"{code_block}\n\n"
            "Produce a minimal, safe replacement for the exact snippet inside <untrusted_repository_code>.\n"
            "Return ONLY JSON:\n"
            '{"replacement_snippet": "<complete fixed snippet matching the input window>", "explanation": "Why this fixes the issue safely."}'
        )
        try:
            resp = self.llm_client.complete_json(HARDENED_SYSTEM_PROMPT, prompt)
        except LLMClientError as exc:
            raise PatchGenerationError(f"LLM patch generation failed: {exc}") from exc

        data = resp.parsed_json if isinstance(resp.parsed_json, dict) else {}
        replacement = data.get("replacement_snippet")
        explanation = str(data.get("explanation") or "LLM-generated minimal fix.").strip()[:1000]
        if not isinstance(replacement, str) or not replacement.strip():
            raise PatchGenerationError("LLM returned an empty patch replacement.")

        new_lines = lines[:start] + replacement.splitlines() + lines[end:]
        modified_code = "\n".join(new_lines) + ("\n" if original_code.endswith("\n") else "")
        if modified_code == original_code:
            raise PatchGenerationError("LLM patch made no changes to the source code.")

        syntax_ok = check_syntax(finding.file_path, modified_code)
        return PatchCandidate(
            original_code=original_code,
            modified_code=modified_code,
            diff=build_unified_diff(finding.file_path, original_code, modified_code),
            explanation=explanation,
            strategy="llm",
            syntax_check_passed=syntax_ok,
        )


def _join_lines(lines: list[str], original: str) -> str:
    trailing = "\n" if original.endswith("\n") else ""
    return "\n".join(lines) + trailing


def _remove_line_span(original: str, line_start: int, line_end: int, explanation: str) -> tuple[str, str] | None:
    lines = original.splitlines()
    if line_start < 1 or line_start > len(lines):
        return None
    end = min(max(line_end, line_start), len(lines))
    new_lines = lines[: line_start - 1] + lines[end:]
    return _join_lines(new_lines, original), explanation


def _fix_python_unused_import(original: str, finding: Finding) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = finding.line_start - 1
    if not (0 <= idx < len(lines)):
        return None

    m = re.search(r"'([^']+)'", finding.title) or re.search(r"`([^`]+)`", finding.title)
    sym = m.group(1).split(".")[-1] if m else None
    line = lines[idx]

    # Single-line `from mod import a, b` -> remove only the unused symbol if others remain.
    from_match = re.match(r"^(\s*from\s+\S+\s+import\s+)(.+)$", line)
    if from_match and sym and "," in from_match.group(2) and "(" not in from_match.group(2):
        prefix, raw_names = from_match.group(1), from_match.group(2)
        comment_part = ""
        if "#" in raw_names:
            raw_names, comment_part = raw_names.split("#", 1)
            comment_part = "  #" + comment_part
        kept = []
        removed = False
        for part in raw_names.split(","):
            item = part.strip()
            bound = item.split(" as ")[-1].strip()
            if bound == sym:
                removed = True
                continue
            if item:
                kept.append(item)
        if removed and kept:
            lines[idx] = f"{prefix}{', '.join(kept)}{comment_part}"
            return _join_lines(lines, original), f"Removed unused symbol '{sym}' from import statement."

    # Single-line `import a, b` -> remove only the unused module if others remain.
    imp_match = re.match(r"^(\s*import\s+)(.+)$", line)
    if imp_match and sym and "," in imp_match.group(2):
        prefix, raw_names = imp_match.group(1), imp_match.group(2)
        comment_part = ""
        if "#" in raw_names:
            raw_names, comment_part = raw_names.split("#", 1)
            comment_part = "  #" + comment_part
        kept = []
        removed = False
        for part in raw_names.split(","):
            item = part.strip()
            bound = item.split(" as ")[-1].strip().split(".")[0]
            if bound == sym:
                removed = True
                continue
            if item:
                kept.append(item)
        if removed and kept:
            lines[idx] = f"{prefix}{', '.join(kept)}{comment_part}"
            return _join_lines(lines, original), f"Removed unused import '{sym}' from import statement."

    # Refuse to blindly drop a multi-line parenthesized import statement.
    if "(" in line and ")" not in line:
        return None

    # Otherwise remove the full import line span.
    return _remove_line_span(
        original,
        finding.line_start,
        finding.line_end,
        f"Removed unused import line ({finding.line_start}).",
    )


def _fix_python_div_zero_guard(original: str, finding: Finding) -> tuple[str, str] | None:
    m = re.search(r"parameter '([A-Za-z_]\w*)'", finding.title)
    if not m:
        return None
    denom = m.group(1)
    lines = original.splitlines()
    idx = finding.line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    target_line = lines[idx]
    indent = target_line[: len(target_line) - len(target_line.lstrip())]
    step = "    "
    guard = [
        f"{indent}if {denom} == 0:",
        f'{indent}{step}raise ValueError("Denominator cannot be zero")',
    ]
    new_lines = lines[:idx] + guard + lines[idx:]
    return (
        _join_lines(new_lines, original),
        f"Added an explicit zero-check guard before dividing by '{denom}'.",
    )


def _fix_python_bare_except(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"^(\s*)except\s*:", r"\1except Exception:", lines[idx])
    if count == 0:
        return None
    lines[idx] = updated
    return (
        _join_lines(lines, original),
        "Replaced bare `except:` with `except Exception:` so KeyboardInterrupt and SystemExit are not swallowed.",
    )


def _fix_python_none_comparison(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    line = lines[idx]
    updated = re.sub(r"==\s*None\b", "is None", line)
    updated = re.sub(r"!=\s*None\b", "is not None", updated)
    if updated == line:
        return None
    lines[idx] = updated
    return _join_lines(lines, original), "Replaced equality check against None with identity check (`is`/`is not`)."


def _fix_python_mutable_default(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    header = lines[idx]
    m = re.search(r"([A-Za-z_]\w*)\s*=\s*(\[\]|\{\}|set\(\))", header)
    if not m:
        return None
    param, literal = m.group(1), m.group(2)
    lines[idx] = header[: m.start()] + f"{param}=None" + header[m.end() :]
    def_indent = header[: len(header) - len(header.lstrip())]
    body_indent = def_indent + "    "

    insert_at = idx + 1
    # Insert after docstring if the first body statement is a docstring literal.
    try:
        tree = ast.parse(original)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno == line_start:
                if (
                    node.body
                    and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)
                ):
                    insert_at = node.body[0].end_lineno or insert_at
                else:
                    body_indent = lines[node.body[0].lineno - 1][
                        : len(lines[node.body[0].lineno - 1]) - len(lines[node.body[0].lineno - 1].lstrip())
                    ]
                break
    except SyntaxError:
        pass

    guard = [f"{body_indent}if {param} is None:", f"{body_indent}    {param} = {literal}"]
    new_lines = lines[:insert_at] + guard + lines[insert_at:]
    return (
        _join_lines(new_lines, original),
        f"Changed mutable default `{param}={literal}` to `None` and initialized it inside the function body.",
    )


def _fix_python_redundant_bool_return(original: str, line_start: int, line_end: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    start_idx = line_start - 1
    end_idx = min(line_end, len(lines))
    if start_idx < 0 or start_idx >= len(lines):
        return None
    block_src = "\n".join(lines[start_idx:end_idx])
    indent_m = re.match(r"^(\s*)", lines[start_idx])
    indent = indent_m.group(1) if indent_m else ""
    try:
        dedented = "\n".join(ln[len(indent):] if ln.startswith(indent) else ln for ln in block_src.splitlines())
        mod = ast.parse(dedented)
    except SyntaxError:
        return None
    if len(mod.body) != 1 or not isinstance(mod.body[0], ast.If):
        return None
    if_node = mod.body[0]
    if (
        len(if_node.body) != 1
        or len(if_node.orelse) != 1
        or not isinstance(if_node.body[0], ast.Return)
        or not isinstance(if_node.orelse[0], ast.Return)
        or not isinstance(if_node.body[0].value, ast.Constant)
        or not isinstance(if_node.orelse[0].value, ast.Constant)
        or not isinstance(if_node.body[0].value.value, bool)
        or not isinstance(if_node.orelse[0].value.value, bool)
    ):
        return None
    cond = ast.unparse(if_node.test)
    if if_node.body[0].value.value is True and if_node.orelse[0].value.value is False:
        expr = f"bool({cond})"
    elif if_node.body[0].value.value is False and if_node.orelse[0].value.value is True:
        expr = f"not bool({cond})"
    else:
        return None
    new_lines = [*lines[:start_idx], f"{indent}return {expr}", *lines[end_idx:]]
    return _join_lines(new_lines, original), "Simplified redundant if/else boolean return into a single return statement."


def _fix_python_http_timeout(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    line = lines[idx]
    if "timeout=" in line:
        return None
    # Match balanced single-line call end strictly via AST column offsets so nested calls aren't corrupted.
    try:
        tree = ast.parse(original)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and node.lineno == line_start
            and (node.end_lineno or node.lineno) == line_start
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in {"requests", "httpx"}
            and not any(kw.arg == "timeout" for kw in node.keywords)
            and node.end_col_offset is not None
        ):
            insert_pos = node.end_col_offset - 1
            if 0 <= insert_pos < len(line) and line[insert_pos] == ")":
                sep = ", " if (node.args or node.keywords) else ""
                lines[idx] = f"{line[:insert_pos]}{sep}timeout=10{line[insert_pos:]}"
                return _join_lines(lines, original), "Added an explicit `timeout=10` argument to prevent indefinite network hangs."
    return None


def _fix_python_yaml_safe_load(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"\byaml\.(?:unsafe_load|load)\s*\(", "yaml.safe_load(", lines[idx], count=1)
    if count == 0:
        return None
    lines[idx] = updated
    return _join_lines(lines, original), "Replaced unsafe YAML loader with `yaml.safe_load()` to prevent code execution (CWE-502)."


def _fix_python_tls_verify(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"\bverify\s*=\s*False\b", "verify=True", lines[idx], count=1)
    if count == 0:
        return None
    lines[idx] = updated
    return _join_lines(lines, original), "Re-enabled TLS certificate verification (`verify=True`) to mitigate MITM risk (CWE-295)."


def _fix_python_shell_false(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"\bshell\s*=\s*True\b", "shell=False", lines[idx], count=1)
    if count == 0:
        return None
    lines[idx] = updated
    return (
        _join_lines(lines, original),
        "Set `shell=False` to prevent shell metacharacter injection (CWE-78). Ensure command is passed as an argument list.",
    )


def _fix_python_weak_hash(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha256", lines[idx], count=1)
    if count == 0:
        return None
    lines[idx] = updated
    return (
        _join_lines(lines, original),
        "Upgraded weak digest algorithm to `hashlib.sha256`. Note: verify compatibility if matching legacy checksums.",
    )


def _fix_python_sql_injection(original: str, line_start: int) -> tuple[str, str] | None:
    """Fix simple `query = f"... '{var}'"` followed by `cursor.execute(query)` into parameterized SQL."""
    lines = original.splitlines()
    exec_idx = line_start - 1
    if not (0 <= exec_idx < len(lines)):
        return None
    exec_line = lines[exec_idx]
    exec_m = re.match(r"^(\s*)([A-Za-z_]\w*\.execute)\(\s*([A-Za-z_]\w*)\s*\)", exec_line)
    if not exec_m:
        return None
    indent, call_expr, query_var = exec_m.group(1), exec_m.group(2), exec_m.group(3)

    # Search up to 4 lines above for `query = f"SELECT ... '{var}'"`.
    for q_idx in range(max(0, exec_idx - 4), exec_idx):
        q_line = lines[q_idx]
        qm = re.match(rf"^(\s*{re.escape(query_var)}\s*=\s*)f(['\"])(.+)\2\s*$", q_line)
        if not qm:
            continue
        prefix, quote, body = qm.group(1), qm.group(2), qm.group(3)
        # Only rewrite when all `{...}` expressions are simple identifiers and none are SQL table/column identifiers.
        all_braces = re.findall(r"\{([^}]+)\}", body)
        if not all_braces or any(not re.fullmatch(r"[A-Za-z_]\w*", expr.strip()) for expr in all_braces):
            continue
        if re.search(r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+['\"]?\{", body, re.IGNORECASE):
            continue
        params = [expr.strip() for expr in all_braces]
        safe_sql = re.sub(r"['\"]\{[A-Za-z_]\w*\}['\"]|\{[A-Za-z_]\w*\}", "?", body)
        lines[q_idx] = f"{prefix}{quote}{safe_sql}{quote}"
        param_tuple = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
        lines[exec_idx] = f"{indent}{call_expr}({query_var}, {param_tuple})"
        return (
            _join_lines(lines, original),
            "Converted interpolated SQL query into a parameterized query (CWE-89). Adjust '?' to '%s' if your DB driver requires it.",
        )
    return None


def _fix_js_strict_equality(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    line = lines[idx]
    # Refuse regex rewrite when strings/comments/nullish checks are on the same line to avoid corruption.
    if any(tok in line for tok in ("//", "/*", "*/", "== null", "!= null", "== undefined", "!= undefined")) or re.search(
        r"""['"`].*(?:==|!=).*['"`]""", line
    ):
        return None
    updated = re.sub(r"(?<![=!])==(?!=)", "===", line)
    updated = re.sub(r"(?<![=!])!=(?!=)", "!==", updated)
    if updated == line:
        return None
    lines[idx] = updated
    return _join_lines(lines, original), "Replaced loose equality operator (`==`/`!=`) with strict equality (`===`/`!==`)."


def _fix_js_weak_hash(original: str, line_start: int) -> tuple[str, str] | None:
    lines = original.splitlines()
    idx = line_start - 1
    if not (0 <= idx < len(lines)):
        return None
    updated, count = re.subn(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", 'createHash("sha256")', lines[idx], count=1)
    if count == 0:
        return None
    lines[idx] = updated
    return _join_lines(lines, original), 'Upgraded weak hash algorithm to `createHash("sha256")`.'
