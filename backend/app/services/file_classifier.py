"""File Classification and Analysis Eligibility layer.

Runs before language-specific parsers (Python AST, Tree-sitter) and downstream
analysis agents so natural-language prompts, pasted design specs, or reference
documents saved with code extensions (e.g., `.tsx`, `.js`, `.py`) are NOT
misreported as critical application syntax errors.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from app.schemas.repository import FileRole

# Directory names that commonly hold exported prompts, pasted design text, or reference notes
# (even when files carry `.tsx`, `.ts`, `.js`, or `.py` extensions).
NON_CODE_DIR_NAMES: frozenset[str] = frozenset(
    {
        "pasted_text",
        "prompts",
        "prompt_templates",
        "llm_prompts",
        "figma_prompts",
        "design_specs",
        "reference_docs",
    }
)

# Strong executable syntax anchors indicating real JS/TS/TSX source code.
_JS_TS_CODE_ANCHORS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*import\s+(?:type\s+)?(?:[\w*{}\s,]+\s+from\s+)?['\"][^'\"]+['\"]"),
    re.compile(r"^\s*export\s+(?:default\b|(?:async\s+)?(?:function|class|interface|type|const|let|var|enum)\b)"),
    re.compile(r"^\s*export\s+\{"),
    re.compile(r"^\s*(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*[=:]"),
    re.compile(r"^\s*(?:async\s+)?function\s+[A-Za-z_$][\w$]*\s*\("),
    re.compile(r"^\s*(?:abstract\s+)?class\s+[A-Za-z_$][\w$]*\b"),
    re.compile(r"^\s*(?:interface|type)\s+[A-Za-z_$][\w$]*\s*[=<{]"),
    re.compile(r"^\s*module\.exports\s*="),
    re.compile(r"\brequire\(\s*['\"][^'\"]+['\"]\s*\)"),
    re.compile(r"^\s*return\s+(?:[(<{\[\"'`A-Za-z0-9_!]|$)"),
    re.compile(r"=>\s*[({]"),
)

# Strong executable syntax anchors indicating real Python source code.
_PYTHON_CODE_ANCHORS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\("),
    re.compile(r"^\s*class\s+[A-Za-z_]\w*\s*[:(]"),
    re.compile(r"^\s*from\s+[.\w]+\s+import\s+"),
    re.compile(r"^\s*import\s+[A-Za-z_][\w.]*"),
    re.compile(r"^\s*if\s+__name__\s*==\s*['\"]__main__['\"]\s*:"),
    re.compile(r"^\s*@[A-Za-z_][\w.]*"),
    re.compile(r"^\s*return\b"),
    re.compile(r"^\s*[A-Za-z_]\w*\s*(?::[^=]+)?=\s*\S"),
)

# Markdown / prompt-prose line patterns.
_PROSE_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+[A-Za-z]")
_PROSE_HEADING_RE = re.compile(r"^\s*#{1,6}\s+[A-Za-z]")
_PROSE_SENTENCE_RE = re.compile(r"^[A-Z][A-Za-z0-9 ,'\"()\-/:&`]+[.!?]$")
_WORD_RE = re.compile(r"\b[A-Za-z]{2,}\b")


@dataclass(frozen=True)
class FileEligibilityResult:
    role: FileRole
    language: str
    eligible_for_analysis: bool
    reason: str = ""


def _looks_like_natural_language_prompt(source: str, language: str) -> bool:
    """Detect prose/prompt files misnamed with code extensions without skipping real code."""
    lines = []
    in_block_comment = False
    for raw in source.splitlines():
        s = raw.strip()
        if not s:
            continue
        if language == "python":
            if s.startswith("#"):
                continue
        else:
            if in_block_comment:
                if "*/" in s:
                    in_block_comment = False
                continue
            if s.startswith("/*"):
                if "*/" not in s:
                    in_block_comment = True
                continue
            if s.startswith("//"):
                continue
        lines.append(raw.rstrip())

    if len(lines) < 4:
        return False

    # Inspect the first 120 non-empty non-comment lines for efficiency and accuracy.
    sample = lines[:120]
    anchors = _PYTHON_CODE_ANCHORS if language == "python" else _JS_TS_CODE_ANCHORS

    code_anchor_hits = sum(1 for ln in sample if any(pat.search(ln) for pat in anchors))
    if code_anchor_hits >= 2:
        return False

    prose_lines = 0
    for ln in sample:
        stripped = ln.strip()
        words = len(_WORD_RE.findall(stripped))
        if (
            _PROSE_BULLET_RE.match(ln)
            or _PROSE_HEADING_RE.match(ln)
            or (words >= 5 and _PROSE_SENTENCE_RE.match(stripped))
            or (words >= 4 and stripped.endswith(":"))
        ):
            prose_lines += 1

    prose_ratio = prose_lines / len(sample)
    # Require strong prose evidence and virtually zero executable code anchors.
    return (code_anchor_hits == 0 and prose_lines >= 3 and prose_ratio >= 0.30) or (
        code_anchor_hits <= 1 and prose_lines >= 6 and prose_ratio >= 0.65
    )


def evaluate_file_eligibility(
    rel_posix: str,
    role: FileRole,
    language: str,
    source: str,
) -> FileEligibilityResult:
    """Determine whether a file should be sent to language parsers & code analyzers."""
    if role not in {"source", "test"}:
        return FileEligibilityResult(
            role=role,
            language=language,
            eligible_for_analysis=False,
            reason=f"Non-code role '{role}'",
        )

    parts_lower = [part.lower() for part in Path(rel_posix).parts[:-1]]
    for dir_name in parts_lower:
        if dir_name in NON_CODE_DIR_NAMES:
            return FileEligibilityResult(
                role="doc",
                language="text",
                eligible_for_analysis=False,
                reason=f"Located inside non-code/prompt directory '{dir_name}/'",
            )

    if language in {"python", "javascript", "typescript", "tsx"} and _looks_like_natural_language_prompt(
        source, language
    ):
        return FileEligibilityResult(
            role="doc",
            language="text",
            eligible_for_analysis=False,
            reason="Content appears to be natural-language prose/prompt rather than executable source code",
        )

    return FileEligibilityResult(
        role=role,
        language=language,
        eligible_for_analysis=True,
        reason="",
    )
