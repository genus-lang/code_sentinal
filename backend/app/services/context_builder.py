"""Stage 5: Token-budgeted Context Builder for LLM contextual reasoning.

Instead of sending an entire repository blindly to an LLM, assembles a focused
context bundle per target file:
- File metadata + line-numbered source (wrapped in prompt-injection boundaries)
- Imported internal files' function/class signatures
- Callers (reverse dependency neighbors)
- Manifest dependencies & detected frameworks (grounds API hallucination checks)
- Existing deterministic findings from Phase 2 (so LLM validates & deepens review)
- Test file hints
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from app.core.prompt_guard import neutralize_untrusted_code
from app.schemas.finding import FindingSchema
from app.schemas.repository import ParsedFileInfo, RepositoryContextMap


@dataclass
class FileReviewBundle:
    file_path: str
    language: str
    line_count: int
    prompt: str
    priority_score: float
    was_truncated: bool = False


class ContextBuilder:
    def __init__(self, max_context_chars: int = 24000) -> None:
        self.max_context_chars = max_context_chars

    def select_target_files(
        self,
        context_map: RepositoryContextMap,
        existing_findings: list[FindingSchema],
        max_files: int = 10,
    ) -> list[ParsedFileInfo]:
        """Prioritize source files by existing finding density, entry points, routes, and fan-in."""
        finding_counts: dict[str, int] = {}
        for f in existing_findings:
            finding_counts[f.file] = finding_counts.get(f.file, 0) + 1

        route_files = {r.file for r in context_map.routes}
        entry_set = set(context_map.entry_points)
        inbound_counts: dict[str, int] = {}
        for edge in context_map.dependency_graph.edges:
            inbound_counts[edge.target] = inbound_counts.get(edge.target, 0) + 1

        candidates = [
            pf
            for pf in context_map.files
            if pf.role == "source"
            and pf.language in {"python", "javascript", "typescript", "tsx"}
            and not pf.syntax_errors
        ]

        def score(pf: ParsedFileInfo) -> tuple[float, str]:
            s = finding_counts.get(pf.path, 0) * 3.0
            if pf.path in entry_set:
                s += 5.0
            if pf.path in route_files:
                s += 4.0
            s += inbound_counts.get(pf.path, 0) * 1.5
            s += min(len(pf.functions) + len(pf.classes), 10) * 0.2
            return (-s, pf.path)

        candidates.sort(key=score)
        return candidates[: max(max_files, 0)]

    def build_bundle(
        self,
        repo_root: Path,
        context_map: RepositoryContextMap,
        target: ParsedFileInfo,
        existing_findings: list[FindingSchema],
        knowledge_graph: object | None = None,
    ) -> FileReviewBundle | None:
        full_path = (repo_root / target.path).resolve()
        if not full_path.is_file() or not full_path.is_relative_to(repo_root.resolve()):
            return None
        try:
            source = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None

        if knowledge_graph is not None and hasattr(knowledge_graph, "files_by_path"):
            files_by_path = knowledge_graph.files_by_path
            imported_targets = list(knowledge_graph.imports_by_file.get(target.path, []))
            callers = list(knowledge_graph.reverse_imports.get(target.path, []))
            test_files = list(knowledge_graph.tests_for_file.get(target.path, []))[:10]
        else:
            files_by_path = {f.path: f for f in context_map.files}
            imported_targets = [
                edge.target for edge in context_map.dependency_graph.edges if edge.source == target.path
            ]
            callers = [
                edge.source for edge in context_map.dependency_graph.edges if edge.target == target.path
            ]
            test_files = [f.path for f in context_map.files if f.role == "test"][:10]

        # Summarize related internal modules (signatures only — keeps prompt compact).
        neighbor_lines: list[str] = []
        for imp_path in imported_targets[:8]:
            nf = files_by_path.get(imp_path)
            if not nf:
                continue
            fn_sigs = [f"{fn.name}({', '.join(fn.parameters)})" for fn in nf.functions[:10]]
            cls_sigs = [f"class {c.name}({', '.join(c.bases)})" for c in nf.classes[:6]]
            summary = ", ".join(cls_sigs + fn_sigs) or "(no extracted top-level symbols)"
            neighbor_lines.append(f"- {imp_path}: {summary}")

        # Gather manifest dependencies prioritizing the owning workspace package.json/manifest first.
        def _manifest_priority(m) -> tuple[int, int, str]:
            m_dir = Path(m.file_path).parent.as_posix()
            t_dir = Path(target.path).parent.as_posix()
            if m_dir == ".":
                return (1, 0, m.file_path)
            if t_dir == m_dir or t_dir.startswith(m_dir + "/"):
                return (0, -len(m_dir), m.file_path)
            return (2, 0, m.file_path)

        ordered_manifests = sorted(context_map.manifests, key=_manifest_priority)
        declared_deps: list[str] = []
        for m in ordered_manifests:
            declared_deps.extend(m.dependencies)
            declared_deps.extend(getattr(m, "peer_dependencies", []))
            declared_deps.extend(getattr(m, "optional_dependencies", []))
        unique_deps = list(dict.fromkeys(declared_deps))[:200]

        file_findings = [f for f in existing_findings if f.file == target.path][:20]
        findings_lines = [
            f"- L{f.line_start} [{f.category.value}/{f.severity.value}] {f.title}"
            for f in file_findings
        ]

        # Reserve budget for code block inside total max_context_chars.
        header = (
            f"FILE: {target.path} (language={target.language}, lines={target.line_count})\n"
            f"DETECTED FRAMEWORKS: {', '.join(context_map.frameworks) or 'none'}\n"
            f"DECLARED DEPENDENCIES: {', '.join(unique_deps) or 'none listed in manifests'}\n"
            f"IMPORTED BY: {', '.join(callers[:10]) or 'none'}\n"
            f"RELATED INTERNAL SIGNATURES:\n{chr(10).join(neighbor_lines) or '- none'}\n"
            f"RELATED TEST FILES: {', '.join(test_files) or 'none'}\n"
            f"STATIC ANALYSIS FINDINGS ALREADY REPORTED:\n{chr(10).join(findings_lines) or '- none'}\n"
        )

        available_for_code = max(self.max_context_chars - len(header) - 900, 1000)
        truncated_source = source
        truncated_note = ""
        was_truncated = False
        if len(source) > available_for_code:
            truncated_source = source[:available_for_code]
            truncated_note = "\n[Note: file truncated to fit context budget.]"
            was_truncated = True

        code_block = neutralize_untrusted_code(truncated_source, target.path, with_line_numbers=True)

        import json as _json

        instructions = (
            "Review the file strictly for real correctness bugs, hallucinated/nonexistent APIs or imports, "
            "incomplete/placeholder implementations, missing error handling, unnecessary abstractions, "
            "security vulnerabilities, and performance inefficiencies. Do NOT duplicate findings already "
            "listed above unless adding materially new insight.\n\n"
            "Return ONLY JSON with this exact shape:\n"
            "{\n"
            '  "findings": [\n'
            "    {\n"
            f'      "file": {_json.dumps(target.path)},\n'
            '      "line_start": 1,\n'
            '      "line_end": 1,\n'
            '      "category": "BUG | SECURITY | DEAD_CODE | OPTIMIZATION | AI_QUALITY",\n'
            '      "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",\n'
            '      "confidence": 0.0,\n'
            '      "title": "Short specific title",\n'
            '      "description": "Why this is a problem",\n'
            '      "impact": "What goes wrong",\n'
            '      "evidence": "Specific line/expression evidence",\n'
            '      "recommendation": "Actionable fix",\n'
            '      "auto_fix_available": false\n'
            "    }\n"
            "  ]\n"
            "}\n"
        )

        prompt = f"{header}\n{code_block}{truncated_note}\n\n{instructions}"
        priority = len(file_findings) * 3.0 + (4.0 if target.path in set(context_map.entry_points) else 0.0)
        return FileReviewBundle(
            file_path=target.path,
            language=target.language,
            line_count=max(target.line_count, 1),
            prompt=prompt,
            priority_score=priority,
            was_truncated=was_truncated,
        )
