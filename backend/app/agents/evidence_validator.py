"""Evidence Validator — independent verification layer for aggregated findings.

Separates three distinct concepts (never conflating them into one score):
1. Confidence: how strongly the underlying evidence supports the finding (no blind inflation).
2. Corroboration: count of genuinely independent source families supporting the finding.
3. VerificationTier: CONFIRMED | LIKELY | POTENTIAL | UNVERIFIED.

Safety invariants:
- Never suppresses a potentially serious SECURITY finding purely due to low confidence;
  marks it UNVERIFIED with a review-required decision instead.
- Never treats contradictory CALL_GRAPH evidence as corroboration.
- Marks externally referenced / route-bound / framework-hook symbols EXTERNALLY_REFERENCED.
- Records an explicit `validation_decision` on every finding.
"""

from __future__ import annotations

import re

from app.schemas.analysis import EvidenceValidationSummary
from app.schemas.finding import (
    FindingCategory,
    FindingSchema,
    FindingSeverity,
    RemovalSafety,
    VerificationTier,
)
from app.services.knowledge_graph import SharedKnowledgeGraph

SEVERITY_RANK: dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}

_DETERMINISTIC_SOURCES: frozenset[str] = frozenset(
    {
        "AST_SYNTAX",
        "AST_BUG_AGENT",
        "RUFF",
        "SEMGREP",
        "BANDIT",
        "GITLEAKS",
        "VULTURE",
        "PIP_AUDIT",
        "NPM_AUDIT",
        "PNPM_AUDIT",
        "OSV_SCANNER",
        "DEAD_CODE_AGENT",
        "SECURITY_AGENT",
        "JS_TS_ANALYZER",
        "PROMPT_GUARD",
    }
)

# Group related sources into independent families so echoing one tool doesn't double-count.
_SOURCE_FAMILIES: dict[str, str] = {
    "AST_SYNTAX": "parser",
    "AST_BUG_AGENT": "internal_ast",
    "DEAD_CODE_AGENT": "internal_ast",
    "SECURITY_AGENT": "internal_ast",
    "JS_TS_ANALYZER": "internal_ast",
    "PROMPT_GUARD": "prompt_guard",
    "RUFF": "ruff",
    "SEMGREP": "semgrep",
    "BANDIT": "bandit",
    "GITLEAKS": "gitleaks",
    "VULTURE": "vulture",
    "PIP_AUDIT": "dep_audit",
    "NPM_AUDIT": "dep_audit",
    "PNPM_AUDIT": "dep_audit",
    "OSV_SCANNER": "dep_audit",
    "AI_QUALITY_AGENT": "internal_ai_audit",
    "AI_LLM_REVIEW": "llm",
    "CALL_GRAPH": "call_graph",
}

_DEAD_SYMBOL_RE = re.compile(r"['\"`]([A-Za-z_][A-Za-z0-9_]*)['\"`]")


def infer_detection_source(finding: FindingSchema) -> str:
    """Derive a clean canonical detection source label from finding metadata."""
    if finding.detection_sources:
        return finding.detection_sources[0]
    title_l = finding.title.lower()
    ev_l = finding.evidence.lower()

    if finding.category == FindingCategory.SYNTAX:
        return "AST_SYNTAX"
    if title_l.startswith("[ruff") or "ruff (" in ev_l or re.search(r"\[[efwbs]\d{3,4}\]", title_l):
        return "RUFF"
    if title_l.startswith("[bandit:") or re.search(r"\[b\d{3}\]", title_l):
        return "BANDIT"
    if title_l.startswith("[gitleaks:"):
        return "GITLEAKS"
    if title_l.startswith("[semgrep:"):
        return "SEMGREP"
    if title_l.startswith("[vulture]"):
        return "VULTURE"
    if title_l.startswith("[osv:"):
        return "OSV_SCANNER"
    if title_l.startswith("[pnpm:"):
        return "PNPM_AUDIT"
    if "pip-audit" in ev_l:
        return "PIP_AUDIT"
    if "npm audit" in ev_l:
        return "NPM_AUDIT"
    if title_l.startswith("potential prompt injection"):
        return "PROMPT_GUARD"
    if "[llm]" in title_l or "llm review" in ev_l or "ai-inferred" in ev_l:
        return "AI_LLM_REVIEW"
    if finding.category == FindingCategory.AI_QUALITY:
        return "AI_QUALITY_AGENT"
    if finding.category == FindingCategory.DEAD_CODE:
        return "DEAD_CODE_AGENT"
    if finding.category == FindingCategory.SECURITY:
        return "SECURITY_AGENT"
    if finding.file.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return "JS_TS_ANALYZER"
    return "AST_BUG_AGENT"


def count_independent_families(sources: list[str], exclude_call_graph: bool = False) -> int:
    families: set[str] = set()
    for src in sources:
        if exclude_call_graph and src == "CALL_GRAPH":
            continue
        families.add(_SOURCE_FAMILIES.get(src, src.lower()))
    return max(len(families), 1)


def dedup_key(f: FindingSchema) -> tuple[str, int, str]:
    title_l = f.title.lower()
    if "bare" in title_l and "except" in title_l:
        canonical = "bare_except"
    elif "mutable" in title_l and "default" in title_l:
        canonical = "mutable_default"
    elif "syntax" in title_l or f.category == FindingCategory.SYNTAX:
        canonical = "syntax_error"
    elif "f401" in title_l or "unused import" in title_l:
        canonical = "unused_import"
    elif "f841" in title_l or "unused local variable" in title_l:
        canonical = "unused_local_var"
    elif "sql injection" in title_l or "cwe-89" in title_l or "[s608]" in title_l:
        canonical = "sql_injection"
    elif "try`-`except`-`pass" in title_l or "try, except, pass" in title_l or "[s110]" in title_l or "b110" in title_l:
        canonical = "try_except_pass"
    elif "pickle" in title_l or "cwe-502" in title_l or "[s301]" in title_l:
        canonical = "insecure_deserialization"
    elif "shell=true" in title_l or "cwe-78" in title_l or "[s602]" in title_l:
        canonical = "command_injection"
    elif "md5" in title_l or "sha1" in title_l or "cwe-327" in title_l:
        canonical = "weak_crypto"
    elif "hardcoded secret" in title_l or "gitleaks:" in title_l or "cwe-798" in title_l:
        canonical = "hardcoded_secret"
    elif "[s201]" in title_l or "bandit:b201" in title_l or "debug=true" in title_l or "debug mode enabled" in title_l:
        canonical = "flask_debug_mode"
    elif "[s311]" in title_l or "bandit:b311" in title_l or "pseudo-random generator" in title_l:
        canonical = "weak_prng"
    elif (undec_m := re.search(r"undeclared.*?(?:dependency|import)\s+['\"`]([^'\"`]+)['\"`]", title_l)):
        canonical = f"undeclared_dep:{undec_m.group(1).strip().lower()}"
    else:
        canonical = f.title.strip().lower()[:60]
    return (f.file, f.line_start, canonical)


# Canonical rule keys where two detectors commonly report the exact same defect on adjacent lines
# (e.g. Ruff S608 on query construction vs Bandit/security agent on cursor.execute the next line).
_PROXIMITY_DEDUP_KEYS: frozenset[str] = frozenset({"sql_injection"})


def find_existing_dedup_key(
    merged: dict[tuple[str, int, str], FindingSchema],
    key: tuple[str, int, str],
    max_line_distance: int = 2,
) -> tuple[str, int, str] | None:
    if key in merged:
        return key
    file_path, line_start, canonical = key
    if canonical not in _PROXIMITY_DEDUP_KEYS:
        return None
    for existing_key in merged:
        ex_file, ex_line, ex_canon = existing_key
        if ex_file == file_path and ex_canon == canonical and abs(ex_line - line_start) <= max_line_distance:
            return existing_key
    return None


def _is_ai_only(sources: list[str]) -> bool:
    return bool(sources) and all(s == "AI_LLM_REVIEW" for s in sources)


def _build_simple_explanation(f: FindingSchema) -> str:
    """Beginner-friendly explanation ("Explain Like I'm New")."""
    cat = f.category
    rec = f.recommendation.strip() or "Review this line and apply the recommended fix."
    if cat == FindingCategory.SYNTAX:
        return f"There is a typo or grammar mistake in this file around line {f.line_start}, so the program cannot run yet. Fix: {rec}"
    if cat == FindingCategory.SECURITY:
        return f"This code could leave your app open to an attack or leak sensitive data ({f.title}). Why it matters: {f.impact or f.description} What to do: {rec}"
    if cat == FindingCategory.DEAD_CODE:
        if f.removal_safety == RemovalSafety.SAFE_TO_REMOVE:
            safety_hint = "It looks completely unused, so it should be safe to clean up."
        elif f.removal_safety == RemovalSafety.EXTERNALLY_REFERENCED:
            safety_hint = "It appears to be used by another file, route, or framework hook — do not delete it."
        else:
            safety_hint = "Double-check before deleting in case something loads it dynamically."
        return f"This piece of code doesn't seem to be used locally ({f.title}). {safety_hint}"
    if cat == FindingCategory.OPTIMIZATION:
        return f"This works, but it may be slower or use more memory than needed ({f.title}). Tip: {rec}"
    if cat == FindingCategory.AI_QUALITY:
        return f"This code looks unreliable, incomplete, or uses something suspicious ({f.title}). Suggested next step: {rec}"
    return f"There is a likely bug here that could cause wrong results or a crash ({f.title}). Why it matters: {f.impact or f.description} Fix: {rec}"


def _build_technical_explanation(f: FindingSchema) -> str:
    """Concise engineering explanation with sources, corroboration, evidence, and impact."""
    parts = [f.description.strip()]
    if f.evidence.strip():
        parts.append(f"Evidence: {f.evidence.strip()}")
    if f.impact.strip():
        parts.append(f"Impact: {f.impact.strip()}")
    if f.detection_sources:
        parts.append(
            f"Sources: {', '.join(f.detection_sources)} (independent families: {f.corroboration_count})."
        )
    if f.recommendation.strip():
        parts.append(f"Recommendation: {f.recommendation.strip()}")
    return " ".join(parts)


class EvidenceValidator:
    """Independently validates, deduplicates, scores, and explains aggregated findings."""

    def validate(
        self,
        raw_findings: list[FindingSchema],
        knowledge_graph: SharedKnowledgeGraph | None = None,
        cache_hits: int = 0,
    ) -> tuple[list[FindingSchema], EvidenceValidationSummary]:
        raw_count = len(raw_findings)
        merged: dict[tuple[str, int, str], FindingSchema] = {}

        # 1. Deduplicate while merging detection_sources WITHOUT blindly inflating confidence.
        for item in raw_findings:
            src = infer_detection_source(item)
            sources = list(dict.fromkeys([*item.detection_sources, src]))
            candidate = item.model_copy(
                update={
                    "detection_sources": sources,
                    "corroboration_count": count_independent_families(sources),
                }
            )
            key = dedup_key(candidate)
            existing_key = find_existing_dedup_key(merged, key)
            if existing_key is None:
                merged[key] = candidate
                continue

            existing = merged[existing_key]
            combined_sources = list(dict.fromkeys([*existing.detection_sources, *candidate.detection_sources]))
            existing_rank = (SEVERITY_RANK[existing.severity], -existing.confidence)
            cand_rank = (SEVERITY_RANK[candidate.severity], -candidate.confidence)
            winner = candidate if cand_rank < existing_rank else existing
            loser = existing if winner is candidate else candidate

            # Always pick the most conservative removal_safety when deduplicating.
            safety_rank = {
                RemovalSafety.UNSAFE_TO_REMOVE: 3,
                RemovalSafety.EXTERNALLY_REFERENCED: 2,
                RemovalSafety.POTENTIALLY_UNUSED: 1,
                RemovalSafety.SAFE_TO_REMOVE: 0,
            }
            safety_candidates = [s for s in (existing.removal_safety, candidate.removal_safety) if s is not None]
            merged_safety = max(safety_candidates, key=lambda s: safety_rank.get(s, 0)) if safety_candidates else None

            # Keep strongest observed confidence — do NOT inflate merely because two agents repeated each other.
            merged[existing_key] = winner.model_copy(
                update={
                    "detection_sources": combined_sources,
                    "corroboration_count": count_independent_families(combined_sources),
                    "confidence": round(max(existing.confidence, candidate.confidence), 2),
                    "evidence": winner.evidence or loser.evidence,
                    "auto_fix_available": (winner.auto_fix_available or loser.auto_fix_available)
                    and merged_safety not in {RemovalSafety.UNSAFE_TO_REMOVE, RemovalSafety.EXTERNALLY_REFERENCED},
                    "removal_safety": merged_safety,
                }
            )

        # 2. Verify each unique finding against file bounds & Knowledge Graph.
        validated: list[FindingSchema] = []
        suppressed_weak = 0
        downgraded_by_kg = 0
        corroborated = 0

        for f in merged.values():
            sources = f.detection_sources
            ai_only = _is_ai_only(sources)
            is_security = f.category == FindingCategory.SECURITY
            decision = ""

            # Suppress weak uncorroborated AI-only NON-SECURITY speculation.
            # Security findings are NEVER suppressed purely for low confidence.
            if ai_only and not is_security and f.confidence < 0.35:
                suppressed_weak += 1
                continue

            # Validate line numbers against Knowledge Graph file index when available.
            if knowledge_graph is not None:
                pf = knowledge_graph.get_file(f.file)
                if pf is not None and pf.line_count > 0 and f.line_start > pf.line_count + 2:
                    if ai_only and not is_security:
                        suppressed_weak += 1
                        continue
                    f = f.model_copy(update={"line_start": pf.line_count, "line_end": pf.line_count})

            # Cross-check AI missing-validation hints against upstream callers in Call Graph.
            downgraded = False
            if (
                knowledge_graph is not None
                and ai_only
                and any(k in f.title.lower() for k in ("validation", "none", "null", "negative", "bounds"))
            ):
                has_guard, callers = knowledge_graph.has_upstream_validation_caller(f.file, f.line_start)
                if has_guard:
                    downgraded = True
                    downgraded_by_kg += 1
                    decision = "DOWNGRADED_UPSTREAM_GUARD"
                    extra_ev = f" Upstream caller(s) contain validation/guard logic: {', '.join(callers)}."
                    f = f.model_copy(
                        update={
                            "confidence": round(max(0.35, f.confidence - 0.2), 2),
                            "detection_sources": list(dict.fromkeys([*sources, "CALL_GRAPH"])),
                            "evidence": (f.evidence + extra_ev).strip(),
                        }
                    )

            # Cross-check dead-code functions/classes against Knowledge Graph external references & hooks.
            if (
                knowledge_graph is not None
                and f.category == FindingCategory.DEAD_CODE
                and f.removal_safety == RemovalSafety.SAFE_TO_REMOVE
                and f.title.lower().startswith(("unused function '", "unused class '"))
            ):
                match = _DEAD_SYMBOL_RE.search(f.title)
                if match and knowledge_graph.is_referenced_externally(f.file, match.group(1)):
                    downgraded = True
                    downgraded_by_kg += 1
                    decision = "PROTECTED_EXTERNALLY_REFERENCED"
                    f = f.model_copy(
                        update={
                            "removal_safety": RemovalSafety.EXTERNALLY_REFERENCED,
                            "auto_fix_available": False,
                            "detection_sources": list(dict.fromkeys([*sources, "CALL_GRAPH"])),
                            "evidence": (
                                f.evidence
                                + f" Knowledge graph shows '{match.group(1)}' is referenced externally, exported, or bound to a route/framework hook."
                            ).strip(),
                        }
                    )

            # Separate independent corroboration from contradictory CALL_GRAPH downgrades.
            independent_count = count_independent_families(f.detection_sources, exclude_call_graph=downgraded)
            det_sources = [s for s in f.detection_sources if s in _DETERMINISTIC_SOURCES]

            if ai_only and is_security and f.confidence < 0.5:
                tier = VerificationTier.UNVERIFIED
                decision = decision or "UNCERTAIN_SECURITY_REVIEW_REQUIRED"
            elif not downgraded and independent_count >= 2 and det_sources:
                corroborated += 1
                tier = VerificationTier.CONFIRMED
                decision = decision or "CONFIRMED_CORROBORATED"
            elif not downgraded and det_sources and (f.category == FindingCategory.SYNTAX or f.confidence >= 0.8):
                tier = VerificationTier.CONFIRMED
                decision = decision or "CONFIRMED_DETERMINISTIC"
            elif not downgraded and (det_sources or f.confidence >= 0.75):
                tier = VerificationTier.LIKELY
                decision = decision or "LIKELY_SINGLE_SOURCE"
            elif f.confidence >= 0.5:
                tier = VerificationTier.POTENTIAL
                decision = decision or "POTENTIAL_NEEDS_REVIEW"
            else:
                tier = VerificationTier.UNVERIFIED
                decision = decision or "UNVERIFIED_LOW_CONFIDENCE"

            updated = f.model_copy(
                update={
                    "corroboration_count": independent_count,
                    "verification_tier": tier,
                    "validation_decision": decision,
                }
            )
            simple_exp = updated.simple_explanation or _build_simple_explanation(updated)
            tech_exp = updated.technical_explanation or _build_technical_explanation(updated)
            validated.append(
                updated.model_copy(
                    update={
                        "simple_explanation": simple_exp,
                        "technical_explanation": tech_exp,
                    }
                )
            )

        validated.sort(
            key=lambda x: (SEVERITY_RANK[x.severity], -x.confidence, x.file, x.line_start, x.title)
        )

        summary = EvidenceValidationSummary(
            raw_findings=raw_count,
            after_dedup=len(validated),
            suppressed_weak=suppressed_weak,
            corroborated_multi_source=corroborated,
            downgraded_by_call_graph=downgraded_by_kg,
            confirmed_count=sum(1 for f in validated if f.verification_tier == VerificationTier.CONFIRMED),
            likely_count=sum(1 for f in validated if f.verification_tier == VerificationTier.LIKELY),
            potential_count=sum(1 for f in validated if f.verification_tier == VerificationTier.POTENTIAL),
            unverified_count=sum(1 for f in validated if f.verification_tier == VerificationTier.UNVERIFIED),
            cache_hits=cache_hits,
        )
        return validated, summary
