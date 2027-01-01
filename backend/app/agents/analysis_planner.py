"""Analysis Planner — selects only the agents, tools, and waves needed for a repository.

Replaces brute-force "run every agent on every file" behavior with profile-driven
planning based on languages, frameworks, size tier, scan mode, and Knowledge Graph.
"""

from __future__ import annotations

from app.schemas.analysis import (
    AnalysisConfig,
    AnalysisPlan,
    PlannedAgentTask,
    RepositoryProfile,
)
from app.services.knowledge_graph import SharedKnowledgeGraph


def build_analysis_plan(
    profile: RepositoryProfile,
    config: AnalysisConfig,
    knowledge_graph: SharedKnowledgeGraph | None = None,
    llm_configured: bool = False,
) -> AnalysisPlan:
    """Create a deterministic, transparent multi-agent execution plan."""
    langs = {k.lower() for k in profile.languages}
    has_python = "python" in langs
    has_js_ts = bool(langs & {"javascript", "typescript", "tsx", "jsx"})
    mode = config.scan_mode

    # Respect explicit user disable of bug detection.
    run_bugs = config.enable_bug_detection
    run_security = config.enable_security_analysis
    run_dead_code = config.enable_dead_code_analysis
    run_ai_audit = config.enable_ai_auditing
    if mode == "quick":
        # Quick scan prioritizes fast deterministic signal for beginners & small changes.
        run_ai_audit = config.enable_ai_auditing and config.use_llm and llm_configured and profile.source_files <= 15
    run_dep_audits = config.run_dependency_audits and mode in {"deep", "enterprise"}

    tasks: list[PlannedAgentTask] = []
    tools_planned: list[str] = []

    # Wave 1 — Independent deterministic agents
    if run_bugs:
        reason = "Static/AST bug detection selected."
        if has_python:
            tools_planned.extend(["codesentinel-ast-bugs", "ruff"])
            reason += " Python detected (AST + Ruff)."
        if has_js_ts:
            tools_planned.append("codesentinel-js-ts-bugs")
            reason += " JS/TS detected (Tree-sitter checks)."
        if not has_python and not has_js_ts:
            tools_planned.append("codesentinel-ast-bugs")
        tasks.append(
            PlannedAgentTask(
                agent="bug_agent",
                wave=1,
                selected=True,
                reason=reason,
                relevant_files_count=profile.source_files + profile.test_files,
                depends_on=["repository_profiler", "knowledge_graph"],
            )
        )
    else:
        tasks.append(
            PlannedAgentTask(
                agent="bug_agent",
                wave=1,
                selected=False,
                reason="Disabled by user configuration.",
            )
        )

    if run_security:
        sec_reason_parts = ["Security audit enabled."]
        tools_planned.append("codesentinel-security")
        if has_python:
            tools_planned.append("bandit")
            sec_reason_parts.append("Python security scan (Bandit).")
        if has_js_ts and run_dep_audits:
            tools_planned.append("npm-audit")
        if has_python and run_dep_audits:
            tools_planned.append("pip-audit")
        if profile.has_auth_surface or profile.has_api_routes:
            sec_reason_parts.append("Auth/API route surface detected.")
        if profile.has_database_models:
            sec_reason_parts.append("Database models detected (SQLi priority).")
        if mode == "enterprise" or config.enable_static_analysis:
            tools_planned.append("gitleaks")
            if mode == "enterprise":
                sec_reason_parts.append("Enterprise policy enables extended secret scanning.")
        tasks.append(
            PlannedAgentTask(
                agent="security_agent",
                wave=1,
                selected=True,
                reason=" ".join(sec_reason_parts),
                relevant_files_count=profile.source_files + profile.config_files,
                depends_on=["repository_profiler", "knowledge_graph"],
            )
        )
    else:
        tasks.append(
            PlannedAgentTask(
                agent="security_agent",
                wave=1,
                selected=False,
                reason="Security analysis not enabled in current configuration.",
            )
        )

    # Wave 2 — Cross-file & contextual agents consuming Wave 1 + Knowledge Graph
    if run_dead_code:
        if mode == "quick" and profile.size_tier == "monorepo":
            tasks.append(
                PlannedAgentTask(
                    agent="dead_code_agent",
                    wave=2,
                    selected=False,
                    reason="Skipped in quick mode on monorepo to keep scan fast; switch to Deep Scan.",
                )
            )
        else:
            dc_reason = "Cross-file reference analysis using shared Knowledge Graph."
            if has_python:
                tools_planned.append("vulture")
                dc_reason += " Python Vulture scan enabled."
            tasks.append(
                PlannedAgentTask(
                    agent="dead_code_agent",
                    wave=2,
                    selected=True,
                    reason=dc_reason,
                    relevant_files_count=profile.source_files,
                    depends_on=["knowledge_graph", "bug_agent"],
                )
            )
    else:
        tasks.append(
            PlannedAgentTask(
                agent="dead_code_agent",
                wave=2,
                selected=False,
                reason="Dead code detection not enabled in current configuration.",
            )
        )

    estimated_llm_calls = 0
    if run_ai_audit:
        will_use_llm = config.use_llm and llm_configured
        max_files = min(config.max_llm_files, profile.source_files)
        if mode == "quick":
            max_files = min(max_files, 3)
        elif mode == "enterprise":
            max_files = min(config.max_llm_files, profile.source_files)
        estimated_llm_calls = max_files if will_use_llm else 0
        tools_planned.append("codesentinel-ai-auditor")
        tasks.append(
            PlannedAgentTask(
                agent="ai_auditor",
                wave=2,
                selected=True,
                reason=(
                    f"AI Code Quality Audit enabled ({'LLM + deterministic' if will_use_llm else 'deterministic-only; no LLM key'})."
                ),
                relevant_files_count=max_files if will_use_llm else profile.source_files,
                model_tier="reasoning" if will_use_llm else None,
                depends_on=["knowledge_graph", "bug_agent", "security_agent"],
            )
        )
    else:
        skip_reason = (
            "Skipped in quick mode to minimize LLM cost and latency."
            if config.enable_ai_auditing and mode == "quick"
            else "AI Code Quality Audit not enabled in current configuration."
        )
        tasks.append(
            PlannedAgentTask(
                agent="ai_auditor",
                wave=2,
                selected=False,
                reason=skip_reason,
            )
        )

    # Wave 3 — Independent Evidence Validator (always runs on aggregated findings)
    tasks.append(
        PlannedAgentTask(
            agent="evidence_validator",
            wave=3,
            selected=True,
            reason="Independently deduplicates, corroborates, suppresses weak false positives, and generates simple + technical explanations.",
            relevant_files_count=profile.source_files,
            depends_on=[t.agent for t in tasks if t.selected],
        )
    )

    selected_agents = [t.agent for t in tasks if t.selected]
    skipped_agents = [t.agent for t in tasks if not t.selected]

    waves_map: dict[int, list[str]] = {}
    for task in tasks:
        if task.selected:
            waves_map.setdefault(task.wave, []).append(task.agent)
    execution_waves = [waves_map[w] for w in sorted(waves_map)]

    # Deduplicate tools while preserving order.
    dedup_tools = list(dict.fromkeys(tools_planned))

    return AnalysisPlan(
        scan_mode=mode,
        selected_agents=selected_agents,
        skipped_agents=skipped_agents,
        execution_waves=execution_waves,
        tasks=tasks,
        tools_planned=dedup_tools,
        estimated_llm_calls=estimated_llm_calls,
        cache_enabled=config.use_cache,
        knowledge_graph=knowledge_graph.summarize() if knowledge_graph else None,
    )
