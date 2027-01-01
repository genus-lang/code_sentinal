"""Central Analysis Orchestrator — Resilient Hybrid Multi-Agent Pipeline (Phase 12).

Lifecycle:
  Repository Intake -> Repository Profiler -> Shared Knowledge Graph (with inheritance,
  framework hooks, dynamic imports & completeness metadata)
  -> Analysis Planner (selects only relevant agents, tools & waves)
  -> Wave 1 (parallel deterministic with failure isolation: Bug Agent, Security Agent)
  -> Wave 2 (cross-referenced with failure isolation: Dead Code Agent, AI Code Quality Auditor)
  -> Wave 3 (independent Evidence Validator: separate confidence / corroboration / verification,
             explicit validation decisions, dual explanations)
  -> Risk Scoring & Metrics -> Persist to Database (COMPLETED or PARTIAL if any agent failed)
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session

from app.agents.ai_auditor_agent import AICodeQualityAuditor
from app.agents.analysis_planner import build_analysis_plan
from app.agents.bug_agent import BugDetectionAgent
from app.agents.dead_code_agent import DeadCodeAgent
from app.agents.evidence_validator import (
    SEVERITY_RANK,
    EvidenceValidator,
    dedup_key,
    find_existing_dedup_key,
)
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.agents.security_agent import SecurityReviewAgent, build_security_summary
from app.core.llm_runtime import get_effective_llm_settings
from app.models.entities import AnalysisJob, Finding, Repository, RepositoryMetrics
from app.schemas.analysis import (
    AgentExecutionRecord,
    AIAuditSummary,
    AnalysisConfig,
    AnalysisPlan,
    DeadCodeSummary,
    RepositoryProfile,
    SecuritySummary,
    ToolExecutionStatus,
)
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity, RemovalSafety
from app.schemas.repository import CONTEXT_MAP_VERSION, RepositoryContextMap
from app.services.analysis_cache import AnalysisCache, compute_dependency_fingerprint
from app.services.knowledge_graph import SharedKnowledgeGraph
from app.services.repository_profiler import profile_repository

SCORE_PENALTY: dict[FindingSeverity, float] = {
    FindingSeverity.CRITICAL: 15.0,
    FindingSeverity.HIGH: 7.0,
    FindingSeverity.MEDIUM: 3.0,
    FindingSeverity.LOW: 1.0,
    FindingSeverity.INFO: 0.25,
}


class AnalysisOrchestrator:
    """Coordinates Profiler, Knowledge Graph, Planner, specialized agents, and Evidence Validator."""

    def __init__(
        self,
        ai_auditor: AICodeQualityAuditor | None = None,
        dead_code_agent: DeadCodeAgent | None = None,
        security_agent: SecurityReviewAgent | None = None,
        evidence_validator: EvidenceValidator | None = None,
    ) -> None:
        self.repo_agent = RepositoryUnderstandingAgent()
        self.bug_agent = BugDetectionAgent()
        self.ai_auditor = ai_auditor or AICodeQualityAuditor()
        self.dead_code_agent = dead_code_agent or DeadCodeAgent()
        self.security_agent = security_agent or SecurityReviewAgent()
        self.evidence_validator = evidence_validator or EvidenceValidator()

    @staticmethod
    def _has_stale_context(context_map: RepositoryContextMap) -> bool:
        if context_map.context_version < CONTEXT_MAP_VERSION:
            return True
        for manifest in context_map.manifests:
            all_deps = (
                manifest.dependencies
                + manifest.dev_dependencies
                + manifest.peer_dependencies
                + manifest.optional_dependencies
            )
            if any("\x00" in dep or not dep.strip() for dep in all_deps):
                return True
        return False

    def _load_context(
        self,
        repository: Repository,
        force_rebuild: bool = False,
    ) -> tuple[Path, RepositoryContextMap, bool]:
        repo_root = Path(repository.local_path).resolve()
        if not repo_root.exists():
            raise FileNotFoundError(f"Repository working copy not found at {repo_root}")
        if repository.context_map and not force_rebuild:
            cached = RepositoryContextMap.model_validate(repository.context_map)
            if not self._has_stale_context(cached):
                return repo_root, cached, False
        context_map = self.repo_agent.analyze(repo_root, repository.repository_name)
        return repo_root, context_map, True

    def preview_plan(
        self,
        repository: Repository,
        config: AnalysisConfig | None = None,
    ) -> tuple[RepositoryProfile, AnalysisPlan]:
        """Dry-run Repository Profiler + Shared Knowledge Graph + Analysis Planner."""
        cfg = config or AnalysisConfig()
        repo_root, context_map, _ = self._load_context(repository)
        profile, file_hashes = profile_repository(repo_root, context_map)
        kg = SharedKnowledgeGraph(context_map, file_hashes=file_hashes, repo_root=repo_root)
        plan = build_analysis_plan(
            profile=profile,
            config=cfg,
            knowledge_graph=kg,
            llm_configured=get_effective_llm_settings().llm_enabled,
        )
        return profile, plan

    def run_analysis(
        self,
        db: Session,
        repository: Repository,
        config: AnalysisConfig | None = None,
        commit_sha: str | None = None,
    ) -> tuple[
        AnalysisJob,
        list[ToolExecutionStatus],
        AIAuditSummary | None,
        DeadCodeSummary | None,
        SecuritySummary | None,
    ]:
        t_start = time.monotonic()
        cfg = config or AnalysisConfig()
        job = AnalysisJob(
            repository_id=repository.id,
            status="RUNNING",
            scan_mode=cfg.scan_mode,
            commit_sha=commit_sha,
            started_at=datetime.now(UTC),
        )
        db.add(job)
        db.commit()
        db.refresh(job)

        try:
            repo_root, context_map, context_created = self._load_context(
                repository,
                force_rebuild=not cfg.use_cache,
            )
            if context_created:
                repository.context_map = context_map.model_dump()
                repository.language = context_map.primary_language
                repository.languages = list(context_map.languages.keys())
                repository.frameworks = context_map.frameworks
                repository.total_files = context_map.total_files

            # Stage 1: Profile repository & build shared Knowledge Graph once.
            profile, file_hashes = profile_repository(repo_root, context_map)
            kg = SharedKnowledgeGraph(context_map, file_hashes=file_hashes, repo_root=repo_root)

            # Stage 2: Build explicit Analysis Plan selecting only required agents/tools.
            plan = build_analysis_plan(
                profile=profile,
                config=cfg,
                knowledge_graph=kg,
                llm_configured=get_effective_llm_settings().llm_enabled,
            )
            selected = set(plan.selected_agents)
            agent_records: list[AgentExecutionRecord] = [
                AgentExecutionRecord(
                    agent=task.agent,
                    wave=task.wave,
                    status="SKIPPED",
                    reason=task.reason,
                )
                for task in plan.tasks
                if not task.selected
            ]

            dep_fp = compute_dependency_fingerprint(file_hashes)
            cache = AnalysisCache(repository.id, config_fingerprint=dep_fp) if cfg.use_cache else None
            total_cache_hits = 0

            raw_findings: list[FindingSchema] = []
            tools: list[ToolExecutionStatus] = []
            ai_summary: AIAuditSummary | None = None
            dead_code_summary: DeadCodeSummary | None = None
            security_summary: SecuritySummary | None = None
            any_agent_failed = False

            def _cache_agent_findings(agent_name: str, agent_findings: list[FindingSchema]) -> None:
                if cache is None or not file_hashes:
                    return
                by_file: dict[str, list[FindingSchema]] = defaultdict(list)
                for f in agent_findings:
                    by_file[f.file].append(f)
                for f_path, digest in file_hashes.items():
                    cache.set_file_findings(agent_name, f_path, digest, by_file.get(f_path, []))

            def _run_bug_task() -> tuple[list[FindingSchema], list[ToolExecutionStatus], AgentExecutionRecord]:
                a_start = time.monotonic()
                agent_key = f"bug_agent:lint={int(cfg.enable_static_analysis)}"
                if cache is not None and file_hashes:
                    cached, _, hits = cache.get_partitioned_context(agent_key, file_hashes)
                    if hits == len(file_hashes):
                        dur = round((time.monotonic() - a_start) * 1000, 2)
                        return (
                            cached,
                            [
                                ToolExecutionStatus(
                                    tool="codesentinel-cache-bugs",
                                    available=True,
                                    ran=True,
                                    version="cache-v2",
                                    findings_count=len(cached),
                                )
                            ],
                            AgentExecutionRecord(
                                agent="bug_agent",
                                wave=1,
                                status="CACHED",
                                duration_ms=dur,
                                findings_count=len(cached),
                                cache_hits=hits,
                                reason="All files & dependency lockfiles matched SHA-256 cache.",
                            ),
                        )
                    # Invalidate reverse dependents of changed files scoped to this agent only.
                    changed = cache.detect_changed_files(agent_key, file_hashes)
                    if changed:
                        cache.invalidate_files(kg.get_transitive_dependents(changed), agent_name=agent_key)
                found, t_list = self.bug_agent.analyze(
                    repo_root=repo_root,
                    context_map=context_map,
                    run_linters=cfg.enable_static_analysis,
                )
                _cache_agent_findings(agent_key, found)
                dur = round((time.monotonic() - a_start) * 1000, 2)
                return (
                    found,
                    t_list,
                    AgentExecutionRecord(
                        agent="bug_agent",
                        wave=1,
                        status="COMPLETED",
                        duration_ms=dur,
                        findings_count=len(found),
                    ),
                )

            def _run_security_task() -> tuple[list[FindingSchema], list[ToolExecutionStatus], AgentExecutionRecord]:
                a_start = time.monotonic()
                run_dep = cfg.run_dependency_audits and cfg.scan_mode in {"deep", "enterprise"}
                agent_key = f"security_agent:ext={int(cfg.enable_static_analysis)}:dep={int(run_dep)}"
                if cache is not None and file_hashes:
                    cached, _, hits = cache.get_partitioned_context(agent_key, file_hashes)
                    if hits == len(file_hashes):
                        dur = round((time.monotonic() - a_start) * 1000, 2)
                        return (
                            cached,
                            [
                                ToolExecutionStatus(
                                    tool="codesentinel-cache-security",
                                    available=True,
                                    ran=True,
                                    version="cache-v2",
                                    findings_count=len(cached),
                                )
                            ],
                            AgentExecutionRecord(
                                agent="security_agent",
                                wave=1,
                                status="CACHED",
                                duration_ms=dur,
                                findings_count=len(cached),
                                cache_hits=hits,
                                reason="All files & dependency lockfiles matched SHA-256 cache.",
                            ),
                        )
                    changed = cache.detect_changed_files(agent_key, file_hashes)
                    if changed:
                        cache.invalidate_files(kg.get_transitive_dependents(changed), agent_name=agent_key)
                found, t_list, _ = self.security_agent.analyze(
                    repo_root=repo_root,
                    context_map=context_map,
                    run_external_tools=cfg.enable_static_analysis,
                    run_dependency_audits=run_dep,
                )
                _cache_agent_findings(agent_key, found)
                dur = round((time.monotonic() - a_start) * 1000, 2)
                return (
                    found,
                    t_list,
                    AgentExecutionRecord(
                        agent="security_agent",
                        wave=1,
                        status="COMPLETED",
                        duration_ms=dur,
                        findings_count=len(found),
                    ),
                )

            # Wave 1: Parallel deterministic execution with per-agent failure isolation.
            wave1_tasks = []
            if "bug_agent" in selected:
                wave1_tasks.append(("bug_agent", _run_bug_task))
            if "security_agent" in selected:
                wave1_tasks.append(("security_agent", _run_security_task))

            if len(wave1_tasks) > 1:
                with ThreadPoolExecutor(max_workers=len(wave1_tasks)) as pool:
                    futures = [(name, pool.submit(fn)) for name, fn in wave1_tasks]
                    for name, fut in futures:
                        try:
                            found, t_list, rec = fut.result()
                            raw_findings.extend(found)
                            tools.extend(t_list)
                            total_cache_hits += rec.cache_hits
                            agent_records.append(rec)
                        except Exception as exc:
                            any_agent_failed = True
                            agent_records.append(
                                AgentExecutionRecord(
                                    agent=name,
                                    wave=1,
                                    status="FAILED",
                                    error=str(exc)[:300],
                                )
                            )
            else:
                for name, fn in wave1_tasks:
                    try:
                        found, t_list, rec = fn()
                        raw_findings.extend(found)
                        tools.extend(t_list)
                        total_cache_hits += rec.cache_hits
                        agent_records.append(rec)
                    except Exception as exc:
                        any_agent_failed = True
                        agent_records.append(
                            AgentExecutionRecord(
                                agent=name,
                                wave=1,
                                status="FAILED",
                                error=str(exc)[:300],
                            )
                        )

            # Wave 2: Cross-referenced agents with isolated failure handling.
            if "dead_code_agent" in selected:
                dc_start = time.monotonic()
                try:
                    dc_findings, dc_tools, dead_code_summary = self.dead_code_agent.analyze(
                        repo_root=repo_root,
                        context_map=context_map,
                        run_vulture_tool=cfg.enable_static_analysis,
                    )
                    if dead_code_summary.dynamic_behavior_detected or kg.dynamic_import_files or any(
                        re.search(r"\b(?:eval|exec|importlib|__import__|getattr|setattr)\b", f.title.lower())
                        for f in raw_findings
                    ):
                        for item in dc_findings:
                            t_l = item.title.lower()
                            if (
                                item.removal_safety == RemovalSafety.SAFE_TO_REMOVE
                                and ("function" in t_l or "class" in t_l)
                            ):
                                item.removal_safety = RemovalSafety.POTENTIALLY_UNUSED
                                item.auto_fix_available = False
                        dead_code_summary.safe_to_remove = sum(
                            1 for f in dc_findings if f.removal_safety == RemovalSafety.SAFE_TO_REMOVE
                        )
                        dead_code_summary.potentially_unused = sum(
                            1 for f in dc_findings if f.removal_safety == RemovalSafety.POTENTIALLY_UNUSED
                        )
                    raw_findings.extend(dc_findings)
                    tools.extend(dc_tools)
                    agent_records.append(
                        AgentExecutionRecord(
                            agent="dead_code_agent",
                            wave=2,
                            status="COMPLETED",
                            duration_ms=round((time.monotonic() - dc_start) * 1000, 2),
                            findings_count=len(dc_findings),
                        )
                    )
                except Exception as exc:
                    any_agent_failed = True
                    agent_records.append(
                        AgentExecutionRecord(
                            agent="dead_code_agent",
                            wave=2,
                            status="FAILED",
                            duration_ms=round((time.monotonic() - dc_start) * 1000, 2),
                            error=str(exc)[:300],
                        )
                    )

            if "ai_auditor" in selected:
                ai_start = time.monotonic()
                try:
                    ai_findings, ai_tools, ai_summary = self.ai_auditor.analyze(
                        repo_root=repo_root,
                        context_map=context_map,
                        existing_findings=raw_findings,
                        use_llm=cfg.use_llm,
                        max_llm_files=cfg.max_llm_files,
                    )
                    raw_findings.extend(ai_findings)
                    tools.extend(ai_tools)
                    agent_records.append(
                        AgentExecutionRecord(
                            agent="ai_auditor",
                            wave=2,
                            status="COMPLETED",
                            duration_ms=round((time.monotonic() - ai_start) * 1000, 2),
                            findings_count=len(ai_findings),
                        )
                    )
                except Exception as exc:
                    any_agent_failed = True
                    agent_records.append(
                        AgentExecutionRecord(
                            agent="ai_auditor",
                            wave=2,
                            status="FAILED",
                            duration_ms=round((time.monotonic() - ai_start) * 1000, 2),
                            error=str(exc)[:300],
                        )
                    )

            if cache is not None:
                cache.save()

            # Wave 3: Independent Evidence Validator.
            ev_start = time.monotonic()
            validated, evidence_summary = self.evidence_validator.validate(
                raw_findings=raw_findings,
                knowledge_graph=kg,
                cache_hits=total_cache_hits,
            )
            agent_records.append(
                AgentExecutionRecord(
                    agent="evidence_validator",
                    wave=3,
                    status="COMPLETED",
                    duration_ms=round((time.monotonic() - ev_start) * 1000, 2),
                    findings_count=len(validated),
                )
            )

            # Sync dead_code_summary after Evidence Validator protection.
            if dead_code_summary is not None:
                dc_only = [f for f in validated if f.category == FindingCategory.DEAD_CODE]
                dead_code_summary.total_candidates = len(dc_only)
                dead_code_summary.safe_to_remove = sum(
                    1 for f in dc_only if f.removal_safety == RemovalSafety.SAFE_TO_REMOVE
                )
                dead_code_summary.potentially_unused = sum(
                    1 for f in dc_only if f.removal_safety == RemovalSafety.POTENTIALLY_UNUSED
                )
                dead_code_summary.unsafe_to_remove_protected = sum(
                    1
                    for f in dc_only
                    if f.removal_safety
                    in {RemovalSafety.UNSAFE_TO_REMOVE, RemovalSafety.EXTERNALLY_REFERENCED}
                )

            score = compute_overall_score(validated)
            if "security_agent" in selected:
                security_summary = build_security_summary(validated)

            for item in validated:
                db.add(
                    Finding(
                        analysis_id=job.id,
                        file_path=item.file,
                        line_start=item.line_start,
                        line_end=item.line_end,
                        category=item.category.value,
                        severity=item.severity.value,
                        confidence=item.confidence,
                        title=item.title[:255],
                        description=item.description,
                        impact=item.impact or None,
                        evidence=item.evidence or None,
                        recommended_fix=item.recommendation or None,
                        auto_fix_available=item.auto_fix_available,
                        validation_status=item.validation_status.value,
                        removal_safety=item.removal_safety.value if item.removal_safety else None,
                        detection_sources=list(item.detection_sources),
                        corroboration_count=item.corroboration_count,
                        verification_tier=item.verification_tier.value,
                        validation_decision=item.validation_decision or None,
                        simple_explanation=item.simple_explanation or None,
                        technical_explanation=item.technical_explanation or None,
                        status="OPEN",
                    )
                )

            unused_imports = sum(
                1
                for f in validated
                if f.category == FindingCategory.DEAD_CODE
                and ("F401" in f.title or "unused import" in f.title.lower())
            )
            dead_code_candidates = sum(1 for f in validated if f.category == FindingCategory.DEAD_CODE)
            security_issues = sum(1 for f in validated if f.category == FindingCategory.SECURITY)
            critical_bugs = sum(
                1
                for f in validated
                if f.severity == FindingSeverity.CRITICAL
                and f.category in {FindingCategory.BUG, FindingCategory.SYNTAX}
            )

            db.add(
                RepositoryMetrics(
                    analysis_id=job.id,
                    total_files=context_map.total_files,
                    total_findings=len(validated),
                    critical_bugs=critical_bugs,
                    security_issues=security_issues,
                    unused_imports=unused_imports,
                    dead_code_candidates=dead_code_candidates,
                )
            )

            job.status = "PARTIAL" if any_agent_failed else "COMPLETED"
            job.overall_score = score
            job.tool_statuses = [t.model_dump() for t in tools]
            job.ai_audit_summary = ai_summary.model_dump() if ai_summary else None
            job.dead_code_summary = dead_code_summary.model_dump() if dead_code_summary else None
            job.security_summary = security_summary.model_dump() if security_summary else None
            job.repository_profile = profile.model_dump()
            job.analysis_plan = plan.model_dump()
            job.evidence_summary = evidence_summary.model_dump()
            job.agent_executions = [r.model_dump() for r in agent_records]
            job.duration_ms = round((time.monotonic() - t_start) * 1000, 2)
            job.completed_at = datetime.now(UTC)
            db.commit()
            db.refresh(job)
            return job, tools, ai_summary, dead_code_summary, security_summary
        except Exception as exc:
            job.status = "FAILED"
            job.error_message = str(exc)[:500]
            job.duration_ms = round((time.monotonic() - t_start) * 1000, 2)
            job.completed_at = datetime.now(UTC)
            db.commit()
            db.refresh(job)
            raise


def deduplicate_and_rank(findings: list[FindingSchema]) -> list[FindingSchema]:
    """Backwards-compatible helper delegating deduplication & ranking to shared key logic."""
    unique: dict[tuple[str, int, str], FindingSchema] = {}
    for f in findings:
        key = dedup_key(f)
        existing_key = find_existing_dedup_key(unique, key)
        if existing_key is None:
            unique[key] = f
            continue
        existing = unique[existing_key]
        if (SEVERITY_RANK[f.severity], -f.confidence) < (
            SEVERITY_RANK[existing.severity],
            -existing.confidence,
        ):
            unique[existing_key] = f

    return sorted(
        unique.values(),
        key=lambda f: (SEVERITY_RANK[f.severity], -f.confidence, f.file, f.line_start, f.title),
    )


def compute_overall_score(findings: list[FindingSchema]) -> float:
    """Deterministic health score out of 100 based on finding severity weights."""
    penalty = sum(SCORE_PENALTY.get(f.severity, 1.0) for f in findings)
    return round(max(0.0, min(100.0, 100.0 - penalty)), 2)


def summarize_findings(findings: list[Finding]) -> tuple[dict[str, int], dict[str, int]]:
    sev_counts = Counter(f.severity for f in findings)
    cat_counts = Counter(f.category for f in findings)
    return dict(sev_counts), dict(cat_counts)
