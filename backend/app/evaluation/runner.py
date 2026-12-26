"""End-to-end benchmark runner executing the full CodeSentinel AI pipeline against ground truth."""

from __future__ import annotations

import json
import time
from pathlib import Path

from app.agents.ai_auditor_agent import AICodeQualityAuditor
from app.agents.bug_agent import BugDetectionAgent
from app.agents.dead_code_agent import DeadCodeAgent
from app.agents.orchestrator import deduplicate_and_rank
from app.agents.refactoring_agent import PatchGenerationError, RefactoringAgent
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.agents.security_agent import SecurityReviewAgent
from app.agents.validation_agent import ValidationAgent
from app.core.config import Settings, get_settings
from app.evaluation.metrics import evaluate_findings
from app.models.entities import Finding, Patch
from app.schemas.evaluation import (
    BenchmarkEvaluationReport,
    BenchmarkInfo,
    BenchmarkManifest,
)
from app.schemas.finding import FindingSchema, FindingSeverity, RemovalSafety, ValidationStatus

PROJECT_ROOT = Path(__file__).resolve().parents[3]
EXPECTED_DIR = PROJECT_ROOT / "benchmark" / "expected_findings"
REPORTS_DIR = PROJECT_ROOT / "benchmark" / "reports"


def list_benchmarks() -> list[BenchmarkInfo]:
    if not EXPECTED_DIR.is_dir():
        return []
    items: list[BenchmarkInfo] = []
    for manifest_file in sorted(EXPECTED_DIR.glob("*.json")):
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest = BenchmarkManifest.model_validate(data)
            items.append(
                BenchmarkInfo(
                    name=manifest.benchmark_name,
                    description=manifest.description,
                    repository_path=manifest.repository_path,
                    expected_count=len(manifest.expected_findings),
                )
            )
        except (OSError, ValueError):
            continue
    return items


def load_benchmark(benchmark_name: str) -> BenchmarkManifest:
    safe_name = Path(benchmark_name).name
    manifest_path = (EXPECTED_DIR / f"{safe_name}.json").resolve()
    if not manifest_path.is_file() or not manifest_path.is_relative_to(EXPECTED_DIR.resolve()):
        raise FileNotFoundError(f"Benchmark '{benchmark_name}' not found in {EXPECTED_DIR}.")
    return BenchmarkManifest.model_validate(json.loads(manifest_path.read_text(encoding="utf-8")))


def run_benchmark(
    benchmark_name: str = "ecommerce_mini",
    validate_patches: bool = False,
    save_report: bool = True,
    settings: Settings | None = None,
) -> BenchmarkEvaluationReport:
    cfg = settings or get_settings()
    manifest = load_benchmark(benchmark_name)
    repo_root = (PROJECT_ROOT / manifest.repository_path).resolve()
    if not repo_root.is_dir():
        raise FileNotFoundError(f"Benchmark repository not found at {repo_root}")

    t0 = time.monotonic()
    ctx = RepositoryUnderstandingAgent(cfg).analyze(repo_root, manifest.benchmark_name)
    raw: list[FindingSchema] = []

    bug_findings, _ = BugDetectionAgent().analyze(repo_root, ctx, run_linters=True)
    raw.extend(bug_findings)

    sec_findings, _, _ = SecurityReviewAgent().analyze(repo_root, ctx, run_external_tools=True)
    raw.extend(sec_findings)

    dc_findings, _, dc_summary = DeadCodeAgent().analyze(repo_root, ctx, run_vulture_tool=True)
    if dc_summary.dynamic_behavior_detected:
        for item in dc_findings:
            if item.removal_safety == RemovalSafety.SAFE_TO_REMOVE and (
                "function" in item.title.lower() or "class" in item.title.lower()
            ):
                item.removal_safety = RemovalSafety.POTENTIALLY_UNUSED
                item.auto_fix_available = False
    raw.extend(dc_findings)

    ai_findings, _, ai_summary = AICodeQualityAuditor(cfg).analyze(repo_root, ctx, existing_findings=raw, use_llm=False)
    # Only include deterministic AI-quality findings if not already duplicated.
    raw.extend(ai_findings)

    deduped = deduplicate_and_rank(raw)
    elapsed = time.monotonic() - t0

    report = evaluate_findings(
        benchmark_name=manifest.benchmark_name,
        reported=deduped,
        expected=manifest.expected_findings,
        review_time_seconds=elapsed,
        estimated_cost_usd=ai_summary.estimated_cost_usd,
    )

    # Measure Patch Success Rate, Test Pass Rate & Regression Rate on deterministic candidates.
    ref_agent = RefactoringAgent(cfg)
    val_agent = ValidationAgent(cfg)
    patch_attempts = 0
    patches_generated = 0
    patches_validated = 0
    patches_passed = 0
    regressions = 0

    for idx, f in enumerate(deduped):
        if f.severity == FindingSeverity.INFO:
            continue
        ent = Finding(
            id=f"bench-f-{idx}",
            analysis_id="bench",
            file_path=f.file,
            line_start=f.line_start,
            line_end=f.line_end,
            category=f.category.value,
            severity=f.severity.value,
            confidence=f.confidence,
            title=f.title,
            description=f.description,
        )
        patch_attempts += 1
        try:
            cand = ref_agent.generate_patch(repo_root, ent, use_llm=False)
            patches_generated += 1
        except PatchGenerationError:
            continue

        if validate_patches:
            p_ent = Patch(
                id=f"bench-p-{idx}",
                finding_id=ent.id,
                original_code=cand.original_code,
                modified_code=cand.modified_code,
                diff=cand.diff,
            )
            outcome = val_agent.validate(repo_root, p_ent, ent)
            patches_validated += 1
            if outcome.validation_status == ValidationStatus.PASSED:
                patches_passed += 1
            if outcome.regressions_detected > 0:
                regressions += 1

    report.patch_attempts = patch_attempts
    report.patches_generated = patches_generated
    report.patches_validated = patches_validated
    report.patches_passed = patches_passed
    if patches_validated > 0:
        report.patch_success_rate = round(patches_passed / patches_validated, 4)
        report.test_pass_rate = round(patches_passed / patches_validated, 4)
        report.regression_rate = round(regressions / patches_validated, 4)
    elif patches_generated > 0:
        report.patch_success_rate = round(patches_generated / patch_attempts, 4)

    if save_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        json_path = REPORTS_DIR / "latest_report.json"
        md_path = REPORTS_DIR / "latest_report.md"
        report.report_path = str(json_path.relative_to(PROJECT_ROOT).as_posix())
        json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        md_path.write_text(_render_markdown_report(report), encoding="utf-8")

    return report


def _render_markdown_report(report: BenchmarkEvaluationReport) -> str:
    lines = [
        f"# CodeSentinel AI Benchmark Report: `{report.benchmark_name}`",
        "",
        f"- **Timestamp**: `{report.timestamp.isoformat()}`",
        f"- **Ground Truth Issues**: {report.total_ground_truth}",
        f"- **Total Reported Findings**: {report.total_reported_findings}",
        f"- **Review Time**: {report.average_review_time_seconds:.3f}s",
        f"- **Estimated LLM Cost**: ${report.estimated_cost_usd:.6f}",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (TP) | {report.true_positives} |",
        f"| False Positives (FP) | {report.false_positives} |",
        f"| False Negatives (FN) | {report.false_negatives} |",
        f"| Precision | {report.precision:.2%} |",
        f"| Recall | {report.recall:.2%} |",
        f"| F1 Score | {report.f1_score:.2%} |",
        f"| False Positive Rate (Report FDR) | {report.false_positive_rate:.2%} |",
        f"| False Negative Rate | {report.false_negative_rate:.2%} |",
        f"| Dead Code Precision | {report.dead_code_precision:.2%} |",
        f"| Patches Generated | {report.patches_generated} / {report.patch_attempts} |",
        f"| Patch Success Rate | {report.patch_success_rate:.2%} |",
        f"| Regression Rate | {report.regression_rate:.2%} |",
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    lines.extend(
        f"| {c.category} | {c.tp} | {c.fp} | {c.fn} | {c.precision:.2%} | {c.recall:.2%} | {c.f1:.2%} |"
        for c in report.per_category
    )
    if report.missed_ids:
        lines.extend(["", f"**Missed IDs**: {', '.join(report.missed_ids)}"])
    if report.unmatched_findings:
        lines.extend(["", "## Unmatched Findings (Counted as FP)", ""])
        lines.extend(f"- {lbl}" for lbl in report.unmatched_findings)
    return "\n".join(lines) + "\n"
