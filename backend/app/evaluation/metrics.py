"""Evaluation metrics computation (Precision, Recall, F1, FPR, FNR, Dead-Code Precision)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from app.schemas.evaluation import (
    BenchmarkEvaluationReport,
    CategoryMetric,
    ExpectedFindingSpec,
)
from app.schemas.finding import FindingSchema


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _finding_matches(finding: FindingSchema, spec: ExpectedFindingSpec) -> bool:
    if finding.file.replace("\\", "/") != spec.file.replace("\\", "/"):
        return False
    # Allow line range overlap expanded by line_tolerance.
    tol = max(spec.line_tolerance, 0)
    if finding.line_end < spec.line_start - tol or finding.line_start > spec.line_end + tol:
        return False
    if finding.category.value != spec.category.upper():
        return False
    if not spec.expected_keywords:
        return True
    haystack = f"{finding.title} {finding.description} {finding.evidence}".lower()
    return any(kw.lower() in haystack for kw in spec.expected_keywords)


def evaluate_findings(
    benchmark_name: str,
    reported: list[FindingSchema],
    expected: list[ExpectedFindingSpec],
    review_time_seconds: float = 0.0,
    estimated_cost_usd: float = 0.0,
) -> BenchmarkEvaluationReport:
    """Compute greedy 1-to-1 TP/FP/FN matching and per-category precision/recall/F1."""
    used_findings: set[int] = set()
    matched_ids: list[str] = []
    missed_ids: list[str] = []

    cat_tp: dict[str, int] = defaultdict(int)
    cat_fn: dict[str, int] = defaultdict(int)
    cat_fp: dict[str, int] = defaultdict(int)

    for spec in expected:
        match_idx: int | None = None
        for idx, finding in enumerate(reported):
            if idx in used_findings:
                continue
            if _finding_matches(finding, spec):
                match_idx = idx
                break
        if match_idx is not None:
            used_findings.add(match_idx)
            matched_ids.append(spec.id)
            cat_tp[spec.category.upper()] += 1
        else:
            missed_ids.append(spec.id)
            cat_fn[spec.category.upper()] += 1

    # Track unmatched reported findings as false positives (skip INFO-level hints? No — count honestly!).
    unmatched_labels: list[str] = []
    for idx, finding in enumerate(reported):
        if idx in used_findings:
            continue
        cat_fp[finding.category.value] += 1
        unmatched_labels.append(
            f"{finding.file}:{finding.line_start} [{finding.category.value}/{finding.severity.value}] {finding.title}"
        )

    tp = len(matched_ids)
    fn = len(missed_ids)
    fp = len(unmatched_labels)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, tp + fp)
    fnr = _safe_div(fn, tp + fn)

    dc_tp = cat_tp.get("DEAD_CODE", 0)
    dc_fp = cat_fp.get("DEAD_CODE", 0)
    dead_code_precision = _safe_div(dc_tp, dc_tp + dc_fp)

    all_cats = sorted(set(cat_tp) | set(cat_fp) | set(cat_fn))
    per_category: list[CategoryMetric] = []
    for cat in all_cats:
        c_tp = cat_tp[cat]
        c_fp = cat_fp[cat]
        c_fn = cat_fn[cat]
        c_p = _safe_div(c_tp, c_tp + c_fp)
        c_r = _safe_div(c_tp, c_tp + c_fn)
        c_f1 = _safe_div(2 * c_p * c_r, c_p + c_r)
        per_category.append(
            CategoryMetric(category=cat, tp=c_tp, fp=c_fp, fn=c_fn, precision=c_p, recall=c_r, f1=c_f1)
        )

    return BenchmarkEvaluationReport(
        benchmark_name=benchmark_name,
        timestamp=datetime.now(timezone.utc),
        total_ground_truth=len(expected),
        total_reported_findings=len(reported),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        dead_code_precision=dead_code_precision,
        average_review_time_seconds=round(review_time_seconds, 3),
        estimated_cost_usd=round(estimated_cost_usd, 6),
        matched_ids=matched_ids,
        missed_ids=missed_ids,
        per_category=per_category,
        unmatched_findings=unmatched_labels[:30],
    )
