"""CLI entrypoint for running CodeSentinel AI benchmarks (Section 16).

Usage:
    backend\\.venv\\Scripts\\python.exe benchmark/evaluation.py --benchmark ecommerce_mini
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.evaluation.runner import run_benchmark  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CodeSentinel AI benchmark evaluation.")
    parser.add_argument("--benchmark", default="ecommerce_mini", help="Benchmark name under benchmark/expected_findings/")
    parser.add_argument("--validate-patches", action="store_true", help="Validate generated patches in sandbox.")
    args = parser.parse_args()

    report = run_benchmark(
        benchmark_name=args.benchmark,
        validate_patches=args.validate_patches,
        save_report=True,
    )
    print(f"Benchmark: {report.benchmark_name}")
    print(f"TP={report.true_positives} FP={report.false_positives} FN={report.false_negatives}")
    print(f"Precision={report.precision:.2%} Recall={report.recall:.2%} F1={report.f1_score:.2%}")
    print(f"Dead Code Precision={report.dead_code_precision:.2%}")
    print(f"Patches generated={report.patches_generated}/{report.patch_attempts}")
    print(f"Saved report: {report.report_path}")


if __name__ == "__main__":
    main()
