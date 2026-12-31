# CodeSentinel AI Benchmark Report: `ecommerce_mini`

- **Timestamp**: `2026-12-31T17:57:44.159229+00:00`
- **Ground Truth Issues**: 10
- **Total Reported Findings**: 12
- **Review Time**: 3.906s
- **Estimated LLM Cost**: $0.000000

## Headline Metrics

| Metric | Value |
|---|---|
| True Positives (TP) | 10 |
| False Positives (FP) | 2 |
| False Negatives (FN) | 0 |
| Precision | 83.33% |
| Recall | 100.00% |
| F1 Score | 90.91% |
| False Positive Rate (Report FDR) | 16.67% |
| False Negative Rate | 0.00% |
| Dead Code Precision | 100.00% |
| Patches Generated | 4 / 12 |
| Patch Success Rate | 33.33% |
| Regression Rate | 0.00% |

## Per-Category Breakdown

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| BUG | 4 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| DEAD_CODE | 2 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| OPTIMIZATION | 2 | 1 | 0 | 66.67% | 100.00% | 80.00% |
| SECURITY | 2 | 1 | 0 | 66.67% | 100.00% | 80.00% |

## Unmatched Findings (Counted as FP)

- app.py:35 [SECURITY/HIGH] [S110] `try`-`except`-`pass` detected, consider logging the exception
- app.py:28 [OPTIMIZATION/MEDIUM] [PERF401] Use `list.extend` to create a transformed list
