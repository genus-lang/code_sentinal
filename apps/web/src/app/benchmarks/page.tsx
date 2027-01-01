"use client";

import * as React from "react";
import { motion } from "framer-motion";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BarChart3, FlaskConical, Play } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { BenchmarkEvaluationReport, BenchmarkInfo, MutationTestReport, Repository } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { MetricCard } from "@/components/dashboard/MetricCard";
import { useApp } from "@/components/layout/AppProvider";
import { formatPercent } from "@/lib/utils";

export default function BenchmarksPage() {
  const { toast } = useApp();

  const [benchmarks, setBenchmarks] = React.useState<BenchmarkInfo[]>([]);
  const [report, setReport] = React.useState<BenchmarkEvaluationReport | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [running, setRunning] = React.useState(false);

  // Mutation testing state
  const [repos, setRepos] = React.useState<Repository[]>([]);
  const [mutRepoId, setMutRepoId] = React.useState("");
  const [mutating, setMutating] = React.useState(false);
  const [mutReport, setMutReport] = React.useState<MutationTestReport | null>(null);

  React.useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const [bList, repoList] = await Promise.all([
          api.listBenchmarks(),
          api.listRepositories(),
        ]);
        if (!mounted) return;
        setBenchmarks(bList);
        setRepos(repoList);
        if (repoList.length > 0) setMutRepoId(repoList[0].id);

        try {
          const latest = await api.getLatestBenchmarkReport();
          if (mounted) setReport(latest);
        } catch (repErr) {
          if (mounted && repErr instanceof ApiError && repErr.status !== 404) {
            toast({
              tone: "error",
              title: "Could not load saved benchmark report",
              description: repErr.message,
            });
          }
        }
      } catch (err) {
        if (mounted) {
          toast({
            tone: "error",
            title: "Could not load benchmarks",
            description: err instanceof ApiError ? err.message : "Backend API is unreachable.",
          });
        }
      } finally {
        if (mounted) setLoading(false);
      }
    })();
    return () => {
      mounted = false;
    };
  }, [toast]);

  const handleRunBenchmark = async (name?: string) => {
    const targetName = name ?? report?.benchmark_name ?? benchmarks[0]?.name;
    if (!targetName) {
      toast({
        tone: "error",
        title: "No benchmarks available",
        description: "The backend did not return any registered benchmark suites.",
      });
      return;
    }
    setRunning(true);
    try {
      const next = await api.runBenchmark(targetName, false);
      setReport(next);
      toast({
        tone: "success",
        title: `Benchmark '${targetName}' complete`,
        description: `Recall ${formatPercent(next.recall)} · Precision ${formatPercent(next.precision)} · F1 ${formatPercent(next.f1_score)}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Benchmark failed",
        description: err instanceof ApiError ? err.message : "Could not run benchmark.",
      });
    } finally {
      setRunning(false);
    }
  };

  const handleRunMutation = async () => {
    if (!mutRepoId) return;
    setMutating(true);
    try {
      const res = await api.runMutationTest(mutRepoId, 12);
      setMutReport(res);
      toast({
        tone: "info",
        title: "Mutation testing finished",
        description: `Mode: ${res.sandbox_mode} · Score: ${formatPercent(res.mutation_score)}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Mutation test failed",
        description: err instanceof ApiError ? err.message : "Error executing mutation tests.",
      });
    } finally {
      setMutating(false);
    }
  };

  const categoryChartData =
    report?.per_category.map((c) => ({
      category: c.category,
      Precision: Math.round(c.precision * 100),
      Recall: Math.round(c.recall * 100),
      F1: Math.round(c.f1 * 100),
    })) ?? [];

  const outcomeData = report
    ? [
        { name: "True Positives", count: report.true_positives },
        { name: "False Positives", count: report.false_positives },
        { name: "False Negatives", count: report.false_negatives },
      ]
    : [];

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
            Benchmark Performance
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Measure the actual precision, recall, F1, and reliability of CodeSentinel against seeded ground truth.
          </p>
        </div>
        <Button
          loading={running}
          disabled={benchmarks.length === 0}
          onClick={() => void handleRunBenchmark()}
        >
          <Play className="h-3.5 w-3.5" />
          Run Benchmark
        </Button>
      </div>

      {loading ? (
        <Skeleton className="h-[360px] w-full" />
      ) : !report ? (
        <EmptyState
          icon={BarChart3}
          title="No benchmark report recorded yet"
          description={
            benchmarks.length > 0
              ? `Execute '${benchmarks[0].name}' (${benchmarks[0].expected_count} expected findings) to compute live Precision, Recall, F1, and False Positive metrics.`
              : "No benchmark suites are registered on the backend."
          }
          action={
            benchmarks.length > 0 ? (
              <Button loading={running} onClick={() => void handleRunBenchmark(benchmarks[0].name)}>
                <Play className="h-3.5 w-3.5" />
                Run Benchmark Now
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          {/* KPI Strip */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <MetricCard label="Precision" value={formatPercent(report.precision)} sublabel={`TP=${report.true_positives} FP=${report.false_positives}`} icon={BarChart3} />
            <MetricCard label="Recall" value={formatPercent(report.recall)} sublabel={`FN=${report.false_negatives}`} icon={BarChart3} tone="success" />
            <MetricCard label="F1 Score" value={formatPercent(report.f1_score)} sublabel="Harmonic mean" icon={BarChart3} tone="brand" />
            <MetricCard label="False Positive Rate" value={formatPercent(report.false_positive_rate)} sublabel="Report FDR" icon={BarChart3} />
            <MetricCard label="Patch Success" value={formatPercent(report.patch_success_rate)} sublabel={`${report.patches_generated}/${report.patch_attempts} gen`} icon={BarChart3} />
            <MetricCard label="Regression Rate" value={formatPercent(report.regression_rate)} sublabel={`${report.average_review_time_seconds.toFixed(2)}s avg`} icon={BarChart3} tone={report.regression_rate > 0 ? "critical" : "success"} />
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-border bg-surface p-5">
              <h2 className="text-[15px] font-semibold text-fg">Precision vs Recall by Category</h2>
              <p className="mb-4 text-[12px] text-fg-secondary">Percentage scores across defect classes</p>
              <div className="h-[250px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={categoryChartData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="var(--cs-border)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="category" tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis domain={[0, 100]} tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--cs-surface)",
                        border: "1px solid var(--cs-border)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "var(--cs-fg)",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="Precision" fill="#6366f1" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="Recall" fill="#22c55e" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="F1" fill="#3b82f6" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-lg border border-border bg-surface p-5">
              <h2 className="text-[15px] font-semibold text-fg">Detection Outcomes</h2>
              <p className="mb-4 text-[12px] text-fg-secondary">Ground-truth match counts ({report.benchmark_name})</p>
              <div className="h-[250px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={outcomeData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="var(--cs-border)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="name" tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--cs-surface)",
                        border: "1px solid var(--cs-border)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "var(--cs-fg)",
                      }}
                    />
                    <Bar dataKey="count" fill="#6366f1" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Benchmark Table */}
          <div className="rounded-lg border border-border bg-surface overflow-x-auto">
            <div className="border-b border-border px-5 py-3.5">
              <h2 className="text-[14px] font-semibold text-fg">Registered Benchmarks</h2>
            </div>
            <table className="w-full min-w-[760px] text-left text-[12.5px]">
              <thead className="border-b border-border bg-surface-2/50 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
                <tr>
                  <th className="px-5 py-2.5">Benchmark Name</th>
                  <th className="px-4 py-2.5">Repository Path</th>
                  <th className="px-4 py-2.5">Expected</th>
                  <th className="px-4 py-2.5">Detected</th>
                  <th className="px-4 py-2.5">Precision</th>
                  <th className="px-4 py-2.5">Recall</th>
                  <th className="px-4 py-2.5">F1</th>
                  <th className="px-4 py-2.5 text-right">Time</th>
                  <th className="px-5 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {benchmarks.map((b) => {
                  const isCurrent = report.benchmark_name === b.name;
                  return (
                    <tr key={b.name} className="hover:bg-surface-2/50">
                      <td className="px-5 py-3 font-medium text-fg">{b.name}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-fg-muted">{b.repository_path}</td>
                      <td className="px-4 py-3 font-mono tabular-nums">{b.expected_count}</td>
                      <td className="px-4 py-3 font-mono tabular-nums">
                        {isCurrent ? report.total_reported_findings : "—"}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums">
                        {isCurrent ? formatPercent(report.precision) : "—"}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-success">
                        {isCurrent ? formatPercent(report.recall) : "—"}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-brand">
                        {isCurrent ? formatPercent(report.f1_score) : "—"}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-fg-muted">
                        {isCurrent ? `${report.average_review_time_seconds.toFixed(2)}s` : "—"}
                      </td>
                      <td className="px-5 py-3 text-right">
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={running}
                          onClick={() => void handleRunBenchmark(b.name)}
                        >
                          <Play className="h-3 w-3" />
                          Run
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Mutation Testing Panel */}
      <div className="rounded-lg border border-border bg-surface p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-[15px] font-semibold text-fg flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-brand" />
              AST Mutation Testing
            </h2>
            <p className="text-[12px] text-fg-secondary">
              Introduces single-point mutations in isolated copies to evaluate whether a repo&apos;s tests catch faults.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={mutRepoId}
              onChange={(e) => setMutRepoId(e.target.value)}
              disabled={repos.length === 0}
              aria-label="Select repository for mutation testing"
              className="h-9 rounded-md border border-border bg-surface-2 px-3 text-[12.5px] text-fg"
            >
              {repos.length === 0 && <option value="">No repositories</option>}
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.repository_name}
                </option>
              ))}
            </select>
            <Button
              variant="secondary"
              loading={mutating}
              disabled={!mutRepoId}
              onClick={() => void handleRunMutation()}
            >
              Run Mutants
            </Button>
          </div>
        </div>

        {mutReport && (
          <div className="space-y-3 border-t border-border pt-4">
            <div className="flex flex-wrap items-center gap-2 text-[12px]">
              <Badge tone="brand">Mode: {mutReport.sandbox_mode}</Badge>
              <Badge tone="success">Killed: {mutReport.killed}</Badge>
              <Badge tone="medium">Survived: {mutReport.survived}</Badge>
              <Badge tone="neutral">Skipped: {mutReport.skipped}</Badge>
              <span className="font-mono font-semibold text-fg ml-2">
                Score: {formatPercent(mutReport.mutation_score)}
              </span>
            </div>
            {mutReport.mutants.length > 0 && (
              <div className="divide-y divide-border rounded-md border border-border">
                {mutReport.mutants.slice(0, 8).map((m) => (
                  <div key={m.mutant_id} className="flex items-center justify-between gap-3 px-3.5 py-2 text-[12px]">
                    <div className="min-w-0">
                      <span className="font-mono text-fg-muted mr-2">{m.mutant_id}</span>
                      <span className="font-medium text-fg">{m.description}</span>
                      <span className="ml-2 font-mono text-[11px] text-fg-muted">{m.file_path}:{m.line}</span>
                    </div>
                    <Badge tone={m.status === "KILLED" ? "success" : m.status === "SURVIVED" ? "medium" : "neutral"}>
                      {m.status}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </motion.div>
  );
}
