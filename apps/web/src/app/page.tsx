"use client";

import * as React from "react";
import Link from "next/link";
import { motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FolderGit2,
  Play,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/lib/api";
import type { AnalysisDetail, Finding } from "@/lib/types";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { MetricCard } from "@/components/dashboard/MetricCard";
import { IssueDistribution } from "@/components/dashboard/IssueDistribution";
import { ActivityChart, type ActivityPoint } from "@/components/dashboard/ActivityChart";
import { RepositoryTable, type RepoHealthRow } from "@/components/dashboard/RepositoryTable";
import { SeverityBadge } from "@/components/findings/SeverityBadge";
import { formatRelativeTime, normalizeIsoUtc } from "@/lib/utils";

interface RecentFindingRow extends Finding {
  repoName: string;
  detectedAt: string | null;
}

export default function DashboardPage() {
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [repoRows, setRepoRows] = React.useState<RepoHealthRow[]>([]);
  const [totalAnalyses, setTotalAnalyses] = React.useState(0);
  const [validatedFixes, setValidatedFixes] = React.useState(0);
  const [severityTotals, setSeverityTotals] = React.useState({
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  });
  const [activity, setActivity] = React.useState<ActivityPoint[]>([]);
  const [recentFindings, setRecentFindings] = React.useState<RecentFindingRow[]>([]);

  React.useEffect(() => {
    let active = true;
    (async () => {
      try {
        const repos = await api.listRepositories();
        if (!active) return;

        let analysesCount = 0;
        let validatedCount = 0;
        const sev = { critical: 0, high: 0, medium: 0, low: 0 };
        const dayMap = new Map<string, { iso: string; point: ActivityPoint }>();
        const rows: RepoHealthRow[] = [];
        const findingsAcc: RecentFindingRow[] = [];

        const repoResults = await Promise.allSettled(
          repos.map(async (repo) => {
            const summaries = await api.listRepositoryAnalyses(repo.id);
            let latestDetail: AnalysisDetail | null = null;
            let validatedDelta = 0;
            const repoFindings: RecentFindingRow[] = [];
            if (summaries.length > 0) {
              latestDetail = await api.getAnalysis(summaries[0].id);
              const [patches, fList] = await Promise.all([
                api.listPatches(latestDetail.id).catch(() => []),
                api.getFindings(latestDetail.id).catch(() => []),
              ]);
              validatedDelta = patches.filter((p) => p.validation_status === "PASSED").length;
              repoFindings.push(
                ...fList.slice(0, 10).map((f) => ({
                  ...f,
                  repoName: repo.repository_name,
                  detectedAt: latestDetail?.completed_at ?? latestDetail?.started_at ?? null,
                })),
              );
            }
            const jobDetails = await Promise.all(
              summaries.slice(0, 15).map((job) =>
                job.id === latestDetail?.id && latestDetail
                  ? Promise.resolve(latestDetail)
                  : api.getAnalysis(job.id).catch(() => null),
              ),
            );
            return { repo, summaries, latestDetail, validatedDelta, repoFindings, jobDetails };
          }),
        );

        for (const res of repoResults) {
          if (res.status !== "fulfilled") continue;
          const { repo, summaries, latestDetail, validatedDelta, repoFindings, jobDetails } = res.value;
          analysesCount += summaries.filter((j) => j.status === "COMPLETED" || j.status === "PARTIAL").length;
          if (latestDetail) {
            sev.critical += latestDetail.severity_counts.CRITICAL ?? 0;
            sev.high += latestDetail.severity_counts.HIGH ?? 0;
            sev.medium += latestDetail.severity_counts.MEDIUM ?? 0;
            sev.low += latestDetail.severity_counts.LOW ?? 0;
            validatedCount += validatedDelta;
            findingsAcc.push(...repoFindings);
          }
          for (const detail of jobDetails) {
            if (!detail) continue;
            const stamp = detail.completed_at ?? detail.started_at;
            if (!stamp) continue;
            const dt = new Date(normalizeIsoUtc(stamp));
            if (Number.isNaN(dt.getTime())) continue;
            const iso = dt.toISOString().slice(0, 10);
            const label = dt.toLocaleDateString(undefined, {
              month: "short",
              day: "numeric",
            });
            const entry = dayMap.get(iso) ?? { iso, point: { date: label, analyses: 0, findings: 0 } };
            entry.point.analyses += 1;
            entry.point.findings += detail.metrics?.total_findings ?? 0;
            dayMap.set(iso, entry);
          }
          rows.push({ repository: repo, latestAnalysis: latestDetail });
        }

        const sevOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        findingsAcc.sort((a, b) => {
          const tA = a.detectedAt ? new Date(normalizeIsoUtc(a.detectedAt)).getTime() : 0;
          const tB = b.detectedAt ? new Date(normalizeIsoUtc(b.detectedAt)).getTime() : 0;
          if (tB !== tA) return tB - tA;
          return (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9);
        });
        const sortedActivity = Array.from(dayMap.values())
          .sort((a, b) => a.iso.localeCompare(b.iso))
          .map((e) => e.point);

        if (!active) return;
        setRepoRows(rows);
        setTotalAnalyses(analysesCount);
        setValidatedFixes(validatedCount);
        setSeverityTotals(sev);
        setActivity(sortedActivity);
        setRecentFindings(findingsAcc.slice(0, 8));
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load dashboard data.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const totalIssues =
    severityTotals.critical + severityTotals.high + severityTotals.medium + severityTotals.low;

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
            Overview
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Monitor your repositories, code quality and AI-powered analysis.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/repositories">
            <Button variant="secondary">
              <Plus className="h-3.5 w-3.5" />
              Add Repository
            </Button>
          </Link>
          <Link href="/configure">
            <Button variant="primary">
              <Play className="h-3.5 w-3.5" />
              Run New Analysis
            </Button>
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-critical/40 bg-critical/10 px-4 py-3 text-[13px] text-critical">
          Could not reach the CodeSentinel backend: {error}. Make sure FastAPI is running on port 8000.
        </div>
      )}

      {loading ? (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {[1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-[112px] w-full" />
            ))}
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Skeleton className="h-[290px] w-full" />
            <Skeleton className="h-[290px] w-full" />
          </div>
          <Skeleton className="h-[260px] w-full" />
        </div>
      ) : repoRows.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="Your code deserves a second pair of eyes."
          description="Connect your first repository to start intelligent code analysis, security auditing, dead-code cleanup, and sandbox-validated patching."
          action={
            <>
              <Link href="/repositories">
                <Button variant="primary">
                  <FolderGit2 className="h-4 w-4" />
                  Connect GitHub Repository
                </Button>
              </Link>
              <Link href="/benchmarks">
                <Button variant="outline">View Benchmarks</Button>
              </Link>
            </>
          }
          className="py-20"
        />
      ) : (
        <>
          {/* KPI Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Total Repositories"
              value={repoRows.length}
              sublabel="Connected or uploaded workspaces"
              icon={FolderGit2}
              tone="brand"
            />
            <MetricCard
              label="Total Analyses"
              value={totalAnalyses}
              sublabel="Completed pipeline executions"
              icon={Activity}
            />
            <MetricCard
              label="Issues Detected"
              value={totalIssues}
              sublabel={
                severityTotals.critical > 0
                  ? `${severityTotals.critical} critical priority`
                  : "Across latest scans"
              }
              icon={AlertTriangle}
              tone={severityTotals.critical > 0 ? "critical" : "default"}
            />
            <MetricCard
              label="Successfully Validated Fixes"
              value={validatedFixes}
              sublabel="Passed isolated validation checks"
              icon={CheckCircle2}
              tone="success"
            />
          </div>

          {/* Analytics Row */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <IssueDistribution
              critical={severityTotals.critical}
              high={severityTotals.high}
              medium={severityTotals.medium}
              low={severityTotals.low}
            />
            <ActivityChart data={activity} />
          </div>

          {/* Repository Health Table */}
          <RepositoryTable rows={repoRows} />

          {/* Recent Findings */}
          <div className="rounded-lg border border-border bg-surface overflow-hidden">
            <div className="flex items-center justify-between border-b border-border px-5 py-4">
              <div>
                <h2 className="text-[15px] font-semibold text-fg">Recent Findings</h2>
                <p className="text-[12px] text-fg-secondary">Latest issues surfaced across your repositories</p>
              </div>
              <Link href="/findings" className="text-[12px] font-medium text-brand hover:underline">
                View all
              </Link>
            </div>
            {recentFindings.length === 0 ? (
              <div className="px-5 py-8 text-center text-[12.5px] text-fg-muted">
                No findings yet. Run an analysis to populate results.
              </div>
            ) : (
              <div className="divide-y divide-border">
                {recentFindings.map((f) => (
                  <Link
                    key={f.id}
                    href={`/findings?analysisId=${f.analysis_id}&findingId=${f.id}`}
                    className="flex flex-col gap-2 px-5 py-3 hover:bg-surface-2/50 transition-colors sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <SeverityBadge severity={f.severity} />
                      <div className="min-w-0">
                        <p className="truncate text-[13px] font-medium text-fg">{f.title}</p>
                        <p className="truncate font-mono text-[11px] text-fg-muted">
                          {f.repoName} · {f.file_path}:{f.line_start}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-3 text-[11.5px] text-fg-muted shrink-0">
                      <span>{formatRelativeTime(f.detectedAt)}</span>
                      <span className="rounded border border-border bg-surface-2 px-2 py-0.5 font-mono text-[10.5px] text-fg-secondary">
                        {f.status}
                      </span>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </motion.div>
  );
}
