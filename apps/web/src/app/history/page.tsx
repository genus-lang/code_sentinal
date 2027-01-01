"use client";

import * as React from "react";
import Link from "next/link";
import { motion } from "framer-motion";
import { ArrowRight, History } from "lucide-react";
import { api } from "@/lib/api";
import type { AnalysisSummary, Repository } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { cn, formatRelativeTime, scoreColorClass } from "@/lib/utils";

interface HistoryEntry {
  repo: Repository;
  job: AnalysisSummary;
}

export default function HistoryPage() {
  const [loading, setLoading] = React.useState(true);
  const [entries, setEntries] = React.useState<HistoryEntry[]>([]);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    let active = true;
    (async () => {
      try {
        const repos = await api.listRepositories();
        const results = await Promise.allSettled(
          repos.map(async (repo) => {
            const jobs = await api.listRepositoryAnalyses(repo.id);
            return jobs.map((job) => ({ repo, job }));
          }),
        );
        const collected: HistoryEntry[] = [];
        for (const res of results) {
          if (res.status === "fulfilled") collected.push(...res.value);
        }
        collected.sort((a, b) => {
          const tA = new Date(a.job.started_at ?? 0).getTime();
          const tB = new Date(b.job.started_at ?? 0).getTime();
          return (Number.isNaN(tB) ? 0 : tB) - (Number.isNaN(tA) ? 0 : tA);
        });
        if (active) setEntries(collected);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load analysis history.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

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
            Analysis History
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Every completed and running scan across connected repositories.
          </p>
        </div>
        <Link href="/configure">
          <Button>Run New Analysis</Button>
        </Link>
      </div>

      {loading ? (
        <Skeleton className="h-[280px] w-full" />
      ) : error ? (
        <div className="rounded-lg border border-critical/40 bg-critical/10 px-4 py-3 text-[13px] text-critical">
          {error}
        </div>
      ) : entries.length === 0 ? (
        <EmptyState
          icon={History}
          title="No analyses executed yet"
          description="Run an analysis on any connected repository to track scores and findings over time."
          action={
            <Link href="/repositories">
              <Button>Add Repository</Button>
            </Link>
          }
        />
      ) : (
        <div className="rounded-lg border border-border bg-surface overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-[12.5px]">
            <thead className="border-b border-border bg-surface-2/50 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              <tr>
                <th className="px-5 py-2.5">Repository</th>
                <th className="px-4 py-2.5">Analysis ID</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Score</th>
                <th className="px-4 py-2.5">Completed</th>
                <th className="px-5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {entries.map(({ repo, job }) => (
                <tr key={job.id} className="hover:bg-surface-2/50 transition-colors">
                  <td className="px-5 py-3">
                    <div className="font-medium text-fg">{repo.repository_name}</div>
                    <div className="font-mono text-[11px] text-fg-muted">{repo.language ?? "unknown"}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11.5px] text-fg-secondary">
                    {job.id.slice(0, 8)}
                  </td>
                  <td className="px-4 py-3">
                    <Badge
                      tone={
                        job.status === "COMPLETED"
                          ? "success"
                          : job.status === "FAILED"
                            ? "critical"
                            : "brand"
                      }
                    >
                      {job.status}
                    </Badge>
                  </td>
                  <td className={cn("px-4 py-3 font-mono font-semibold tabular-nums", scoreColorClass(job.overall_score))}>
                    {job.overall_score != null ? `${job.overall_score.toFixed(0)}/100` : "—"}
                  </td>
                  <td className="px-4 py-3 text-fg-secondary">
                    {formatRelativeTime(job.completed_at ?? job.started_at)}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <Link
                      href={`/findings?analysisId=${job.id}`}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-2 px-2.5 py-1 text-[11.5px] font-medium text-fg hover:border-brand/50 hover:text-brand"
                    >
                      Inspect <ArrowRight className="h-3 w-3" />
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </motion.div>
  );
}
