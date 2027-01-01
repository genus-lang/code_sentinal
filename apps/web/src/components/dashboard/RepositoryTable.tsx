"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowUpDown, ChevronLeft, ChevronRight, ExternalLink, Search } from "lucide-react";
import type { AnalysisDetail, Repository } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { cn, formatRelativeTime, scoreColorClass } from "@/lib/utils";

export interface RepoHealthRow {
  repository: Repository;
  latestAnalysis: AnalysisDetail | null;
}

type SortKey = "name" | "issues" | "score" | "date";

export function RepositoryTable({ rows }: { rows: RepoHealthRow[] }) {
  const [search, setSearch] = React.useState("");
  const [langFilter, setLangFilter] = React.useState("ALL");
  const [sortKey, setSortKey] = React.useState<SortKey>("date");
  const [sortAsc, setSortAsc] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const pageSize = 6;

  const languages = React.useMemo(() => {
    const set = new Set<string>();
    rows.forEach((r) => {
      if (r.repository.language) set.add(r.repository.language);
    });
    return Array.from(set).sort();
  }, [rows]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = rows.filter((row) => {
      if (langFilter !== "ALL" && row.repository.language !== langFilter) return false;
      if (q && !row.repository.repository_name.toLowerCase().includes(q)) return false;
      return true;
    });

    list.sort((a, b) => {
      let cmp = 0;
      if (sortKey === "name") {
        cmp = a.repository.repository_name.localeCompare(b.repository.repository_name);
      } else if (sortKey === "issues") {
        cmp =
          (a.latestAnalysis?.metrics?.total_findings ?? -1) -
          (b.latestAnalysis?.metrics?.total_findings ?? -1);
      } else if (sortKey === "score") {
        cmp = (a.latestAnalysis?.overall_score ?? -1) - (b.latestAnalysis?.overall_score ?? -1);
      } else {
        const tA = new Date(a.latestAnalysis?.completed_at ?? a.latestAnalysis?.started_at ?? a.repository.created_at).getTime() || 0;
        const tB = new Date(b.latestAnalysis?.completed_at ?? b.latestAnalysis?.started_at ?? b.repository.created_at).getTime() || 0;
        cmp = tA - tB;
      }
      return sortAsc ? cmp : -cmp;
    });
    return list;
  }, [rows, search, langFilter, sortKey, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pageRows = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc((p) => !p);
    else {
      setSortKey(key);
      setSortAsc(key === "name");
    }
  };

  return (
    <div className="rounded-lg border border-border bg-surface overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-[15px] font-semibold text-fg">Repository Health</h2>
          <p className="text-[12px] text-fg-secondary">Scores computed from actual latest scans</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-fg-muted" />
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Filter repositories..."
              className="h-8 rounded-md border border-border bg-surface-2 pl-8 pr-3 text-[12px] text-fg placeholder:text-fg-muted focus:border-brand focus:outline-none"
            />
          </div>
          <select
            value={langFilter}
            onChange={(e) => {
              setLangFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by language"
            className="h-8 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg focus:border-brand focus:outline-none cursor-pointer"
          >
            <option value="ALL">All languages</option>
            {languages.map((lang) => (
              <option key={lang} value={lang}>
                {lang}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-[12.5px]">
          <thead className="border-b border-border bg-surface-2/50 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
            <tr>
              <th className="px-5 py-2.5">
                <button type="button" onClick={() => toggleSort("name")} className="inline-flex items-center gap-1 hover:text-fg cursor-pointer">
                  Repository <ArrowUpDown className="h-3 w-3" />
                </button>
              </th>
              <th className="px-4 py-2.5">Primary Language</th>
              <th className="px-4 py-2.5">
                <button type="button" onClick={() => toggleSort("date")} className="inline-flex items-center gap-1 hover:text-fg cursor-pointer">
                  Last Analysis <ArrowUpDown className="h-3 w-3" />
                </button>
              </th>
              <th className="px-4 py-2.5">
                <button type="button" onClick={() => toggleSort("issues")} className="inline-flex items-center gap-1 hover:text-fg cursor-pointer">
                  Issues <ArrowUpDown className="h-3 w-3" />
                </button>
              </th>
              <th className="px-4 py-2.5">Security Status</th>
              <th className="px-4 py-2.5">
                <button type="button" onClick={() => toggleSort("score")} className="inline-flex items-center gap-1 hover:text-fg cursor-pointer">
                  Health Score <ArrowUpDown className="h-3 w-3" />
                </button>
              </th>
              <th className="px-5 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {pageRows.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-center text-fg-muted">
                  No repositories match your filters.
                </td>
              </tr>
            ) : (
              pageRows.map(({ repository, latestAnalysis }) => {
                const secIssues = latestAnalysis?.metrics?.security_issues ?? 0;
                const criticalCount = latestAnalysis?.security_summary?.critical_count ?? 0;
                const totalIssues = latestAnalysis?.metrics?.total_findings;
                const score = latestAnalysis?.overall_score;

                return (
                  <tr
                    key={repository.id}
                    className="transition-colors hover:bg-surface-2/50"
                  >
                    <td className="px-5 py-3">
                      <div className="font-medium text-fg">{repository.repository_name}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-fg-muted">
                        {repository.total_files} files · {repository.default_branch}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone="neutral">{repository.language ?? "unknown"}</Badge>
                    </td>
                    <td className="px-4 py-3 text-fg-secondary">
                      {latestAnalysis
                        ? formatRelativeTime(latestAnalysis.completed_at ?? latestAnalysis.started_at)
                        : "Not analyzed"}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-fg">
                      {totalIssues !== undefined ? totalIssues : "—"}
                    </td>
                    <td className="px-4 py-3">
                      {!latestAnalysis ? (
                        <Badge tone="neutral">Pending</Badge>
                      ) : criticalCount > 0 ? (
                        <Badge tone="critical">{criticalCount} Critical</Badge>
                      ) : secIssues > 0 ? (
                        <Badge tone="high">{secIssues} Alert{secIssues > 1 ? "s" : ""}</Badge>
                      ) : (
                        <Badge tone="success">No Alerts</Badge>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span className={cn("font-mono font-semibold tabular-nums", scoreColorClass(score))}>
                        {score !== null && score !== undefined ? `${score.toFixed(0)}/100` : "—"}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-right">
                      <Link
                        href={
                          latestAnalysis
                            ? `/findings?analysisId=${latestAnalysis.id}`
                            : `/configure?repoId=${repository.id}`
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-2 px-2.5 py-1 text-[11.5px] font-medium text-fg hover:border-brand/50 hover:text-brand transition-colors"
                      >
                        {latestAnalysis ? "View Findings" : "Analyze"}
                        <ExternalLink className="h-3 w-3" />
                      </Link>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between border-t border-border px-5 py-2.5 text-[12px] text-fg-secondary">
          <span>
            Page {safePage} of {totalPages}
          </span>
          <div className="flex items-center gap-1">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-border p-1 hover:bg-surface-2 disabled:opacity-40 cursor-pointer"
              aria-label="Previous page"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="rounded border border-border p-1 hover:bg-surface-2 disabled:opacity-40 cursor-pointer"
              aria-label="Next page"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
