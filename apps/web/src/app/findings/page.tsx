"use client";

import * as React from "react";
import { Suspense } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import {
  BrainCircuit,
  CheckCircle2,
  CircleDot,
  ExternalLink,
  GitPullRequest,
  Search,
  SearchCode,
  ShieldAlert,
  Sparkles,
  WandSparkles,
  Wrench,
  X,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  AnalysisDetail,
  AnalysisSummary,
  AutoFixPullRequestResponse,
  BatchCreateIssuesResponse,
  CreateIssueResponse,
  ExplainFindingResponse,
  ExplanationLevel,
  Finding,
  FindingCategory,
  GitHubConnectionResponse,
  GitHubStatus,
  Repository,
} from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Dialog } from "@/components/ui/Dialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { Tabs } from "@/components/ui/Tabs";
import { SeverityBadge } from "@/components/findings/SeverityBadge";
import { useApp } from "@/components/layout/AppProvider";
import { buildGitHubBlobUrl, categoryLabel, cn, isToolDetected, scoreColorClass } from "@/lib/utils";

type CategoryTab = "ALL" | FindingCategory;

function FindingsInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { toast } = useApp();

  const [analyses, setAnalyses] = React.useState<Array<{ repo: Repository; job: AnalysisSummary }>>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = React.useState<string>("");
  const [analysis, setAnalysis] = React.useState<AnalysisDetail | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [tab, setTab] = React.useState<CategoryTab>("ALL");
  const [severityFilter, setSeverityFilter] = React.useState<string>("ALL");
  const [tierFilter, setTierFilter] = React.useState<string>("ALL");
  const [statusFilter, setStatusFilter] = React.useState<string>("ALL");
  const [explanationLevel, setExplanationLevel] = React.useState<ExplanationLevel>("simple");
  const [search, setSearch] = React.useState("");
  const [minConfidence, setMinConfidence] = React.useState<number>(0);

  const [activeFinding, setActiveFinding] = React.useState<Finding | null>(null);
  const [explanation, setExplanation] = React.useState<ExplainFindingResponse | null>(null);
  const [loadingExplain, setLoadingExplain] = React.useState(false);
  const [generatingFix, setGeneratingFix] = React.useState(false);
  const [updatingFeedback, setUpdatingFeedback] = React.useState(false);

  // GitHub direct automation state
  const [ghStatus, setGhStatus] = React.useState<GitHubStatus | null>(null);
  const [ghConnection, setGhConnection] = React.useState<GitHubConnectionResponse | null>(null);
  const [creatingIssue, setCreatingIssue] = React.useState(false);
  const [createdIssues, setCreatedIssues] = React.useState<Record<string, CreateIssueResponse>>({});
  const [creatingAutoPr, setCreatingAutoPr] = React.useState(false);
  const [autoPrResults, setAutoPrResults] = React.useState<Record<string, AutoFixPullRequestResponse>>({});
  const [autoPrConfirmFinding, setAutoPrConfirmFinding] = React.useState<Finding | null>(null);
  const [batchIssueOpen, setBatchIssueOpen] = React.useState(false);
  const [batchMinSeverity, setBatchMinSeverity] = React.useState<"CRITICAL" | "HIGH" | "MEDIUM">("HIGH");
  const [batchMaxIssues, setBatchMaxIssues] = React.useState(10);
  const [batchCreating, setBatchCreating] = React.useState(false);
  const [batchResult, setBatchResult] = React.useState<BatchCreateIssuesResponse | null>(null);

  // Load analysis list once.
  React.useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const [repos, gh, conn] = await Promise.all([
          api.listRepositories(),
          api.getGitHubStatus().catch(() => null),
          api.getGitHubConnection().catch(() => null),
        ]);
        if (mounted) {
          setGhStatus(gh);
          setGhConnection(conn);
        }
        const list: Array<{ repo: Repository; job: AnalysisSummary }> = [];
        for (const repo of repos) {
          const jobs = await api.listRepositoryAnalyses(repo.id);
          list.push(...jobs.map((job) => ({ repo, job })));
        }
        list.sort(
          (a, b) =>
            new Date(b.job.started_at ?? 0).getTime() - new Date(a.job.started_at ?? 0).getTime(),
        );
        if (!mounted) return;
        setAnalyses(list);

        const qId = searchParams.get("analysisId");
        if (qId) setSelectedAnalysisId(qId);
        else if (list.length > 0) setSelectedAnalysisId(list[0].job.id);
        else setLoading(false);
      } catch {
        if (mounted) setLoading(false);
      }
    })();
    return () => {
      mounted = false;
    };
  }, [searchParams]);

  // Load selected analysis + findings.
  React.useEffect(() => {
    if (!selectedAnalysisId) return;
    let mounted = true;
    setLoading(true);
    Promise.all([api.getAnalysis(selectedAnalysisId), api.getFindings(selectedAnalysisId)])
      .then(([detail, items]) => {
        if (!mounted) return;
        setAnalysis(detail);
        setFindings(items);
        const fId = searchParams.get("findingId");
        if (fId) {
          const found = items.find((i) => i.id === fId);
          if (found) setActiveFinding(found);
        }
      })
      .catch((err) => {
        if (!mounted) return;
        setAnalysis(null);
        setFindings([]);
        toast({
          tone: "error",
          title: "Failed to load findings",
          description: err instanceof Error ? err.message : "Backend error",
        });
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, [selectedAnalysisId, searchParams, toast]);

  React.useEffect(() => {
    setExplanation(null);
  }, [activeFinding?.id]);

  React.useEffect(() => {
    if (!activeFinding) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setActiveFinding(null);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [activeFinding]);

  const counts = React.useMemo(() => {
    const map: Record<string, number> = { ALL: findings.length };
    for (const f of findings) {
      map[f.category] = (map[f.category] ?? 0) + 1;
    }
    return map;
  }, [findings]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (tab !== "ALL" && f.category !== tab) return false;
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (tierFilter !== "ALL" && (f.verification_tier ?? "LIKELY") !== tierFilter) return false;
      if (statusFilter !== "ALL" && f.status !== statusFilter) return false;
      if (f.confidence * 100 < minConfidence) return false;
      if (
        q &&
        !f.title.toLowerCase().includes(q) &&
        !f.file_path.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [findings, tab, severityFilter, tierFilter, statusFilter, minConfidence, search]);

  const handleExplain = async (finding: Finding) => {
    if (!selectedAnalysisId) return;
    setLoadingExplain(true);
    try {
      const res = await api.explainFinding(selectedAnalysisId, finding.id);
      setExplanation(res);
    } catch (err) {
      toast({
        tone: "error",
        title: "Explanation failed",
        description: err instanceof ApiError ? err.message : "Could not generate explanation.",
      });
    } finally {
      setLoadingExplain(false);
    }
  };

  const handleFeedback = async (
    finding: Finding,
    status: "OPEN" | "FALSE_POSITIVE" | "ACCEPTED_RISK" | "RESOLVED",
  ) => {
    setUpdatingFeedback(true);
    try {
      const updated = await api.updateFindingFeedback(finding.id, { status });
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setActiveFinding((prev) => (prev && prev.id === updated.id ? updated : prev));
      toast({
        tone: "info",
        title: `Finding marked ${status}`,
        description: "Recorded as finding-level feedback; global detection rules were not modified.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Feedback update failed",
        description: err instanceof ApiError ? err.message : "Could not update finding status.",
      });
    } finally {
      setUpdatingFeedback(false);
    }
  };

  const handleGenerateFix = async (finding: Finding) => {
    setGeneratingFix(true);
    try {
      const patch = await api.generatePatch(finding.id, { use_llm: true });
      toast({
        tone: "success",
        title: "Candidate patch generated",
        description: `Strategy: ${patch.strategy}. Opening side-by-side review.`,
      });
      router.push(`/review?analysisId=${selectedAnalysisId}&patchId=${patch.id}`);
    } catch (err) {
      toast({
        tone: "error",
        title: "No automatic fix available",
        description:
          err instanceof ApiError
            ? err.message
            : "Configure LLM_API_KEY or review manually.",
      });
    } finally {
      setGeneratingFix(false);
    }
  };

  const currentMeta = analyses.find((a) => a.job.id === selectedAnalysisId);
  const isGitHubRepo = Boolean(
    currentMeta?.repo.repository_url &&
      buildGitHubBlobUrl({
        repositoryUrl: currentMeta.repo.repository_url,
        filePath: "README.md",
      }),
  );
  const githubConnected = Boolean(ghConnection?.connected || ghStatus?.token_configured);

  const handleCreateIssue = async (finding: Finding) => {
    if (!githubConnected) {
      toast({
        tone: "info",
        title: "Connect GitHub first",
        description: "Authorize your GitHub account on the GitHub page to create issues.",
      });
      router.push("/github");
      return;
    }
    setCreatingIssue(true);
    try {
      const res = await api.createGitHubIssue(finding.id);
      setCreatedIssues((prev) => ({ ...prev, [finding.id]: res }));
      toast({
        tone: "success",
        title: `GitHub Issue #${res.issue_number} created`,
        description: `${res.owner}/${res.repo}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Could not create GitHub issue",
        description: err instanceof ApiError ? err.message : "GitHub API error.",
      });
    } finally {
      setCreatingIssue(false);
    }
  };

  const handleBatchCreateIssues = async () => {
    if (!selectedAnalysisId) return;
    if (!githubConnected) {
      toast({
        tone: "info",
        title: "Connect GitHub first",
        description: "Authorize your GitHub account on the GitHub page to create issues.",
      });
      setBatchIssueOpen(false);
      router.push("/github");
      return;
    }
    setBatchCreating(true);
    try {
      const res = await api.batchCreateGitHubIssues(selectedAnalysisId, {
        min_severity: batchMinSeverity,
        max_issues: batchMaxIssues,
      });
      setBatchResult(res);
      setCreatedIssues((prev) => {
        const next = { ...prev };
        for (const iss of res.issues) {
          next[iss.finding_id] = iss;
        }
        return next;
      });
      toast({
        tone: "success",
        title: `Created ${res.created_count} GitHub issue(s)`,
        description: res.skipped_count > 0 ? `${res.skipped_count} additional finding(s) skipped due to cap.` : `${res.owner}/${res.repo}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Batch issue creation failed",
        description: err instanceof ApiError ? err.message : "GitHub API error.",
      });
    } finally {
      setBatchCreating(false);
    }
  };

  const handleAutoFixAndPr = async (finding: Finding) => {
    if (!githubConnected) {
      toast({
        tone: "info",
        title: "Connect GitHub first",
        description: "Authorize your GitHub account on the GitHub page to open Pull Requests.",
      });
      setAutoPrConfirmFinding(null);
      router.push("/github");
      return;
    }
    setCreatingAutoPr(true);
    try {
      const res = await api.autoFixAndCreatePR(finding.id, { use_llm: true });
      setAutoPrResults((prev) => ({ ...prev, [finding.id]: res }));
      setFindings((prev) =>
        prev.map((f) => (f.id === finding.id ? { ...f, status: "APPROVED_FIX" } : f)),
      );
      setActiveFinding((prev) => (prev && prev.id === finding.id ? { ...prev, status: "APPROVED_FIX" } : prev));
      setAutoPrConfirmFinding(null);
      toast({
        tone: "success",
        title: `Pull Request #${res.pull_request_number} opened`,
        description: `${res.branch_name} -> ${res.base_branch}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Auto-Fix & PR failed",
        description: err instanceof ApiError ? err.message : "Could not generate fix or open PR.",
      });
    } finally {
      setCreatingAutoPr(false);
    }
  };

  if (!loading && analyses.length === 0) {
    return (
      <EmptyState
        icon={SearchCode}
        title="No analysis results yet"
        description="Connect a repository and run an analysis to explore categorized findings."
        action={
          <Link href="/repositories">
            <Button>Add Repository</Button>
          </Link>
        }
      />
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
            Analysis Results
          </h1>
          <p className="mt-1 text-[13px] text-fg-secondary">
            {currentMeta ? (
              <>
                <span className="font-medium text-fg">{currentMeta.repo.repository_name}</span>
                {" · "}
                <span className="font-mono text-[12px]">{analysis?.status ?? "—"}</span>
                {" · Health Score: "}
                <span className={cn("font-mono font-semibold", scoreColorClass(analysis?.overall_score))}>
                  {analysis?.overall_score !== null && analysis?.overall_score !== undefined
                    ? `${analysis.overall_score.toFixed(0)}/100`
                    : "—"}
                </span>
              </>
            ) : (
              "Select an analysis run to inspect categorized findings."
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedAnalysisId}
            onChange={(e) => {
              setSelectedAnalysisId(e.target.value);
              setActiveFinding(null);
            }}
            aria-label="Select analysis run"
            className="h-9 rounded-md border border-border bg-surface-2 px-3 text-[12.5px] text-fg focus:border-brand focus:outline-none cursor-pointer"
          >
            {analyses.map((a) => (
              <option key={a.job.id} value={a.job.id}>
                {a.repo.repository_name} · {a.job.id.slice(0, 8)}
              </option>
            ))}
          </select>
          <Link href={selectedAnalysisId ? `/review?analysisId=${selectedAnalysisId}` : "/review"}>
            <Button variant="secondary">
              <Wrench className="h-3.5 w-3.5" />
              Review Patches
            </Button>
          </Link>
          {isGitHubRepo && (
            <Button
              variant="secondary"
              onClick={() => {
                setBatchResult(null);
                setBatchIssueOpen(true);
              }}
            >
              <CircleDot className="h-3.5 w-3.5" />
              Create Issues
            </Button>
          )}
          <Link href={selectedAnalysisId ? `/github?analysisId=${selectedAnalysisId}` : "/github"}>
            <Button variant="outline">
              <GitPullRequest className="h-3.5 w-3.5" />
              Create PR
            </Button>
          </Link>
        </div>
      </div>

      {/* Summary Severity Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {[
          { label: "Total Findings", val: analysis?.metrics?.total_findings ?? 0, tone: "text-fg" },
          { label: "Critical", val: analysis?.severity_counts?.CRITICAL ?? 0, tone: "text-critical" },
          { label: "High", val: analysis?.severity_counts?.HIGH ?? 0, tone: "text-high" },
          { label: "Medium", val: analysis?.severity_counts?.MEDIUM ?? 0, tone: "text-medium" },
          { label: "Low / Info", val: (analysis?.severity_counts?.LOW ?? 0) + (analysis?.severity_counts?.INFO ?? 0), tone: "text-low" },
        ].map((card) => (
          <div key={card.label} className="rounded-lg border border-border bg-surface px-4 py-3">
            <p className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">{card.label}</p>
            <p className={cn("mt-1 font-mono text-[22px] font-semibold tabular-nums", card.tone)}>
              {card.val}
            </p>
          </div>
        ))}
      </div>

      {/* Evidence Validation & Analysis Plan Summary */}
      {analysis?.evidence_summary && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface px-4 py-2.5 text-[12px]">
          <div className="flex flex-wrap items-center gap-2 text-fg-secondary">
            <span className="font-medium text-fg">Evidence Validator:</span>
            <Badge tone="success">{analysis.evidence_summary.confirmed_count} confirmed</Badge>
            <Badge tone="brand">{analysis.evidence_summary.likely_count} likely</Badge>
            <Badge tone="medium">{analysis.evidence_summary.potential_count} potential</Badge>
            {analysis.evidence_summary.corroborated_multi_source > 0 && (
              <span className="text-fg-muted">
                {analysis.evidence_summary.corroborated_multi_source} multi-source corroborated
              </span>
            )}
            {analysis.evidence_summary.suppressed_weak > 0 && (
              <span className="text-fg-muted">
                {analysis.evidence_summary.suppressed_weak} weak suppressed
              </span>
            )}
            {analysis.evidence_summary.cache_hits > 0 && (
              <span className="font-mono text-[11px] text-success">
                {analysis.evidence_summary.cache_hits} cached file(s)
              </span>
            )}
          </div>
          {analysis.scan_mode && (
            <Badge tone="neutral">mode: {analysis.scan_mode}</Badge>
          )}
        </div>
      )}

      {/* Category Tabs */}
      <Tabs<CategoryTab>
        value={tab}
        onChange={setTab}
        items={[
          { value: "ALL", label: "All Findings", count: counts.ALL ?? 0 },
          { value: "BUG", label: "Bugs", count: counts.BUG ?? 0 },
          { value: "SECURITY", label: "Security", count: counts.SECURITY ?? 0 },
          { value: "DEAD_CODE", label: "Dead Code", count: counts.DEAD_CODE ?? 0 },
          { value: "OPTIMIZATION", label: "Performance", count: counts.OPTIMIZATION ?? 0 },
          { value: "AI_QUALITY", label: "AI Code Quality", count: counts.AI_QUALITY ?? 0 },
        ]}
      />

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-surface p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-fg-muted" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title or file path..."
            className="h-8 w-full rounded-md border border-border bg-surface-2 pl-8 pr-3 text-[12.5px] text-fg placeholder:text-fg-muted focus:border-brand focus:outline-none"
          />
        </div>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter by severity"
          className="h-8 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg cursor-pointer"
        >
          <option value="ALL">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="INFO">Info</option>
        </select>
        <select
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value)}
          aria-label="Filter by verification tier"
          className="h-8 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg cursor-pointer"
        >
          <option value="ALL">All evidence tiers</option>
          <option value="CONFIRMED">Confirmed</option>
          <option value="LIKELY">Likely</option>
          <option value="POTENTIAL">Potential</option>
          <option value="UNVERIFIED">Unverified</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter by status"
          className="h-8 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg cursor-pointer"
        >
          <option value="ALL">All statuses</option>
          <option value="OPEN">Open</option>
          <option value="APPROVED_FIX">Approved Fix</option>
          <option value="FALSE_POSITIVE">False Positive</option>
          <option value="ACCEPTED_RISK">Accepted Risk</option>
          <option value="RESOLVED">Resolved</option>
        </select>
        <select
          value={minConfidence}
          onChange={(e) => setMinConfidence(Number(e.target.value))}
          aria-label="Minimum confidence"
          className="h-8 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg cursor-pointer"
        >
          <option value={0}>Any confidence</option>
          <option value={70}>&ge; 70% confidence</option>
          <option value={85}>&ge; 85% confidence</option>
          <option value={95}>&ge; 95% confidence</option>
        </select>
      </div>

      {/* Findings Table */}
      {loading ? (
        <Skeleton className="h-[340px] w-full" />
      ) : (
        <div className="rounded-lg border border-border bg-surface overflow-x-auto">
          <table className="w-full min-w-[860px] text-left text-[12.5px]">
            <thead className="border-b border-border bg-surface-2/50 text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              <tr>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Finding</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">File</th>
                <th className="px-4 py-2.5">Line</th>
                <th className="px-4 py-2.5">Confidence</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-5 py-10 text-center text-fg-muted">
                    No findings match your active filters.
                  </td>
                </tr>
              ) : (
                filtered.map((f) => {
                  const selected = activeFinding?.id === f.id;
                  return (
                    <tr
                      key={f.id}
                      onClick={() => setActiveFinding(f)}
                      className={cn(
                        "cursor-pointer transition-colors",
                        selected ? "bg-brand-subtle/30" : "hover:bg-surface-2/50",
                      )}
                    >
                      <td className="px-4 py-3">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="px-4 py-3 max-w-[320px]">
                        <div className="truncate font-medium text-fg">{f.title}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-fg-muted">
                          {isToolDetected(f.title) ? (
                            <span className="inline-flex items-center gap-1">
                              <ShieldAlert className="h-3 w-3" /> Tool / Static Rule
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1">
                              <BrainCircuit className="h-3 w-3" /> Heuristic / AI Audit
                            </span>
                          )}
                          {f.verification_tier && (
                            <Badge
                              tone={
                                f.verification_tier === "CONFIRMED"
                                  ? "success"
                                  : f.verification_tier === "LIKELY"
                                    ? "brand"
                                    : f.verification_tier === "POTENTIAL"
                                      ? "medium"
                                      : "neutral"
                              }
                            >
                              {f.verification_tier}
                            </Badge>
                          )}
                          {f.removal_safety && (
                            <span className="rounded bg-surface-2 px-1 py-0.5 font-mono text-[10px]">
                              {f.removal_safety}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="neutral">{categoryLabel(f.category)}</Badge>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11.5px] text-fg-secondary">
                        {f.file_path}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11.5px] tabular-nums text-fg-muted">
                        {f.line_start}
                        {f.line_end > f.line_start ? `–${f.line_end}` : ""}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11.5px] tabular-nums text-fg-secondary">
                        {Math.round(f.confidence * 100)}%
                      </td>
                      <td className="px-4 py-3">
                        <Badge
                          tone={
                            f.validation_status === "PASSED"
                              ? "success"
                              : f.status === "APPROVED_FIX"
                                ? "brand"
                                : "neutral"
                          }
                        >
                          {f.status}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center justify-end gap-1">
                          {(() => {
                            const ghUrl = buildGitHubBlobUrl({
                              repositoryUrl: currentMeta?.repo.repository_url,
                              ref: analysis?.commit_sha || currentMeta?.repo.default_branch,
                              filePath: f.file_path,
                              lineStart: f.line_start,
                              lineEnd: f.line_end,
                            });
                            if (!ghUrl) return null;
                            return (
                              <a
                                href={ghUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                title={`Open ${f.file_path}:${f.line_start} on GitHub`}
                                aria-label={`Open ${f.file_path}:${f.line_start} on GitHub`}
                                className="inline-flex h-7 items-center gap-1 rounded-md border border-border bg-surface-2 px-2 text-[11.5px] font-medium text-fg-secondary transition-colors hover:border-brand/50 hover:text-fg"
                              >
                                <ExternalLink className="h-3 w-3" />
                                GitHub
                              </a>
                            );
                          })()}
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveFinding(f);
                            }}
                          >
                            Inspect
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Slide-over Finding Details Panel */}
      <AnimatePresence>
        {activeFinding && (
          <div className="fixed inset-0 z-40 flex justify-end">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.15 }}
              className="absolute inset-0 bg-black/50"
              onClick={() => setActiveFinding(null)}
            />
            <motion.aside
              initial={{ x: "100%" }}
              animate={{ x: 0 }}
              exit={{ x: "100%" }}
              transition={{ duration: 0.2, ease: "easeOut" }}
              role="dialog"
              aria-modal="true"
              className="relative z-10 flex h-full w-full max-w-lg flex-col border-l border-border bg-surface shadow-2xl"
              aria-label="Finding details"
            >
              <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 mb-1.5">
                    <SeverityBadge severity={activeFinding.severity} />
                    <Badge tone="neutral">{categoryLabel(activeFinding.category)}</Badge>
                    <Badge
                      tone={
                        (activeFinding.verification_tier ?? "LIKELY") === "CONFIRMED"
                          ? "success"
                          : (activeFinding.verification_tier ?? "LIKELY") === "LIKELY"
                            ? "brand"
                            : (activeFinding.verification_tier ?? "LIKELY") === "POTENTIAL"
                              ? "medium"
                              : "neutral"
                      }
                    >
                      {activeFinding.verification_tier ?? "LIKELY"}
                    </Badge>
                  </div>
                  <h2 className="text-[15px] font-semibold text-fg leading-snug">
                    {activeFinding.title}
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveFinding(null)}
                  aria-label="Close panel"
                  className="rounded-md p-1 text-fg-muted hover:bg-surface-2 hover:text-fg cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5 text-[13px]">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-2/60 p-3 font-mono text-[11.5px] text-fg-secondary">
                  <div className="min-w-0">
                    <span className="break-all">
                      {activeFinding.file_path}:{activeFinding.line_start}
                      {activeFinding.line_end > activeFinding.line_start ? `-${activeFinding.line_end}` : ""}
                    </span>
                    <span className="ml-2 text-fg-muted">
                      confidence {Math.round(activeFinding.confidence * 100)}% · validation {activeFinding.validation_status}
                    </span>
                  </div>
                  {(() => {
                    const ghUrl = buildGitHubBlobUrl({
                      repositoryUrl: currentMeta?.repo.repository_url,
                      ref: analysis?.commit_sha || currentMeta?.repo.default_branch,
                      filePath: activeFinding.file_path,
                      lineStart: activeFinding.line_start,
                      lineEnd: activeFinding.line_end,
                    });
                    if (!ghUrl) return null;
                    return (
                      <a
                        href={ghUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-border bg-surface px-2.5 py-1 font-sans text-[11.5px] font-medium text-fg transition-colors hover:border-brand/50 hover:text-brand"
                      >
                        <ExternalLink className="h-3 w-3" />
                        Open on GitHub
                      </a>
                    );
                  })()}
                </div>

                <section className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-fg-muted">
                      Explanation
                    </h3>
                    <div className="inline-flex rounded-md border border-border bg-surface-2 p-0.5 text-[11px]">
                      {(["simple", "technical"] as const).map((lvl) => (
                        <button
                          key={lvl}
                          type="button"
                          onClick={() => setExplanationLevel(lvl)}
                          className={cn(
                            "rounded px-2 py-0.5 font-medium transition-colors cursor-pointer",
                            explanationLevel === lvl
                              ? "bg-surface text-fg shadow-xs"
                              : "text-fg-muted hover:text-fg",
                          )}
                        >
                          {lvl === "simple" ? "Simple" : "Technical"}
                        </button>
                      ))}
                    </div>
                  </div>
                  <p className="text-fg-secondary leading-relaxed">
                    {explanationLevel === "simple"
                      ? activeFinding.simple_explanation || activeFinding.description
                      : activeFinding.technical_explanation || activeFinding.description}
                  </p>
                  {activeFinding.detection_sources && activeFinding.detection_sources.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      <span className="text-[10.5px] uppercase tracking-wider text-fg-muted">
                        Sources ({activeFinding.corroboration_count ?? 1} independent):
                      </span>
                      {activeFinding.detection_sources.map((src) => (
                        <span
                          key={src}
                          className="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-fg-secondary"
                        >
                          {src}
                        </span>
                      ))}
                    </div>
                  )}
                  {activeFinding.validation_decision && (
                    <p className="text-[11px] font-mono text-fg-muted">
                      Validation decision: {activeFinding.validation_decision}
                    </p>
                  )}
                </section>

                {activeFinding.impact && (
                  <section>
                    <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-fg-muted mb-1">
                      Potential Impact
                    </h3>
                    <p className="text-fg-secondary leading-relaxed">{activeFinding.impact}</p>
                  </section>
                )}

                {activeFinding.evidence && (
                  <section>
                    <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-fg-muted mb-1">
                      Evidence
                    </h3>
                    <pre className="overflow-x-auto rounded-md border border-border bg-bg p-3 font-mono text-[12px] text-fg">
                      {activeFinding.evidence}
                    </pre>
                  </section>
                )}

                {activeFinding.recommended_fix && (
                  <section>
                    <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-fg-muted mb-1">
                      Recommended Correction
                    </h3>
                    <p className="text-fg-secondary leading-relaxed">{activeFinding.recommended_fix}</p>
                  </section>
                )}

                {explanation && (
                  <section className="rounded-md border border-brand/30 bg-brand-subtle/20 p-3.5 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-brand">
                        <Sparkles className="h-3.5 w-3.5" />
                        {explanation.used_llm ? "LLM Explanation" : "Structured Explanation"}
                      </span>
                      <span className="font-mono text-[10.5px] text-fg-muted">
                        {explanation.used_llm ? `${explanation.tokens_used} tokens` : "deterministic"}
                      </span>
                    </div>
                    <p className="text-[12.5px] text-fg">{explanation.root_cause}</p>
                    <ul className="list-disc pl-4 space-y-1 text-[12px] text-fg-secondary">
                      {explanation.suggested_fix_steps.map((s, idx) => (
                        <li key={`${idx}-${s.slice(0, 24)}`}>{s}</li>
                      ))}
                    </ul>
                    <p className="text-[11px] text-fg-muted">{explanation.confidence_note}</p>
                  </section>
                )}
              </div>

              <div className="border-t border-border bg-surface-2/40 px-5 py-3 space-y-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[10.5px] uppercase tracking-wider text-fg-muted mr-1">Feedback:</span>
                  {(["FALSE_POSITIVE", "ACCEPTED_RISK", "RESOLVED", "OPEN"] as const).map((st) => (
                    <button
                      key={st}
                      type="button"
                      disabled={updatingFeedback || activeFinding.status === st}
                      onClick={() => handleFeedback(activeFinding, st)}
                      className={cn(
                        "rounded border px-2 py-0.5 text-[10.5px] font-medium transition-colors cursor-pointer disabled:opacity-45",
                        activeFinding.status === st
                          ? "border-brand bg-brand-subtle text-brand"
                          : "border-border bg-surface text-fg-secondary hover:text-fg",
                      )}
                    >
                      {st === "FALSE_POSITIVE"
                        ? "False Positive"
                        : st === "ACCEPTED_RISK"
                          ? "Accept Risk"
                          : st === "RESOLVED"
                            ? "Resolved"
                            : "Reopen"}
                    </button>
                  ))}
                </div>
                {isGitHubRepo && (createdIssues[activeFinding.id]?.issue_url || autoPrResults[activeFinding.id]?.pull_request_url) && (
                  <section className="space-y-2">
                    {createdIssues[activeFinding.id]?.issue_url && (
                      <div className="flex items-center justify-between gap-2 rounded-md border border-success/40 bg-success/10 px-3 py-2 text-[12px]">
                        <span className="inline-flex items-center gap-1.5 font-medium text-success">
                          <CircleDot className="h-3.5 w-3.5" />
                          Issue #{createdIssues[activeFinding.id].issue_number} created
                        </span>
                        <a
                          href={createdIssues[activeFinding.id].issue_url!}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-medium text-fg hover:underline"
                        >
                          View on GitHub <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    )}
                    {autoPrResults[activeFinding.id]?.pull_request_url && (
                      <div className="flex items-center justify-between gap-2 rounded-md border border-brand/40 bg-brand-subtle/20 px-3 py-2 text-[12px]">
                        <span className="inline-flex items-center gap-1.5 font-medium text-brand">
                          <GitPullRequest className="h-3.5 w-3.5" />
                          PR #{autoPrResults[activeFinding.id].pull_request_number} opened ({autoPrResults[activeFinding.id].branch_name})
                        </span>
                        <a
                          href={autoPrResults[activeFinding.id].pull_request_url!}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-medium text-fg hover:underline"
                        >
                          Open PR <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    )}
                  </section>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handleExplain(activeFinding)}
                    loading={loadingExplain}
                  >
                    {!loadingExplain && <BrainCircuit className="h-3.5 w-3.5" />}
                    Explain
                  </Button>
                  {isGitHubRepo && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => void handleCreateIssue(activeFinding)}
                      loading={creatingIssue}
                    >
                      {!creatingIssue && <CircleDot className="h-3.5 w-3.5" />}
                      Create Issue
                    </Button>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {activeFinding.validation_status === "PASSED" && (
                    <span className="inline-flex items-center gap-1 text-[11.5px] text-success">
                      <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                    </span>
                  )}
                  <Button
                    variant={isGitHubRepo ? "secondary" : "primary"}
                    size="sm"
                    onClick={() => handleGenerateFix(activeFinding)}
                    loading={generatingFix}
                  >
                    {!generatingFix && <WandSparkles className="h-3.5 w-3.5" />}
                    Generate Fix
                  </Button>
                  {isGitHubRepo && (
                    <Button
                      size="sm"
                      onClick={() => setAutoPrConfirmFinding(activeFinding)}
                      loading={creatingAutoPr}
                    >
                      {!creatingAutoPr && <GitPullRequest className="h-3.5 w-3.5" />}
                      Fix &amp; Open PR
                    </Button>
                  )}
                </div>
                </div>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Batch Create GitHub Issues Dialog */}
      <Dialog
        open={batchIssueOpen}
        onClose={() => setBatchIssueOpen(false)}
        title="Create GitHub Issues"
        description={`Open GitHub issues automatically for open findings in ${currentMeta?.repo.repository_name ?? "this repository"}.`}
        footer={
          <>
            <Button variant="outline" onClick={() => setBatchIssueOpen(false)}>Close</Button>
            {!batchResult && (
              <Button loading={batchCreating} onClick={() => void handleBatchCreateIssues()}>
                <CircleDot className="h-3.5 w-3.5" />
                {githubConnected ? "Create Issues on GitHub" : "Connect GitHub"}
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-3 text-[12.5px]">
          {!githubConnected && (
            <div className="rounded-md border border-medium/40 bg-medium/10 px-3 py-2 text-fg">
              Link your GitHub account on the <Link href="/github" className="font-medium text-brand hover:underline">GitHub page</Link> first.
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="batch-min-sev" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
                Minimum Severity
              </label>
              <select
                id="batch-min-sev"
                value={batchMinSeverity}
                disabled={Boolean(batchResult)}
                onChange={(e) => setBatchMinSeverity(e.target.value as "CRITICAL" | "HIGH" | "MEDIUM")}
                className="h-9 w-full rounded-md border border-border bg-surface-2 px-2.5 text-[12.5px] text-fg disabled:opacity-60"
              >
                <option value="CRITICAL">Critical only</option>
                <option value="HIGH">High &amp; Critical</option>
                <option value="MEDIUM">Medium, High &amp; Critical</option>
              </select>
            </div>
            <div>
              <label htmlFor="batch-max-iss" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
                Max Issues
              </label>
              <input
                id="batch-max-iss"
                type="number"
                min={1}
                max={25}
                disabled={Boolean(batchResult)}
                value={batchMaxIssues}
                onChange={(e) => setBatchMaxIssues(Math.min(25, Math.max(1, Number(e.target.value) || 1)))}
                className="h-9 w-full rounded-md border border-border bg-surface-2 px-2.5 font-mono text-[12.5px] text-fg disabled:opacity-60"
              />
            </div>
          </div>
          {batchResult && (
            <div className="space-y-1.5 rounded-md border border-success/40 bg-success/10 p-3">
              <div className="font-medium text-success">
                Created {batchResult.created_count} issue(s) on {batchResult.owner}/{batchResult.repo}
                {batchResult.skipped_count > 0 ? ` (${batchResult.skipped_count} skipped by cap)` : ""}
              </div>
              <ul className="max-h-40 overflow-y-auto space-y-1 text-[11.5px]">
                {batchResult.issues.map((iss) => (
                  <li key={iss.finding_id} className="flex items-center justify-between gap-2">
                    <span className="truncate text-fg-secondary">#{iss.issue_number} {iss.title}</span>
                    {iss.issue_url && (
                      <a
                        href={iss.issue_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="shrink-0 text-brand hover:underline"
                      >
                        Open
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </Dialog>

      {/* Auto-Fix & Open PR Confirm Dialog */}
      <Dialog
        open={Boolean(autoPrConfirmFinding)}
        onClose={() => setAutoPrConfirmFinding(null)}
        title="Auto-Fix & Open Pull Request"
        description="CodeSentinel AI will generate a syntax-verified fix, push it to a new branch, and open a Pull Request on GitHub."
        footer={
          <>
            <Button variant="outline" onClick={() => setAutoPrConfirmFinding(null)}>Cancel</Button>
            <Button
              loading={creatingAutoPr}
              onClick={() => autoPrConfirmFinding && void handleAutoFixAndPr(autoPrConfirmFinding)}
            >
              <GitPullRequest className="h-3.5 w-3.5" />
              {githubConnected ? "Generate Fix & Open PR" : "Connect GitHub"}
            </Button>
          </>
        }
      >
        {autoPrConfirmFinding && (
          <div className="space-y-2 text-[12.5px] text-fg-secondary">
            <p className="font-medium text-fg">{autoPrConfirmFinding.title}</p>
            <p className="font-mono text-[11.5px]">
              {autoPrConfirmFinding.file_path}:{autoPrConfirmFinding.line_start}
            </p>
            <p>
              Target base branch (<code className="font-mono text-fg">{currentMeta?.repo.default_branch ?? "main"}</code>) will{" "}
              <strong>not</strong> be modified directly — changes go to branch{" "}
              <code className="font-mono text-brand">codesentinel/fix-{autoPrConfirmFinding.id.slice(0, 8)}</code>.
            </p>
          </div>
        )}
      </Dialog>
    </motion.div>
  );
}

export default function FindingsPage() {
  return (
    <Suspense fallback={<div className="text-[13px] text-fg-muted">Loading findings...</div>}>
      <FindingsInner />
    </Suspense>
  );
}
