"use client";

import * as React from "react";
import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { motion } from "framer-motion";
import {
  CheckCircle2,
  ExternalLink,
  Eye,
  GitBranch,
  GitPullRequest,
  MessageSquareCode,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  AnalysisSummary,
  CreatePullRequestResponse,
  GitHubConnectionResponse,
  GitHubRemoteRepo,
  GitHubStatus,
  Patch,
  PullRequestReviewResponse,
  Repository,
} from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Dialog } from "@/components/ui/Dialog";
import { SeverityBadge } from "@/components/findings/SeverityBadge";
import { GitHubConnectCard } from "@/components/github/GitHubConnectCard";
import { useApp } from "@/components/layout/AppProvider";

function GitHubInner() {
  const searchParams = useSearchParams();
  const { toast } = useApp();

  const [ghStatus, setGhStatus] = React.useState<GitHubStatus | null>(null);
  const [ghConnection, setGhConnection] = React.useState<GitHubConnectionResponse | null>(null);
  const [linkedRepos, setLinkedRepos] = React.useState<GitHubRemoteRepo[]>([]);
  const [analyses, setAnalyses] = React.useState<Array<{ repo: Repository; job: AnalysisSummary }>>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = React.useState("");
  const [approvedPatches, setApprovedPatches] = React.useState<Patch[]>([]);

  const [owner, setOwner] = React.useState("");
  const [repoName, setRepoName] = React.useState("");
  const [baseBranch, setBaseBranch] = React.useState("main");
  const [branchName, setBranchName] = React.useState("");
  const [title, setTitle] = React.useState("");
  const [body, setBody] = React.useState("");

  const [previewResult, setPreviewResult] = React.useState<CreatePullRequestResponse | null>(null);
  const [createdResult, setCreatedResult] = React.useState<CreatePullRequestResponse | null>(null);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);

  // Automated PR diff reviewer state
  const [revOwner, setRevOwner] = React.useState("");
  const [revRepo, setRevRepo] = React.useState("");
  const [revNumber, setRevNumber] = React.useState("1");
  const [postComments, setPostComments] = React.useState(false);
  const [reviewingPr, setReviewingPr] = React.useState(false);
  const [reviewResult, setReviewResult] = React.useState<PullRequestReviewResponse | null>(null);

  React.useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const [gh, conn, repos] = await Promise.all([
          api.getGitHubStatus(),
          api.getGitHubConnection(),
          api.listRepositories(),
        ]);
        if (!mounted) return;
        setGhStatus(gh);
        setGhConnection(conn);
        if (conn.connected) {
          api.listLinkedGitHubRepos().then((list) => {
            if (mounted) setLinkedRepos(list);
          }).catch(() => undefined);
        }
        const list: Array<{ repo: Repository; job: AnalysisSummary }> = [];
        for (const r of repos) {
          const jobs = await api.listRepositoryAnalyses(r.id);
          list.push(...jobs.map((job) => ({ repo: r, job })));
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
      } catch {
        // leave empty
      }
    })();
    return () => {
      mounted = false;
    };
  }, [searchParams]);

  React.useEffect(() => {
    if (!selectedAnalysisId) return;
    let mounted = true;
    // Always clear previous analysis preview/created PR banners when switching analyses.
    setPreviewResult(null);
    setCreatedResult(null);
    const selectedMeta = analyses.find((a) => a.job.id === selectedAnalysisId);
    if (selectedMeta) {
      setBaseBranch(selectedMeta.repo.default_branch);
      const url = selectedMeta.repo.repository_url?.trim() ?? "";
      let parsedOwner = "";
      let parsedRepo = "";
      const sshMatch = url.match(/^git@github\.com:([^/]+)\/(.+?)(?:\.git)?\/?$/i);
      if (sshMatch) {
        parsedOwner = sshMatch[1];
        parsedRepo = sshMatch[2];
      } else if (url) {
        try {
          const parsed = new URL(url);
          if (parsed.hostname.toLowerCase() === "github.com") {
            const parts = parsed.pathname.split("/").filter(Boolean);
            if (parts.length >= 2) {
              parsedOwner = parts[0];
              parsedRepo = parts[1].replace(/\.git$/i, "");
            }
          }
        } catch {
          // ignore non-URL values
        }
      }
      setOwner(parsedOwner);
      setRepoName(parsedRepo);
      setRevOwner(parsedOwner);
      setRevRepo(parsedRepo);
    }
    api
      .listPatches(selectedAnalysisId, "APPROVED")
      .then((items) => {
        if (!mounted) return;
        setApprovedPatches(items);
        setBranchName(`codesentinel/fixes-${selectedAnalysisId.slice(0, 8)}`);
        setTitle(`CodeSentinel AI: Apply ${items.length} approved fix(es)`);
        const lines = [
          "Automated Pull Request generated by **CodeSentinel AI** with human-approved fixes.",
          "",
          "### Approved Changes",
          ...items.map(
            (p) => `- \`${p.file_path}:${p.line_start}\` — ${p.title} (validation: \`${p.validation_status}\`)`,
          ),
        ];
        setBody(lines.join("\n"));
      })
      .catch(() => {
        if (mounted) setApprovedPatches([]);
      });
    return () => {
      mounted = false;
    };
  }, [selectedAnalysisId, analyses]);

  const submitPr = async (dryRun: boolean) => {
    if (!selectedAnalysisId) return;
    if (!owner.trim() || !repoName.trim()) {
      toast({
        tone: "error",
        title: "Repository details required",
        description: "Enter GitHub owner and repository name.",
      });
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.createPullRequest(selectedAnalysisId, {
        owner: owner.trim(),
        repo: repoName.trim(),
        base_branch: baseBranch.trim() || "main",
        branch_name: branchName.trim() || undefined,
        title: title.trim() || undefined,
        body: body.trim() || undefined,
        dry_run: dryRun,
      });
      if (dryRun) {
        setPreviewResult(res);
        toast({ tone: "info", title: "PR preview generated", description: `${res.files_changed} file(s) staged.` });
      } else {
        setCreatedResult(res);
        setConfirmOpen(false);
        toast({
          tone: "success",
          title: `Pull Request #${res.pull_request_number} created`,
          description: res.branch_name,
        });
      }
    } catch (err) {
      toast({
        tone: "error",
        title: dryRun ? "Preview failed" : "PR creation failed",
        description: err instanceof ApiError ? err.message : "GitHub API error.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleReviewPr = async (e: React.FormEvent) => {
    e.preventDefault();
    const prNum = Number(revNumber);
    if (!Number.isInteger(prNum) || prNum < 1) {
      toast({
        tone: "error",
        title: "Invalid PR number",
        description: "Enter a whole number >= 1.",
      });
      return;
    }
    setReviewingPr(true);
    setReviewResult(null);
    try {
      const res = await api.reviewPullRequest({
        owner: revOwner.trim(),
        repo: revRepo.trim(),
        pull_number: prNum,
        post_comments: postComments && Boolean(ghStatus?.token_configured),
      });
      setReviewResult(res);
      toast({ tone: "success", title: "PR review completed", description: res.summary });
    } catch (err) {
      toast({
        tone: "error",
        title: "PR review failed",
        description: err instanceof ApiError ? err.message : "Could not review pull request.",
      });
    } finally {
      setReviewingPr(false);
    }
  };

  const distinctFiles = new Set(approvedPatches.map((p) => p.file_path)).size;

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
            GitHub Integration
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Open Pull Requests from human-approved fixes or run automated inline PR reviews.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone={ghStatus?.token_configured ? "success" : "neutral"}>
            Token: {ghStatus?.token_configured ? "Configured" : "Not Set"}
          </Badge>
          <Badge tone={ghStatus?.webhook_secret_configured ? "success" : "neutral"}>
            Webhook: {ghStatus?.webhook_secret_configured ? "Protected" : "Not Set"}
          </Badge>
        </div>
      </div>

      <GitHubConnectCard
        connection={ghConnection}
        onChange={(next) => {
          setGhConnection(next);
          api.getGitHubStatus().then(setGhStatus).catch(() => undefined);
          if (next.connected) {
            api.listLinkedGitHubRepos().then(setLinkedRepos).catch(() => setLinkedRepos([]));
          } else {
            setLinkedRepos([]);
          }
        }}
        compact
      />

      {/* Create Pull Request Section */}
      <div className="rounded-lg border border-border bg-surface p-5 space-y-5">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-[16px] font-semibold text-fg flex items-center gap-2">
              <GitPullRequest className="h-4 w-4 text-brand" />
              Create Pull Request
            </h2>
            <p className="text-[12px] text-fg-secondary">
              Only patches explicitly approved in Code Review are eligible. Base branches are never written to directly.
            </p>
          </div>
          <select
            value={selectedAnalysisId}
            onChange={(e) => setSelectedAnalysisId(e.target.value)}
            aria-label="Select analysis"
            className="h-9 rounded-md border border-border bg-surface-2 px-3 text-[12.5px] text-fg cursor-pointer"
          >
            {analyses.map((a) => (
              <option key={a.job.id} value={a.job.id}>
                {a.repo.repository_name} · {a.job.id.slice(0, 8)}
              </option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-md border border-border bg-surface-2/60 p-3">
            <div className="text-[11px] text-fg-muted">Accepted Patches</div>
            <div className="mt-1 font-mono text-[20px] font-semibold text-fg">{approvedPatches.length}</div>
          </div>
          <div className="rounded-md border border-border bg-surface-2/60 p-3">
            <div className="text-[11px] text-fg-muted">Modified Files</div>
            <div className="mt-1 font-mono text-[20px] font-semibold text-fg">{distinctFiles}</div>
          </div>
          <div className="rounded-md border border-border bg-surface-2/60 p-3">
            <div className="text-[11px] text-fg-muted">Base Branch</div>
            <div className="mt-1 font-mono text-[14px] font-medium text-fg truncate">{baseBranch || "main"}</div>
          </div>
          <div className="rounded-md border border-border bg-surface-2/60 p-3">
            <div className="text-[11px] text-fg-muted">Source Branch</div>
            <div className="mt-1 font-mono text-[13px] font-medium text-brand truncate">{branchName || "—"}</div>
          </div>
        </div>

        {approvedPatches.length === 0 && (
          <div className="rounded-md border border-dashed border-border bg-surface-2/30 px-4 py-3 text-[12.5px] text-fg-secondary flex items-center justify-between gap-3">
            <span>No patches have been approved for this analysis yet.</span>
            <Link href={`/review?analysisId=${selectedAnalysisId}`}>
              <Button size="sm" variant="secondary">Review Patches</Button>
            </Link>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <div>
            <label htmlFor="gh-owner" className="mb-1 block text-[12px] font-medium text-fg">Owner</label>
            <input
              id="gh-owner"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              placeholder="repository owner"
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-repo" className="mb-1 block text-[12px] font-medium text-fg">Repository</label>
            <input
              id="gh-repo"
              value={repoName}
              onChange={(e) => setRepoName(e.target.value)}
              placeholder="repository name"
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-base" className="mb-1 block text-[12px] font-medium text-fg">Base Branch</label>
            <input
              id="gh-base"
              value={baseBranch}
              onChange={(e) => setBaseBranch(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-head" className="mb-1 block text-[12px] font-medium text-fg">Fix Branch</label>
            <input
              id="gh-head"
              value={branchName}
              onChange={(e) => setBranchName(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
        </div>

        <div className="space-y-3">
          <div>
            <label htmlFor="pr-title" className="mb-1 block text-[12px] font-medium text-fg">Pull Request Title</label>
            <input
              id="pr-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 text-[13px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="pr-body" className="mb-1 block text-[12px] font-medium text-fg">Description (Markdown)</label>
            <textarea
              id="pr-body"
              rows={5}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              className="w-full rounded-md border border-border bg-surface-2 p-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-[11.5px] text-fg-muted">
            {!ghStatus?.token_configured
              ? "GitHub account not linked — connect above to create PRs. Preview Pull Request (dry-run) works right away."
              : approvedPatches.length === 0
                ? "Approve at least one patch in Code Review to enable PR creation."
                : "Ready to open a Pull Request on a separate fix branch."}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              disabled={approvedPatches.length === 0}
              loading={submitting}
              onClick={() => void submitPr(true)}
            >
              <Eye className="h-3.5 w-3.5" />
              Preview Pull Request
            </Button>
            <Button
              disabled={approvedPatches.length === 0 || !ghStatus?.token_configured}
              onClick={() => {
                if (!owner.trim() || !repoName.trim()) {
                  toast({
                    tone: "error",
                    title: "Repository details required",
                    description: "Enter GitHub owner and repository name before creating a PR.",
                  });
                  return;
                }
                setConfirmOpen(true);
              }}
            >
              <GitPullRequest className="h-3.5 w-3.5" />
              Create Pull Request
            </Button>
          </div>
        </div>

        {previewResult && (
          <div className="rounded-md border border-brand/30 bg-brand-subtle/15 p-4 space-y-2 text-[12.5px]">
            <div className="font-medium text-brand inline-flex items-center gap-1.5">
              <GitBranch className="h-3.5 w-3.5" />
              Dry-Run Preview: {previewResult.branch_name} &rarr; {previewResult.base_branch}
            </div>
            <ul className="list-disc pl-5 space-y-1 text-fg-secondary font-mono text-[11.5px]">
              {previewResult.changes.map((c) => (
                <li key={c.patch_id}>
                  {c.file_path} — {c.finding_title}
                </li>
              ))}
            </ul>
          </div>
        )}

        {createdResult && createdResult.pull_request_url && (
          <div className="rounded-md border border-success/40 bg-success/10 p-4 flex flex-wrap items-center justify-between gap-2 text-[13px]">
            <div className="flex items-center gap-2 text-success font-medium">
              <CheckCircle2 className="h-4 w-4" />
              PR #{createdResult.pull_request_number} opened on {createdResult.branch_name}
            </div>
            <a
              href={createdResult.pull_request_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-fg hover:underline"
            >
              Open on GitHub <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
        )}
      </div>

      {/* Automated PR Diff Reviewer */}
      <form onSubmit={handleReviewPr} className="rounded-lg border border-border bg-surface p-5 space-y-4">
        <div>
          <h2 className="text-[16px] font-semibold text-fg flex items-center gap-2">
            <MessageSquareCode className="h-4 w-4 text-brand" />
            Automated Pull Request Diff Reviewer
          </h2>
          <p className="text-[12px] text-fg-secondary">
            Scans only added/modified lines in an open GitHub PR and generates inline review comments.
          </p>
        </div>

        {ghConnection?.connected && linkedRepos.length > 0 && (
          <div className="space-y-1">
            <label htmlFor="gh-rev-select" className="block text-[11.5px] font-medium text-fg-muted">
              Select from linked GitHub repositories
            </label>
            <select
              id="gh-rev-select"
              value={revOwner && revRepo ? `${revOwner}/${revRepo}` : ""}
              onChange={(e) => {
                const chosen = linkedRepos.find((r) => r.full_name === e.target.value);
                if (chosen) {
                  setRevOwner(chosen.owner);
                  setRevRepo(chosen.name);
                  setOwner(chosen.owner);
                  setRepoName(chosen.name);
                  setBaseBranch(chosen.default_branch);
                }
              }}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg cursor-pointer"
            >
              <option value="">Choose a repository...</option>
              {linkedRepos.map((r) => (
                <option key={r.id} value={r.full_name}>
                  {r.full_name} ({r.private ? "private" : "public"})
                </option>
              ))}
            </select>
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <input
            value={revOwner}
            onChange={(e) => setRevOwner(e.target.value)}
            placeholder="owner"
            required
            className="h-9 rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg"
          />
          <input
            value={revRepo}
            onChange={(e) => setRevRepo(e.target.value)}
            placeholder="repository"
            required
            className="h-9 rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg"
          />
          <input
            type="number"
            min={1}
            value={revNumber}
            onChange={(e) => setRevNumber(e.target.value)}
            placeholder="PR #"
            required
            className="h-9 rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg"
          />
          <Button type="submit" variant="secondary" loading={reviewingPr}>
            Analyze PR Diff
          </Button>
        </div>

        <label className="inline-flex items-center gap-2 text-[12px] text-fg-secondary cursor-pointer">
          <input
            type="checkbox"
            checked={postComments}
            onChange={(e) => setPostComments(e.target.checked)}
            disabled={!ghStatus?.token_configured}
            className="accent-brand"
          />
          Post inline comments to GitHub (requires a linked GitHub account)
        </label>

        {reviewResult && (
          <div className="space-y-2 border-t border-border pt-4">
            <p className="text-[13px] font-medium text-fg">{reviewResult.summary}</p>
            {reviewResult.comments.map((c, idx) => (
              <div key={`${c.path}-${c.line}-${idx}`} className="rounded-md border border-border bg-surface-2/50 p-3 space-y-1">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={c.severity as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"} />
                  <span className="font-mono text-[11.5px] text-fg-secondary">{c.path}:{c.line}</span>
                </div>
                <p className="text-[12.5px] font-medium text-fg">{c.title}</p>
              </div>
            ))}
          </div>
        )}
      </form>

      <Dialog
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title="Confirm Pull Request Creation"
        description={`This will create branch '${branchName}' from '${baseBranch}' and commit ${approvedPatches.length} approved patch(es).`}
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirmOpen(false)}>Cancel</Button>
            <Button loading={submitting} onClick={() => void submitPr(false)}>
              Create Pull Request
            </Button>
          </>
        }
      >
        <p>Your base branch (<code className="font-mono text-fg">{baseBranch}</code>) will not be modified directly.</p>
      </Dialog>
    </motion.div>
  );
}

export default function GitHubPage() {
  return (
    <Suspense fallback={<div className="text-[13px] text-fg-muted">Loading GitHub integration...</div>}>
      <GitHubInner />
    </Suspense>
  );
}
