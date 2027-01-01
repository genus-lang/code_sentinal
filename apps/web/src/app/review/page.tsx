"use client";

import * as React from "react";
import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { motion } from "framer-motion";
import {
  CheckCircle2,
  Edit3,
  FileCode2,
  GitPullRequest,
  Play,
  Save,
  ShieldCheck,
  WandSparkles,
  XCircle,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { AnalysisSummary, Patch, PatchValidationReport, Repository, TestResult } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Dialog } from "@/components/ui/Dialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { Skeleton } from "@/components/ui/Skeleton";
import { SeverityBadge } from "@/components/findings/SeverityBadge";
import { CodeDiffViewer } from "@/components/code-review/CodeDiffViewer";
import { useApp } from "@/components/layout/AppProvider";
import { cn } from "@/lib/utils";

function ReviewInner() {
  const searchParams = useSearchParams();
  const { toast } = useApp();

  const [analyses, setAnalyses] = React.useState<Array<{ repo: Repository; job: AnalysisSummary }>>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = React.useState("");
  const [patches, setPatches] = React.useState<Patch[]>([]);
  const [selectedPatchId, setSelectedPatchId] = React.useState("");
  const [testResults, setTestResults] = React.useState<TestResult[]>([]);
  const [latestReport, setLatestReport] = React.useState<PatchValidationReport | null>(null);
  const [loading, setLoading] = React.useState(true);

  const [editing, setEditing] = React.useState(false);
  const [draftCode, setDraftCode] = React.useState("");
  const [savingEdit, setSavingEdit] = React.useState(false);
  const [validating, setValidating] = React.useState(false);
  const [generatingBatch, setGeneratingBatch] = React.useState(false);
  const [confirmAction, setConfirmAction] = React.useState<"approve" | "reject" | null>(null);
  const [decisionNote, setDecisionNote] = React.useState("");
  const [submittingDecision, setSubmittingDecision] = React.useState(false);
  const [fileSearch, setFileSearch] = React.useState("");

  React.useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const repos = await api.listRepositories();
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

  const patchLoadSeqRef = React.useRef(0);
  const selectedPatchIdRef = React.useRef("");
  React.useEffect(() => {
    selectedPatchIdRef.current = selectedPatchId;
  }, [selectedPatchId]);

  const loadPatches = React.useCallback(
    async (aId: string, preferredPatchId?: string | null) => {
      const seq = ++patchLoadSeqRef.current;
      setLoading(true);
      try {
        const items = await api.listPatches(aId);
        if (seq !== patchLoadSeqRef.current) return;
        setPatches(items);
        if (preferredPatchId && items.some((p) => p.id === preferredPatchId)) {
          setSelectedPatchId(preferredPatchId);
        } else if (items.length > 0) {
          setSelectedPatchId(items[0].id);
        } else {
          setSelectedPatchId("");
        }
      } catch (err) {
        if (seq !== patchLoadSeqRef.current) return;
        setPatches([]);
        setSelectedPatchId("");
        toast({
          tone: "error",
          title: "Could not load patches",
          description: err instanceof ApiError ? err.message : "Backend API error.",
        });
      } finally {
        if (seq === patchLoadSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [toast],
  );

  React.useEffect(() => {
    if (!selectedAnalysisId) return;
    void loadPatches(selectedAnalysisId, searchParams.get("patchId"));
  }, [selectedAnalysisId, searchParams, loadPatches]);

  const activePatch = patches.find((p) => p.id === selectedPatchId) ?? null;
  const activePatchId = activePatch?.id ?? "";
  const activePatchModifiedCode = activePatch?.modified_code ?? "";

  React.useEffect(() => {
    setEditing(false);
    setLatestReport(null);
    if (!activePatchId) {
      setTestResults([]);
      setDraftCode("");
      return;
    }
    let active = true;
    setDraftCode(activePatchModifiedCode);
    api
      .getPatchValidationResults(activePatchId)
      .then((rows) => {
        if (active) setTestResults(rows);
      })
      .catch(() => {
        if (active) setTestResults([]);
      });
    return () => {
      active = false;
    };
    // Only reset editor & validation report when switching to a different patch ID.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activePatchId]);

  const handleBatchGenerate = async () => {
    if (!selectedAnalysisId) return;
    setGeneratingBatch(true);
    try {
      const res = await api.batchGenerateFixes(selectedAnalysisId, {
        use_llm: false,
        max_patches: 20,
      });
      toast({
        tone: "success",
        title: "Candidate fixes generated",
        description: `Created ${res.generated_count} patch(es) (${res.skipped_count} skipped).`,
      });
      await loadPatches(selectedAnalysisId);
    } catch (err) {
      toast({
        tone: "error",
        title: "Batch generation failed",
        description: err instanceof ApiError ? err.message : "Could not generate patches.",
      });
    } finally {
      setGeneratingBatch(false);
    }
  };

  const handleValidate = async () => {
    if (!activePatch) return;
    const targetId = activePatch.id;
    setValidating(true);
    try {
      const report = await api.validatePatch(targetId);
      if (selectedPatchIdRef.current === targetId) {
        setLatestReport(report);
        setTestResults(report.test_results);
      }
      setPatches((prev) =>
        prev.map((p) =>
          p.id === targetId
            ? {
                ...p,
                validation_status: report.validation_status,
                syntax_check_passed: report.syntax_check_passed,
              }
            : p,
        ),
      );
      toast({
        tone: report.validation_status === "PASSED" ? "success" : "info",
        title: `Validation: ${report.validation_status}`,
        description: `Mode: ${report.sandbox_mode} · Regressions: ${report.regressions_detected}`,
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Validation failed",
        description: err instanceof ApiError ? err.message : "Validation error.",
      });
    } finally {
      setValidating(false);
    }
  };

  const handleSaveManualEdit = async () => {
    if (!activePatch) return;
    const targetId = activePatch.id;
    setSavingEdit(true);
    try {
      const updated = await api.updatePatch(targetId, draftCode);
      setPatches((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
      if (selectedPatchIdRef.current === targetId) {
        setEditing(false);
        setLatestReport(null);
        setTestResults([]);
      }
      toast({
        tone: updated.syntax_check_passed ? "success" : "error",
        title: updated.syntax_check_passed
          ? "Manual edit saved — re-validation required"
          : "Edit saved, but syntax check failed",
        description: "Previous validation and approval were cleared.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Save failed",
        description: err instanceof ApiError ? err.message : "Could not update patch.",
      });
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDecision = async () => {
    if (!activePatch || !confirmAction) return;
    setSubmittingDecision(true);
    try {
      const updated =
        confirmAction === "approve"
          ? await api.approvePatch(activePatch.id, decisionNote || undefined)
          : await api.rejectPatch(activePatch.id, decisionNote || undefined);
      setPatches((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
      toast({
        tone: confirmAction === "approve" ? "success" : "info",
        title: confirmAction === "approve" ? "Patch approved for PR" : "Patch rejected",
      });
      setConfirmAction(null);
      setDecisionNote("");
    } catch (err) {
      toast({
        tone: "error",
        title: "Action blocked",
        description: err instanceof ApiError ? err.message : "Could not save decision.",
      });
    } finally {
      setSubmittingDecision(false);
    }
  };

  const filteredPatches = patches.filter(
    (p) =>
      !fileSearch.trim() ||
      p.file_path.toLowerCase().includes(fileSearch.trim().toLowerCase()) ||
      p.title.toLowerCase().includes(fileSearch.trim().toLowerCase()),
  );

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-5"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
            Review Proposed Changes
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Examine diffs, validate in isolation, and approve fixes before opening a Pull Request.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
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
          <Button variant="secondary" loading={generatingBatch} onClick={handleBatchGenerate} disabled={!selectedAnalysisId}>
            <WandSparkles className="h-3.5 w-3.5" />
            Generate Safe Fixes
          </Button>
          <Link href={`/github?analysisId=${selectedAnalysisId}`}>
            <Button variant="outline">
              <GitPullRequest className="h-3.5 w-3.5" />
              Create PR
            </Button>
          </Link>
        </div>
      </div>

      {loading ? (
        <Skeleton className="h-[520px] w-full" />
      ) : patches.length === 0 ? (
        <EmptyState
          icon={WandSparkles}
          title="No candidate patches generated yet"
          description="Generate deterministic auto-fixes for this analysis, or open a specific finding to propose a targeted patch."
          action={
            <>
              <Button onClick={handleBatchGenerate} loading={generatingBatch} disabled={!selectedAnalysisId}>
                Generate Safe Fixes
              </Button>
              <Link href={`/findings?analysisId=${selectedAnalysisId}`}>
                <Button variant="outline">Browse Findings</Button>
              </Link>
            </>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[260px_1fr_320px]">
          {/* Left: File & patch explorer */}
          <div className="flex flex-col rounded-lg border border-border bg-surface overflow-hidden max-h-[680px]">
            <div className="border-b border-border p-2.5">
              <input
                value={fileSearch}
                onChange={(e) => setFileSearch(e.target.value)}
                placeholder="Filter patches..."
                className="h-8 w-full rounded-md border border-border bg-surface-2 px-2.5 text-[12px] text-fg placeholder:text-fg-muted focus:border-brand focus:outline-none"
              />
            </div>
            <div className="flex-1 overflow-y-auto divide-y divide-border">
              {filteredPatches.map((p) => {
                const active = p.id === selectedPatchId;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedPatchId(p.id)}
                    className={cn(
                      "w-full p-3 text-left transition-colors cursor-pointer",
                      active ? "bg-brand-subtle/35 border-l-2 border-l-brand" : "hover:bg-surface-2/60",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 truncate font-mono text-[11px] text-fg-secondary">
                        <FileCode2 className="h-3.5 w-3.5 shrink-0" />
                        {p.file_path}
                      </span>
                      <span
                        className={cn(
                          "h-2 w-2 rounded-full shrink-0",
                          p.status === "APPROVED"
                            ? "bg-success"
                            : p.status === "REJECTED"
                              ? "bg-critical"
                              : "bg-medium",
                        )}
                      />
                    </div>
                    <p className="mt-1 line-clamp-2 text-[12px] font-medium text-fg">{p.title}</p>
                    <div className="mt-1.5 flex items-center gap-1.5 text-[10.5px] font-mono text-fg-muted">
                      <span>L{p.line_start}</span>
                      <span>·</span>
                      <span>{p.validation_status}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Center: Side-by-side Diff Viewer */}
          <div className="min-w-0">
            {activePatch && (
              <CodeDiffViewer
                filePath={activePatch.file_path}
                originalCode={activePatch.original_code}
                modifiedCode={editing ? draftCode : activePatch.modified_code}
                editing={editing}
                onChangeModified={setDraftCode}
              />
            )}
          </div>

          {/* Right: Explanation, Validation & Review Actions */}
          {activePatch && (
            <div className="flex flex-col gap-4">
              <div className="rounded-lg border border-border bg-surface p-4 space-y-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={activePatch.severity} />
                  <Badge tone="neutral">{activePatch.strategy}</Badge>
                  <Badge
                    tone={
                      activePatch.status === "APPROVED"
                        ? "success"
                        : activePatch.status === "REJECTED"
                          ? "critical"
                          : "medium"
                    }
                  >
                    {activePatch.status}
                  </Badge>
                </div>
                <h2 className="text-[14px] font-semibold text-fg leading-snug">{activePatch.title}</h2>
                <div className="space-y-1.5 text-[12.5px] text-fg-secondary">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-muted">
                    Why this change?
                  </div>
                  <p className="leading-relaxed">
                    {activePatch.explanation || "Minimal targeted patch addressing the reported finding."}
                  </p>
                </div>
                <div className="flex items-center justify-between rounded border border-border bg-surface-2/60 px-3 py-2 text-[11.5px]">
                  <span className="text-fg-secondary">Syntax Verification</span>
                  <Badge tone={activePatch.syntax_check_passed ? "success" : "critical"}>
                    {activePatch.syntax_check_passed ? "Passed" : "Failed"}
                  </Badge>
                </div>
              </div>

              {/* Validation Panel */}
              <div className="rounded-lg border border-border bg-surface p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-fg">
                    <ShieldCheck className="h-4 w-4 text-brand" />
                    Validation Status
                  </div>
                  <Badge
                    tone={
                      activePatch.validation_status === "PASSED"
                        ? "success"
                        : activePatch.validation_status === "FAILED"
                          ? "critical"
                          : activePatch.validation_status === "PARTIAL"
                            ? "medium"
                            : "neutral"
                    }
                  >
                    {activePatch.validation_status}
                  </Badge>
                </div>

                {testResults.length === 0 ? (
                  <p className="text-[12px] text-fg-muted">
                    Not validated yet. Run isolated validation to compare original vs. proposed code.
                  </p>
                ) : (
                  <ul className="space-y-1.5">
                    {testResults.map((tr) => (
                      <li
                        key={tr.id}
                        className="rounded border border-border bg-surface-2/50 px-2.5 py-2 text-[11.5px]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-fg">{tr.test_name}</span>
                          <Badge
                            tone={
                              tr.execution_status === "PASS"
                                ? "success"
                                : tr.execution_status === "SKIPPED"
                                  ? "medium"
                                  : "critical"
                            }
                          >
                            {tr.execution_status}
                          </Badge>
                        </div>
                        {tr.error_message && (
                          <p className="mt-1 text-[11px] text-fg-muted">{tr.error_message}</p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}

                {latestReport && (
                  <p className="text-[11px] text-fg-muted leading-relaxed">
                    Sandbox: <span className="font-mono text-fg-secondary">{latestReport.sandbox_mode}</span> ·{" "}
                    {latestReport.uncertainty_note}
                  </p>
                )}

                <Button
                  className="w-full"
                  variant="secondary"
                  loading={validating}
                  onClick={handleValidate}
                >
                  <Play className="h-3.5 w-3.5" />
                  Validate Changes
                </Button>
              </div>

              {/* Action Buttons */}
              <div className="rounded-lg border border-border bg-surface p-4 space-y-2">
                {editing ? (
                  <div className="flex gap-2">
                    <Button className="flex-1" loading={savingEdit} onClick={handleSaveManualEdit}>
                      <Save className="h-3.5 w-3.5" />
                      Save Edit
                    </Button>
                    <Button
                      variant="outline"
                      onClick={() => {
                        setEditing(false);
                        setDraftCode(activePatch.modified_code);
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                ) : (
                  <>
                    <Button
                      className="w-full"
                      disabled={!activePatch.syntax_check_passed}
                      onClick={() => setConfirmAction("approve")}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Accept Fix
                    </Button>
                    <div className="grid grid-cols-2 gap-2">
                      <Button variant="danger" onClick={() => setConfirmAction("reject")}>
                        <XCircle className="h-3.5 w-3.5" />
                        Reject Fix
                      </Button>
                      <Button variant="outline" onClick={() => setEditing(true)}>
                        <Edit3 className="h-3.5 w-3.5" />
                        Edit Manually
                      </Button>
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Confirmation Dialog */}
      <Dialog
        open={confirmAction !== null}
        onClose={() => setConfirmAction(null)}
        title={confirmAction === "approve" ? "Accept Proposed Fix?" : "Reject Proposed Fix?"}
        description={
          confirmAction === "approve"
            ? "Approving marks this patch eligible for Pull Request creation. Your original repository remains untouched."
            : "Rejecting excludes this patch from Pull Request creation."
        }
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirmAction(null)}>
              Cancel
            </Button>
            <Button
              variant={confirmAction === "approve" ? "primary" : "danger"}
              loading={submittingDecision}
              onClick={handleDecision}
            >
              {confirmAction === "approve" ? "Confirm Approval" : "Confirm Rejection"}
            </Button>
          </>
        }
      >
        <label htmlFor="reviewer-note" className="mb-1.5 block text-[12px] font-medium text-fg">
          Reviewer Note (optional)
        </label>
        <textarea
          id="reviewer-note"
          rows={3}
          value={decisionNote}
          onChange={(e) => setDecisionNote(e.target.value)}
          placeholder="Add context for your team..."
          className="w-full rounded-md border border-border bg-surface-2 p-2.5 text-[12.5px] text-fg focus:border-brand focus:outline-none"
        />
      </Dialog>
    </motion.div>
  );
}

export default function ReviewPage() {
  return (
    <Suspense fallback={<div className="text-[13px] text-fg-muted">Loading code review...</div>}>
      <ReviewInner />
    </Suspense>
  );
}
