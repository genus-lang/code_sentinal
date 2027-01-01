"use client";

import * as React from "react";
import { Suspense } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { motion } from "framer-motion";
import {
  BrainCircuit,
  Bug,
  ChevronDown,
  ChevronRight,
  FolderGit2,
  Gauge,
  Info,
  Play,
  ShieldCheck,
  Trash2,
  WandSparkles,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  AnalysisConfig,
  AnalysisPlanPreviewResponse,
  Repository,
  ScanMode,
} from "@/lib/types";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { EmptyState } from "@/components/ui/EmptyState";
import { LLMProviderToggle } from "@/components/llm/LLMProviderToggle";
import { useApp } from "@/components/layout/AppProvider";
import { cn } from "@/lib/utils";

type FixPolicy = "review_only" | "suggest" | "suggest_and_validate";

function ConfigureAnalysisInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { toast } = useApp();

  const [repos, setRepos] = React.useState<Repository[]>([]);
  const [selectedRepoId, setSelectedRepoId] = React.useState<string>("");
  const [loadingRepos, setLoadingRepos] = React.useState(true);
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [progressLabel, setProgressLabel] = React.useState("");

  const [config, setConfig] = React.useState<AnalysisConfig>({
    scan_mode: "deep",
    enable_bug_detection: true,
    enable_static_analysis: true,
    enable_security_analysis: true,
    enable_dead_code_analysis: true,
    enable_optimization_analysis: true,
    enable_ai_auditing: true,
    use_llm: true,
    max_llm_files: 10,
    run_dependency_audits: false,
    use_cache: true,
  });
  const [planPreview, setPlanPreview] = React.useState<AnalysisPlanPreviewResponse | null>(null);
  const [loadingPlan, setLoadingPlan] = React.useState(false);
  const [fixPolicy, setFixPolicy] = React.useState<FixPolicy>("review_only");

  React.useEffect(() => {
    let active = true;
    api
      .listRepositories()
      .then((list) => {
        if (!active) return;
        setRepos(list);
        const paramId = searchParams.get("repoId");
        if (paramId && list.some((r) => r.id === paramId)) {
          setSelectedRepoId(paramId);
        } else if (list.length > 0) {
          setSelectedRepoId(list[0].id);
        }
      })
      .catch(() => {
        // leave empty
      })
      .finally(() => {
        if (active) setLoadingRepos(false);
      });
    return () => {
      active = false;
    };
  }, [searchParams]);

  React.useEffect(() => {
    if (!selectedRepoId) {
      setPlanPreview(null);
      return;
    }
    let active = true;
    const timer = setTimeout(() => {
      setLoadingPlan(true);
      api
        .previewAnalysisPlan(selectedRepoId, config)
        .then((res) => {
          if (active) setPlanPreview(res);
        })
        .catch(() => {
          if (active) setPlanPreview(null);
        })
        .finally(() => {
          if (active) setLoadingPlan(false);
        });
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [selectedRepoId, config]);

  const selectedRepo = repos.find((r) => r.id === selectedRepoId) ?? null;

  const toggle = (key: keyof AnalysisConfig) => {
    setConfig((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const modules: Array<{
    key: keyof AnalysisConfig;
    title: string;
    desc: string;
    icon: React.ComponentType<{ className?: string }>;
    note?: string;
  }> = [
    {
      key: "enable_bug_detection",
      title: "Bug Detection",
      desc: "Identify logical errors, runtime exceptions, null handling issues, boundary bugs, and concurrency risks.",
      icon: Bug,
    },
    {
      key: "enable_security_analysis",
      title: "Security Analysis",
      desc: "Detect SQL injection, XSS, hardcoded secrets (redacted), JWT issues, path traversal, and Bandit rules.",
      icon: ShieldCheck,
    },
    {
      key: "enable_dead_code_analysis",
      title: "Dead Code Detection",
      desc: "Find unused imports, variables, functions, classes, duplicates, and unreachable code with 3-tier safety grading.",
      icon: Trash2,
    },
    {
      key: "enable_static_analysis",
      title: "Performance & Static Analysis",
      desc: "Run Ruff, Vulture, Bandit, and complexity checks for nested loops and suboptimal patterns.",
      icon: Gauge,
    },
    {
      key: "enable_ai_auditing",
      title: "AI Code Quality Audit",
      desc: "Check for hallucinated APIs, undeclared dependencies, placeholders, missing timeouts, and prompt injection.",
      icon: BrainCircuit,
      note: "AI authorship cannot reliably be determined from source code alone. This audits correctness and quality regardless of author.",
    },
  ];

  const handleStart = async () => {
    if (!selectedRepoId) return;
    setRunning(true);
    setProgressLabel("Running multi-agent analysis pipeline...");
    try {
      const analysis = await api.startAnalysis(selectedRepoId, config);

      if (fixPolicy === "suggest" || fixPolicy === "suggest_and_validate") {
        try {
          setProgressLabel("Generating deterministic candidate patches...");
          const batch = await api.batchGenerateFixes(analysis.id, {
            use_llm: false,
            max_patches: 15,
          });

          if (fixPolicy === "suggest_and_validate" && batch.patches.length > 0) {
            setProgressLabel("Validating up to 5 candidate patches in isolated environment...");
            for (const patch of batch.patches.slice(0, 5)) {
              try {
                await api.validatePatch(patch.id);
              } catch {
                // continue validating remaining patches
              }
            }
          }
        } catch (patchErr) {
          toast({
            tone: "info",
            title: "Analysis saved, auto-fix step skipped",
            description: patchErr instanceof ApiError ? patchErr.message : "Could not generate candidate patches.",
          });
        }
      }

      toast({
        tone: "success",
        title: "Analysis completed",
        description: `Found ${analysis.metrics?.total_findings ?? 0} issue(s) · Health score ${analysis.overall_score ?? "—"}/100.`,
      });
      router.push(`/findings?analysisId=${analysis.id}`);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Analysis failed.";
      toast({ tone: "error", title: "Analysis error", description: msg });
    } finally {
      setRunning(false);
      setProgressLabel("");
    }
  };

  const activeModulesCount = [
    config.enable_bug_detection,
    config.enable_security_analysis,
    config.enable_dead_code_analysis,
    config.enable_static_analysis,
    config.enable_ai_auditing,
  ].filter(Boolean).length;

  if (!loadingRepos && repos.length === 0) {
    return (
      <EmptyState
        icon={FolderGit2}
        title="No repositories connected yet"
        description="Upload a ZIP archive or connect a Git repository before configuring an analysis."
        action={
          <Link href="/repositories">
            <Button variant="primary">Add Repository</Button>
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
      className="space-y-6"
    >
      <div>
        <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
          Configure Analysis
        </h1>
        <p className="mt-1 text-[13.5px] text-fg-secondary">
          Choose which specialized CodeSentinel agents should inspect your repository.
        </p>
      </div>

      {/* Repository Summary */}
      <div className="rounded-lg border border-border bg-surface p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1.5 flex-1 max-w-md">
            <label htmlFor="repo-select" className="block text-[11.5px] font-medium uppercase tracking-wider text-fg-muted">
              Target Repository
            </label>
            <select
              id="repo-select"
              value={selectedRepoId}
              onChange={(e) => setSelectedRepoId(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 text-[13px] font-medium text-fg focus:border-brand focus:outline-none cursor-pointer"
            >
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.repository_name} ({r.language ?? "unknown"} · {r.total_files} files)
                </option>
              ))}
            </select>
          </div>

          {selectedRepo && (
            <div className="flex flex-wrap items-center gap-2 text-[12px]">
              <Badge tone="brand">{selectedRepo.language ?? "unknown"}</Badge>
              <Badge tone="neutral">branch: {selectedRepo.default_branch}</Badge>
              <Badge tone="neutral">{selectedRepo.total_files} files</Badge>
              {selectedRepo.frameworks.slice(0, 4).map((fw) => (
                <Badge key={fw} tone="neutral">
                  {fw}
                </Badge>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Scan Mode Selector */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        {(
          [
            {
              id: "quick" as ScanMode,
              title: "Quick Scan",
              desc: "Fast deterministic checks for bugs, unused imports, and common security issues. Ideal for beginners and small changes.",
            },
            {
              id: "deep" as ScanMode,
              title: "Deep Scan",
              desc: "Full profiler, Knowledge Graph, dead-code reference checks, security audit, and AI quality review.",
            },
            {
              id: "enterprise" as ScanMode,
              title: "Enterprise Scan",
              desc: "Deep analysis plus extended secret scanning policies and dependency audit eligibility.",
            },
          ]
        ).map((m) => {
          const active = (config.scan_mode ?? "deep") === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => setConfig((prev) => ({ ...prev, scan_mode: m.id }))}
              className={cn(
                "rounded-lg border p-3.5 text-left transition-all cursor-pointer",
                active
                  ? "border-brand bg-brand-subtle/30 ring-1 ring-brand/25"
                  : "border-border bg-surface hover:border-fg-muted/40",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-medium text-fg">{m.title}</span>
                {planPreview?.profile.recommended_scan_mode === m.id && (
                  <Badge tone="brand">Recommended</Badge>
                )}
              </div>
              <p className="mt-1 text-[11.5px] text-fg-secondary leading-relaxed">{m.desc}</p>
            </button>
          );
        })}
      </div>

      {/* Live AI Provider Toggle (Gemini vs Local Ollama) */}
      <LLMProviderToggle compact />

      {/* Live Analysis Plan Preview */}
      {planPreview && (
        <div className="rounded-lg border border-border bg-surface p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-[13.5px] font-semibold text-fg">
                Analysis Plan Preview
              </h2>
              <p className="text-[11.5px] text-fg-muted">
                Profile: <span className="font-mono text-fg">{planPreview.profile.size_tier}</span>
                {" · "}
                {planPreview.plan.knowledge_graph?.total_symbols ?? 0} symbols ·{" "}
                {planPreview.plan.knowledge_graph?.call_edges ?? 0} call edges ·{" "}
                {planPreview.plan.knowledge_graph?.import_edges ?? 0} import edges
                {planPreview.plan.estimated_llm_calls > 0
                  ? ` · ~${planPreview.plan.estimated_llm_calls} LLM calls`
                  : " · 0 LLM calls (deterministic)"}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {loadingPlan && <Badge tone="neutral">Updating...</Badge>}
              <Badge tone="success">{planPreview.plan.selected_agents.length} selected</Badge>
              {planPreview.plan.skipped_agents.length > 0 && (
                <Badge tone="neutral">{planPreview.plan.skipped_agents.length} skipped</Badge>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {planPreview.plan.tasks.map((task) => (
              <div
                key={task.agent}
                className={cn(
                  "rounded-md border px-3 py-2 text-[11.5px]",
                  task.selected
                    ? "border-success/35 bg-success/5"
                    : "border-border bg-surface-2/40 opacity-75",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-medium text-fg">
                    W{task.wave} · {task.agent}
                  </span>
                  <Badge tone={task.selected ? "success" : "neutral"}>
                    {task.selected ? "Run" : "Skip"}
                  </Badge>
                </div>
                <p className="mt-1 text-fg-secondary leading-snug">{task.reason}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Module Toggle Cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {modules.map((mod) => {
          const Icon = mod.icon;
          const enabled = Boolean(config[mod.key]);
          return (
            <button
              key={mod.key}
              type="button"
              onClick={() => toggle(mod.key)}
              aria-pressed={enabled}
              className={cn(
                "flex items-start justify-between gap-4 rounded-lg border p-4 text-left transition-all duration-150 cursor-pointer",
                enabled
                  ? "border-brand/50 bg-brand-subtle/25"
                  : "border-border bg-surface hover:border-fg-muted/40",
              )}
            >
              <div className="flex items-start gap-3 min-w-0">
                <div
                  className={cn(
                    "mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border",
                    enabled
                      ? "border-brand/30 bg-brand/15 text-brand"
                      : "border-border bg-surface-2 text-fg-muted",
                  )}
                >
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-[13.5px] font-medium text-fg">{mod.title}</div>
                  <p className="mt-1 text-[12px] text-fg-secondary leading-relaxed">{mod.desc}</p>
                  {mod.note && (
                    <p className="mt-2 inline-flex items-start gap-1.5 text-[11px] text-fg-muted">
                      <Info className="mt-0.5 h-3 w-3 shrink-0" />
                      <span>{mod.note}</span>
                    </p>
                  )}
                </div>
              </div>
              <span
                className={cn(
                  "mt-1 inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors",
                  enabled ? "bg-brand" : "bg-border",
                )}
              >
                <span
                  className={cn(
                    "h-4 w-4 rounded-full bg-white shadow transition-transform",
                    enabled ? "translate-x-4" : "translate-x-0",
                  )}
                />
              </span>
            </button>
          );
        })}

        {/* Fix Policy Card */}
        <div className="rounded-lg border border-border bg-surface p-4 space-y-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface-2 text-brand">
              <WandSparkles className="h-4 w-4" />
            </div>
            <div>
              <div className="text-[13.5px] font-medium text-fg">Automatic Fix Policy</div>
              <p className="text-[11.5px] text-fg-muted">Original repositories are never modified directly.</p>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2">
            {[
              { id: "review_only" as const, label: "Review Only", sub: "Report findings without generating patches." },
              { id: "suggest" as const, label: "Generate Suggested Fixes", sub: "Create candidate patches for human approval." },
              { id: "suggest_and_validate" as const, label: "Generate and Validate Fixes", sub: "Generate and run isolated validation checks." },
            ].map((pol) => (
              <button
                key={pol.id}
                type="button"
                onClick={() => setFixPolicy(pol.id)}
                className={cn(
                  "rounded-md border px-3 py-2 text-left transition-colors cursor-pointer",
                  fixPolicy === pol.id
                    ? "border-brand bg-brand-subtle/30"
                    : "border-border bg-surface-2/40 hover:border-fg-muted/40",
                )}
              >
                <div className="text-[12.5px] font-medium text-fg">{pol.label}</div>
                <div className="text-[11px] text-fg-muted">{pol.sub}</div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Collapsible Advanced Settings (only options supported by backend) */}
      <div className="rounded-lg border border-border bg-surface overflow-hidden">
        <button
          type="button"
          onClick={() => setAdvancedOpen((o) => !o)}
          className="flex w-full items-center justify-between px-5 py-3.5 text-left text-[13px] font-medium text-fg hover:bg-surface-2/50 transition-colors cursor-pointer"
        >
          <span>Advanced Engine Settings</span>
          {advancedOpen ? (
            <ChevronDown className="h-4 w-4 text-fg-muted" />
          ) : (
            <ChevronRight className="h-4 w-4 text-fg-muted" />
          )}
        </button>
        {advancedOpen && (
          <div className="grid grid-cols-1 gap-4 border-t border-border px-5 py-4 sm:grid-cols-3 text-[12.5px]">
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.use_llm}
                onChange={() => toggle("use_llm")}
                className="mt-0.5 accent-brand"
              />
              <div>
                <div className="font-medium text-fg">Enable LLM deep review</div>
                <div className="text-[11.5px] text-fg-muted">Uses provider configured via LLM_API_KEY when available.</div>
              </div>
            </label>
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.use_cache ?? true}
                onChange={() =>
                  setConfig((prev) => ({ ...prev, use_cache: !(prev.use_cache ?? true) }))
                }
                className="mt-0.5 accent-brand"
              />
              <div>
                <div className="font-medium text-fg">Incremental file-hash cache</div>
                <div className="text-[11.5px] text-fg-muted">Reuses deterministic results when file SHA-256 hashes are unchanged.</div>
              </div>
            </label>
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.run_dependency_audits}
                onChange={() => toggle("run_dependency_audits")}
                className="mt-0.5 accent-brand"
              />
              <div>
                <div className="font-medium text-fg">Run dependency audits</div>
                <div className="text-[11.5px] text-fg-muted">Optional pip-audit / npm audit (requires network).</div>
              </div>
            </label>
            <div>
              <label htmlFor="max-llm-files" className="block font-medium text-fg mb-1">
                Max LLM Files ({config.max_llm_files})
              </label>
              <input
                id="max-llm-files"
                type="number"
                min={0}
                max={50}
                value={config.max_llm_files}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    max_llm_files: Math.max(0, Math.min(50, Number(e.target.value) || 0)),
                  }))
                }
                className="h-8 w-28 rounded-md border border-border bg-surface-2 px-2.5 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
              />
            </div>
          </div>
        )}
      </div>

      {/* Start Bar */}
      <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="text-[12.5px] text-fg-secondary">
          <span className="font-medium text-fg">{activeModulesCount}</span> analysis module(s) selected · Fix policy:{" "}
          <span className="font-mono text-fg">{fixPolicy}</span>
          {progressLabel && <p className="mt-1 text-[12px] text-brand">{progressLabel}</p>}
        </div>
        <Button
          size="lg"
          loading={running}
          disabled={!selectedRepoId || activeModulesCount === 0}
          onClick={handleStart}
        >
          <Play className="h-4 w-4" />
          Start Analysis
        </Button>
      </div>
    </motion.div>
  );
}

export default function ConfigureAnalysisPage() {
  return (
    <Suspense fallback={<div className="text-[13px] text-fg-muted">Loading configuration...</div>}>
      <ConfigureAnalysisInner />
    </Suspense>
  );
}
