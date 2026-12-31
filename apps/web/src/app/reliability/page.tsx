"use client";

import * as React from "react";
import { motion } from "framer-motion";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Database,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import type {
  DetailedHealthResponse,
  LanguageCapability,
  ReliabilitySummaryResponse,
  SupportLevel,
} from "@/lib/types";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Skeleton } from "@/components/ui/Skeleton";
import { useApp } from "@/components/layout/AppProvider";
import { cn } from "@/lib/utils";

const SUPPORT_TONE: Record<SupportLevel, BadgeTone> = {
  full: "success",
  partial: "medium",
  planned: "brand",
  none: "neutral",
};

function fmtPct(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  return `${(v * 100).toFixed(1)}%`;
}

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  if (v < 1000) return `${Math.round(v)} ms`;
  return `${(v / 1000).toFixed(2)} s`;
}

export default function ReliabilityPage() {
  const { toast } = useApp();
  const [summary, setSummary] = React.useState<ReliabilitySummaryResponse | null>(null);
  const [health, setHealth] = React.useState<DetailedHealthResponse | null>(null);
  const [languages, setLanguages] = React.useState<LanguageCapability[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const loadTelemetry = React.useCallback(
    async (manual = false) => {
      const startedAt = Date.now();
      if (manual) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const [s, h, langs] = await Promise.all([
          api.getReliabilitySummary(),
          api.getDetailedHealth(),
          api.getLanguageCapabilities(),
        ]);
        if (manual) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 550) {
            await new Promise((resolve) => setTimeout(resolve, 550 - elapsed));
          }
        }
        setSummary(s);
        setHealth(h);
        setLanguages(langs);
        if (manual) {
          toast({
            tone: "success",
            title: "Telemetry refreshed",
            description: "Updated execution metrics, system health, and tool matrix.",
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to load reliability telemetry.";
        setError(msg);
        if (manual) {
          toast({
            tone: "error",
            title: "Could not refresh telemetry",
            description: msg,
          });
        }
      } finally {
        if (manual) {
          setRefreshing(false);
        } else {
          setLoading(false);
        }
      }
    },
    [toast],
  );

  React.useEffect(() => {
    void loadTelemetry(false);
  }, [loadTelemetry]);

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-64" />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
        </div>
        <Skeleton className="h-64" />
      </div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
            Reliability &amp; System Health
          </h1>
          <p className="mt-1 text-[13.5px] text-fg-secondary">
            Measured execution telemetry, agent outcomes, benchmark accuracy, and honest language capabilities.
          </p>
        </div>
        <Button
          size="sm"
          variant="outline"
          disabled={refreshing}
          onClick={() => void loadTelemetry(true)}
          aria-label="Refresh reliability telemetry"
          title="Refresh reliability telemetry"
          className="group active:scale-95 transition-transform"
        >
          <RefreshCw
            className={cn(
              "h-3.5 w-3.5 transition-transform duration-300",
              refreshing ? "animate-spin text-brand" : "group-hover:rotate-45",
            )}
          />
          Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-critical/40 bg-critical/10 px-4 py-3 text-[13px] text-critical">
          {error}
        </div>
      )}

      {/* KPI Strip — never renders unavailable metrics as zero */}
      {summary && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              Analyses (Done / Partial / Failed)
            </p>
            <p className="mt-1.5 font-mono text-[22px] font-semibold text-fg tabular-nums">
              {summary.completed_analyses} / {summary.partial_analyses} / {summary.failed_analyses}
            </p>
            <p className="mt-1 text-[11.5px] text-fg-muted">
              Avg duration: {fmtMs(summary.avg_duration_ms)}
            </p>
          </div>
          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              Benchmark Precision / Recall
            </p>
            <p className="mt-1.5 font-mono text-[22px] font-semibold text-fg tabular-nums">
              {fmtPct(summary.benchmark_precision)} / {fmtPct(summary.benchmark_recall)}
            </p>
            <p className="mt-1 text-[11.5px] text-fg-muted">
              {summary.benchmark_name
                ? `Saved report: ${summary.benchmark_name} (F1 ${fmtPct(summary.benchmark_f1)})`
                : "No benchmark report saved yet"}
            </p>
          </div>
          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              Patch Validation Pass Rate
            </p>
            <p className="mt-1.5 font-mono text-[22px] font-semibold text-fg tabular-nums">
              {fmtPct(summary.patch_pass_rate)}
            </p>
            <p className="mt-1 text-[11.5px] text-fg-muted">
              {summary.patches_passed} passed / {summary.patches_validated} validated ({summary.patches_total} total)
            </p>
          </div>
          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-[11px] font-medium uppercase tracking-wider text-fg-muted">
              Incremental Cache Hits
            </p>
            <p className="mt-1.5 font-mono text-[22px] font-semibold text-fg tabular-nums">
              {summary.total_cache_hits}
            </p>
            <p className="mt-1 text-[11.5px] text-fg-muted">
              Across {summary.total_repositories} repository(ies)
            </p>
          </div>
        </div>
      )}

      {/* Subsystem Diagnostics */}
      {health && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="rounded-lg border border-border bg-surface p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-[13px] font-medium text-fg">
                <Database className="h-4 w-4 text-brand" /> Database
              </span>
              <Badge tone={health.database.ok ? "success" : "critical"}>
                {health.database.ok ? "Healthy" : "Degraded"}
              </Badge>
            </div>
            <p className="text-[12px] text-fg-secondary font-mono">
              dialect: {health.database.dialect}
            </p>
          </div>

          <div className="rounded-lg border border-border bg-surface p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-[13px] font-medium text-fg">
                <Cpu className="h-4 w-4 text-brand" /> LLM Routing
              </span>
              <Badge tone={health.llm.configured ? "success" : "neutral"}>
                {health.llm.configured ? "Configured" : "Deterministic only"}
              </Badge>
            </div>
            <p className="text-[12px] text-fg-secondary">
              {health.llm.configured
                ? `${health.llm.provider} · ${health.llm.default_model}`
                : "No LLM_API_KEY configured — static/AST/Bandit/Ruff/Vulture checks remain active."}
            </p>
          </div>

          <div className="rounded-lg border border-border bg-surface p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-[13px] font-medium text-fg">
                <ShieldCheck className="h-4 w-4 text-brand" /> Docker Sandbox
              </span>
              <Badge tone={health.sandbox.daemon_running && health.sandbox.image_available ? "success" : "medium"}>
                {health.sandbox.daemon_running
                  ? health.sandbox.image_available
                    ? "Ready"
                    : "Image Missing"
                  : "Daemon Offline"}
              </Badge>
            </div>
            <p className="text-[12px] text-fg-secondary">
              Host fallback: {health.sandbox.local_fallback_allowed ? "enabled (dev only)" : "disabled (safe default)"}
            </p>
          </div>
        </div>
      )}

      {/* Agent Execution & Verification Breakdown */}
      {summary && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-lg border border-border bg-surface p-5 space-y-3">
            <h2 className="text-[15px] font-semibold text-fg flex items-center gap-2">
              <Activity className="h-4 w-4 text-brand" /> Agent Execution Status
            </h2>
            {Object.keys(summary.agent_status_counts).length === 0 ? (
              <p className="text-[12.5px] text-fg-muted">
                No agent execution records persisted yet. Run an analysis to populate telemetry.
              </p>
            ) : (
              <div className="space-y-2">
                {Object.entries(summary.agent_status_counts).map(([agent, counts]) => (
                  <div
                    key={agent}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-2/40 px-3 py-2 text-[12px]"
                  >
                    <span className="font-mono font-medium text-fg">{agent}</span>
                    <div className="flex flex-wrap gap-1.5">
                      {Object.entries(counts).map(([st, n]) => (
                        <Badge
                          key={st}
                          tone={
                            st === "COMPLETED" || st === "CACHED"
                              ? "success"
                              : st === "FAILED"
                                ? "critical"
                                : "neutral"
                          }
                        >
                          {st}: {n}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-border bg-surface p-5 space-y-3">
            <h2 className="text-[15px] font-semibold text-fg">
              Verification Tiers &amp; Developer Feedback
            </h2>
            <div className="grid grid-cols-2 gap-2 text-[12px]">
              {["CONFIRMED", "LIKELY", "POTENTIAL", "UNVERIFIED"].map((tier) => (
                <div
                  key={tier}
                  className="rounded-md border border-border bg-surface-2/40 px-3 py-2 flex items-center justify-between"
                >
                  <span className="text-fg-secondary">{tier}</span>
                  <span className="font-mono font-semibold text-fg">
                    {summary.verification_tiers[tier] ?? 0}
                  </span>
                </div>
              ))}
            </div>
            <div className="pt-2 border-t border-border flex flex-wrap gap-2 text-[11.5px]">
              {Object.entries(summary.feedback_counts).map(([st, n]) => (
                <Badge key={st} tone={st === "FALSE_POSITIVE" ? "medium" : st === "RESOLVED" ? "success" : "neutral"}>
                  {st}: {n}
                </Badge>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Honest Language Capability Matrix */}
      <div className="rounded-lg border border-border bg-surface overflow-hidden">
        <div className="border-b border-border px-5 py-3.5">
          <h2 className="text-[15px] font-semibold text-fg">Language Capability Matrix</h2>
          <p className="text-[12px] text-fg-muted">
            Actual implemented analysis depth and live CLI tool availability (never assumes parsing equals full support).
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left text-[12px]">
            <thead className="border-b border-border bg-surface-2/50 text-[10.5px] uppercase tracking-wider text-fg-muted">
              <tr>
                <th className="px-4 py-2.5">Language</th>
                <th className="px-3 py-2.5">Parse</th>
                <th className="px-3 py-2.5">Call Graph</th>
                <th className="px-3 py-2.5">Static</th>
                <th className="px-3 py-2.5">Security</th>
                <th className="px-3 py-2.5">Patching</th>
                <th className="px-4 py-2.5">Detected Tools</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {languages.map((lang) => (
                <tr key={lang.language} className="hover:bg-surface-2/40">
                  <td className="px-4 py-3 font-medium text-fg">
                    <div>{lang.display_name}</div>
                    <div className="text-[10.5px] font-normal text-fg-muted max-w-[260px]">{lang.notes}</div>
                  </td>
                  <td className="px-3 py-3"><Badge tone={SUPPORT_TONE[lang.parsing]}>{lang.parsing}</Badge></td>
                  <td className="px-3 py-3"><Badge tone={SUPPORT_TONE[lang.call_graph]}>{lang.call_graph}</Badge></td>
                  <td className="px-3 py-3"><Badge tone={SUPPORT_TONE[lang.static_analysis]}>{lang.static_analysis}</Badge></td>
                  <td className="px-3 py-3"><Badge tone={SUPPORT_TONE[lang.security_analysis]}>{lang.security_analysis}</Badge></td>
                  <td className="px-3 py-3"><Badge tone={SUPPORT_TONE[lang.patch_generation]}>{lang.patch_generation}</Badge></td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {lang.tools.map((t) => (
                        <span
                          key={t.name}
                          className="inline-flex items-center gap-1 rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-fg-secondary"
                        >
                          {t.available ? (
                            <CheckCircle2 className="h-2.5 w-2.5 text-success" />
                          ) : (
                            <XCircle className="h-2.5 w-2.5 text-fg-muted" />
                          )}
                          {t.name}
                        </span>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </motion.div>
  );
}
