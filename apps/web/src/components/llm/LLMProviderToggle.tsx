"use client";

import * as React from "react";
import { Cloud, Cpu, RefreshCw, Zap } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { LLMMode, LLMStatusResponse } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useApp } from "@/components/layout/AppProvider";
import { cn } from "@/lib/utils";

interface LLMProviderToggleProps {
  compact?: boolean;
  onChange?: (status: LLMStatusResponse) => void;
}

export function LLMProviderToggle({ compact = false, onChange }: LLMProviderToggleProps) {
  const { toast } = useApp();
  const [status, setStatus] = React.useState<LLMStatusResponse | null>(null);
  const [ollamaModel, setOllamaModel] = React.useState("qwen2.5-coder:3b");
  const [ollamaUrl, setOllamaUrl] = React.useState("http://localhost:11434/v1");
  const [loading, setLoading] = React.useState(true);
  const [switching, setSwitching] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getLLMStatus();
      setStatus(res);
      setOllamaModel(res.ollama_model);
      setOllamaUrl(res.ollama_base_url);
      onChange?.(res);
    } catch {
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, [onChange]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const switchMode = async (mode: LLMMode, modelOverride?: string) => {
    setSwitching(true);
    try {
      const next = await api.setLLMMode({
        mode,
        ollama_model: (modelOverride ?? ollamaModel).trim() || undefined,
        ollama_base_url: ollamaUrl.trim() || undefined,
      });
      setStatus(next);
      setOllamaModel(next.ollama_model);
      setOllamaUrl(next.ollama_base_url);
      onChange?.(next);
      toast({
        tone: mode === "groq" && !next.groq_configured ? "info" : "success",
        title:
          mode === "ollama"
            ? `Switched to Ollama (${next.ollama_model})`
            : mode === "groq"
              ? `Switched to Groq (${next.groq_model ?? "llama-3.3-70b-versatile"})`
              : `Switched to ${next.cloud_provider ? next.cloud_provider.toUpperCase() : "Cloud LLM"}`,
        description:
          mode === "ollama"
            ? next.ollama.running
              ? "Running locally — 0 cloud tokens used."
              : "Saved, but Ollama daemon is currently offline."
            : mode === "groq"
              ? next.groq_configured
                ? "Using Groq fast-inference API."
                : "Set GROQ_API_KEY in .env and restart the backend to activate Groq."
              : next.cloud_configured
                ? `Using ${next.cloud_model}.`
                : "Cloud LLM API key is not configured in .env.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Could not switch LLM provider",
        description: err instanceof ApiError ? err.message : "Backend error.",
      });
    } finally {
      setSwitching(false);
    }
  };

  if (loading && !status) {
    return (
      <div className="rounded-lg border border-border bg-surface px-4 py-3 text-[12px] text-fg-muted">
        Checking AI provider status...
      </div>
    );
  }

  const activeMode: LLMMode = status?.active_mode ?? "cloud";
  const cloudLabel = status?.cloud_provider
    ? status.cloud_provider.charAt(0).toUpperCase() + status.cloud_provider.slice(1)
    : "Cloud LLM";

  if (compact) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface px-4 py-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-surface-2 text-brand">
            {activeMode === "ollama" ? (
              <Cpu className="h-4 w-4 text-success" />
            ) : activeMode === "groq" ? (
              <Zap className="h-4 w-4 text-medium" />
            ) : (
              <Cloud className="h-4 w-4 text-brand" />
            )}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium text-fg">
              <span>AI Provider</span>
              {activeMode === "ollama" ? (
                <Badge tone={status?.ollama.running ? "success" : "medium"}>
                  {status?.ollama.running ? `Ollama · ${status.ollama_model}` : "Ollama Offline"}
                </Badge>
              ) : activeMode === "groq" ? (
                <Badge tone={status?.groq_configured ? "brand" : "neutral"}>
                  {status?.groq_configured ? `Groq · ${status.groq_model}` : "Set GROQ_API_KEY"}
                </Badge>
              ) : (
                <Badge tone={status?.cloud_configured ? "brand" : "neutral"}>
                  {status?.cloud_configured ? `${cloudLabel} · ${status.cloud_model}` : "No Cloud Key"}
                </Badge>
              )}
            </div>
            <p className="text-[11.5px] text-fg-muted">
              {activeMode === "ollama"
                ? "Local inference active — saves Gemini API tokens."
                : activeMode === "groq"
                  ? "Groq free-tier fast inference active."
                  : "Cloud API active — switch to Groq or Ollama to save Gemini tokens."}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-md border border-border bg-surface-2 p-0.5 text-[12px]">
            <button
              type="button"
              disabled={switching}
              onClick={() => void switchMode("cloud")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-medium transition-colors cursor-pointer disabled:opacity-50",
                activeMode === "cloud"
                  ? "bg-surface text-fg shadow-xs"
                  : "text-fg-muted hover:text-fg",
              )}
            >
              <Cloud className="h-3.5 w-3.5" />
              {cloudLabel}
            </button>
            <button
              type="button"
              disabled={switching}
              onClick={() => void switchMode("groq")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-medium transition-colors cursor-pointer disabled:opacity-50",
                activeMode === "groq"
                  ? "bg-surface text-medium shadow-xs"
                  : "text-fg-muted hover:text-fg",
              )}
            >
              <Zap className="h-3.5 w-3.5" />
              Groq
            </button>
            <button
              type="button"
              disabled={switching}
              onClick={() => void switchMode("ollama")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-medium transition-colors cursor-pointer disabled:opacity-50",
                activeMode === "ollama"
                  ? "bg-surface text-success shadow-xs"
                  : "text-fg-muted hover:text-fg",
              )}
            >
              <Cpu className="h-3.5 w-3.5" />
              Ollama
            </button>
          </div>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => void load()}
            aria-label="Refresh provider status"
            title="Refresh provider status"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-border bg-surface p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-[14.5px] font-semibold text-fg flex items-center gap-2">
            {activeMode === "ollama" ? (
              <Cpu className="h-4 w-4 text-success" />
            ) : activeMode === "groq" ? (
              <Zap className="h-4 w-4 text-medium" />
            ) : (
              <Cloud className="h-4 w-4 text-brand" />
            )}
            AI Model Provider
          </h2>
          <p className="mt-0.5 text-[12px] text-fg-secondary">
            Route reviews between {cloudLabel}, Groq, and local Ollama without overwriting <code className="font-mono">.env</code> keys.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={status?.cloud_configured ? "brand" : "neutral"}>
            {cloudLabel}: {status?.cloud_configured ? "Ready" : "Not Set"}
          </Badge>
          <Badge tone={status?.groq_configured ? "brand" : "neutral"}>
            Groq: {status?.groq_configured ? "Ready" : "Key Not Set"}
          </Badge>
          <Badge tone={status?.ollama.running ? "success" : "medium"}>
            Ollama: {status?.ollama.running ? `Running (${status.ollama.models.length})` : "Offline"}
          </Badge>
          <Button size="sm" variant="ghost" onClick={() => void load()} aria-label="Refresh AI status">
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {/* Mode toggle cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <button
          type="button"
          disabled={switching}
          onClick={() => void switchMode("cloud")}
          className={cn(
            "rounded-lg border p-4 text-left transition-all cursor-pointer disabled:opacity-60",
            activeMode === "cloud"
              ? "border-brand/60 bg-brand-subtle/25"
              : "border-border bg-surface-2/40 hover:border-fg-muted/40",
          )}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 text-[13.5px] font-semibold text-fg">
              <Cloud className="h-4 w-4 text-brand" />
              {cloudLabel}
            </span>
            {activeMode === "cloud" && <Badge tone="brand">Active</Badge>}
          </div>
          <p className="mt-1.5 text-[12px] text-fg-secondary">
            Best for deep review &amp; patches (<code className="font-mono text-fg">{status?.cloud_model ?? "LLM_MODEL"}</code>).
          </p>
        </button>

        <button
          type="button"
          disabled={switching}
          onClick={() => void switchMode("groq")}
          className={cn(
            "rounded-lg border p-4 text-left transition-all cursor-pointer disabled:opacity-60",
            activeMode === "groq"
              ? "border-medium/60 bg-medium/10"
              : "border-border bg-surface-2/40 hover:border-fg-muted/40",
          )}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 text-[13.5px] font-semibold text-fg">
              <Zap className="h-4 w-4 text-medium" />
              Groq
            </span>
            {activeMode === "groq" && <Badge tone="medium">Active</Badge>}
          </div>
          <p className="mt-1.5 text-[12px] text-fg-secondary">
            Fast free-tier cloud LLM (<code className="font-mono text-fg">{status?.groq_model ?? "llama-3.3-70b-versatile"}</code>).
          </p>
        </button>

        <button
          type="button"
          disabled={switching}
          onClick={() => void switchMode("ollama")}
          className={cn(
            "rounded-lg border p-4 text-left transition-all cursor-pointer disabled:opacity-60",
            activeMode === "ollama"
              ? "border-success/60 bg-success/10"
              : "border-border bg-surface-2/40 hover:border-fg-muted/40",
          )}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 text-[13.5px] font-semibold text-fg">
              <Cpu className="h-4 w-4 text-success" />
              Ollama (Local)
            </span>
            {activeMode === "ollama" && <Badge tone="success">Active</Badge>}
          </div>
          <p className="mt-1.5 text-[12px] text-fg-secondary">
            100% free &amp; private on your GPU — saves all cloud tokens.
          </p>
        </button>
      </div>

      {/* Ollama settings */}
      <div className="grid grid-cols-1 gap-3 border-t border-border pt-4 sm:grid-cols-3">
        <div className="sm:col-span-1">
          <label htmlFor="ollama-model" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
            Ollama Model
          </label>
          {status?.ollama.models && status.ollama.models.length > 0 ? (
            <select
              id="ollama-model"
              value={ollamaModel}
              onChange={(e) => {
                setOllamaModel(e.target.value);
                if (activeMode === "ollama") {
                  void switchMode("ollama", e.target.value);
                }
              }}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-2.5 font-mono text-[12px] text-fg cursor-pointer"
            >
              {!status.ollama.models.includes(ollamaModel) && (
                <option value={ollamaModel}>{ollamaModel} (not pulled)</option>
              )}
              {status.ollama.models.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          ) : (
            <input
              id="ollama-model"
              value={ollamaModel}
              onChange={(e) => setOllamaModel(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
            />
          )}
        </div>
        <div className="sm:col-span-2">
          <label htmlFor="ollama-url" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
            Ollama OpenAI-Compatible Endpoint
          </label>
          <div className="flex gap-2">
            <input
              id="ollama-url"
              value={ollamaUrl}
              onChange={(e) => setOllamaUrl(e.target.value)}
              className="h-9 flex-1 rounded-md border border-border bg-surface-2 px-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
            />
            <Button
              size="sm"
              variant="secondary"
              loading={switching}
              onClick={() => void switchMode(activeMode)}
            >
              Save
            </Button>
          </div>
        </div>
      </div>

      {!status?.groq_configured && activeMode === "groq" && (
        <p className="text-[11.5px] text-fg-muted">
          Add <code className="font-mono text-fg">GROQ_API_KEY=...</code> to <code className="font-mono">.env</code> and restart the backend to activate Groq.
        </p>
      )}
    </div>
  );
}
