"use client";

import * as React from "react";
import Link from "next/link";
import { Cloud, Cpu, ExternalLink, Eye, EyeOff, KeyRound, RefreshCw, Trash2, Zap } from "lucide-react";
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
  const [geminiKey, setGeminiKey] = React.useState("");
  const [geminiModel, setGeminiModel] = React.useState("gemini-3.5-flash-lite");
  const [showGeminiKey, setShowGeminiKey] = React.useState(false);
  const [groqKey, setGroqKey] = React.useState("");
  const [groqModel, setGroqModel] = React.useState("llama-3.3-70b-versatile");
  const [showGroqKey, setShowGroqKey] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState<"gemini" | "groq" | null>(null);
  const [removingKey, setRemovingKey] = React.useState<"gemini" | "groq" | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [switching, setSwitching] = React.useState(false);

  const applyStatus = React.useCallback(
    (res: LLMStatusResponse) => {
      setStatus(res);
      setOllamaModel(res.ollama_model);
      setOllamaUrl(res.ollama_base_url);
      if (res.cloud_model) setGeminiModel(res.cloud_model);
      if (res.groq_model) setGroqModel(res.groq_model);
      onChange?.(res);
    },
    [onChange],
  );

  const load = React.useCallback(
    async (manual = false) => {
      const startedAt = Date.now();
      if (manual) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      try {
        const res = await api.getLLMStatus();
        if (manual) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 600) {
            await new Promise((resolve) => setTimeout(resolve, 600 - elapsed));
          }
        }
        applyStatus(res);
        if (manual) {
          toast({
            tone: res.ollama.running ? "success" : "info",
            title: "AI provider status refreshed",
            description: `Gemini: ${res.cloud_configured ? "Ready" : "Not Set"} · Groq: ${res.groq_configured ? "Ready" : "Not Set"} · Ollama: ${res.ollama.running ? `Running (${res.ollama.models.length})` : "Offline"}`,
          });
        }
      } catch (err) {
        if (manual) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 600) {
            await new Promise((resolve) => setTimeout(resolve, 600 - elapsed));
          }
          toast({
            tone: "error",
            title: "Could not refresh AI status",
            description: err instanceof ApiError ? err.message : "Backend API is unreachable.",
          });
        } else {
          setStatus(null);
        }
      } finally {
        if (manual) {
          setRefreshing(false);
        } else {
          setLoading(false);
        }
      }
    },
    [applyStatus, toast],
  );

  React.useEffect(() => {
    void load(false);
  }, [load]);

  const switchMode = async (mode: LLMMode, modelOverride?: string, isEndpointSave = false) => {
    setSwitching(true);
    try {
      const next = await api.setLLMMode({
        mode,
        ollama_model: (modelOverride ?? ollamaModel).trim() || undefined,
        ollama_base_url: ollamaUrl.trim() || undefined,
      });
      applyStatus(next);
      if (isEndpointSave) {
        toast({
          tone: next.ollama.running ? "success" : "info",
          title: "Ollama settings saved",
          description: next.ollama.running
            ? `Connected to ${next.ollama_base_url} (${next.ollama_model}).`
            : `Saved ${next.ollama_base_url}, but Ollama is currently offline.`,
        });
        return;
      }
      toast({
        tone: (mode === "groq" && !next.groq_configured) || (mode === "cloud" && !next.cloud_configured) ? "info" : "success",
        title:
          mode === "ollama"
            ? `Switched to Ollama (${next.ollama_model})`
            : mode === "groq"
              ? `Switched to Groq (${next.groq_model ?? "llama-3.3-70b-versatile"})`
              : `Switched to ${next.cloud_provider ? next.cloud_provider.toUpperCase() : "Gemini"}`,
        description:
          mode === "ollama"
            ? next.ollama.running
              ? "Running locally — 0 cloud tokens used."
              : "Saved, but Ollama daemon is currently offline."
            : mode === "groq"
              ? next.groq_configured
                ? "Using Groq fast-inference API."
                : "Paste your Groq API key below (or in Settings) to activate Groq."
              : next.cloud_configured
                ? `Using ${next.cloud_model}.`
                : "Paste your Google Gemini API key below (or in Settings) to activate Gemini.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: isEndpointSave ? "Could not save Ollama settings" : "Could not switch LLM provider",
        description: err instanceof ApiError ? err.message : "Backend error.",
      });
    } finally {
      setSwitching(false);
    }
  };

  const handleSaveKey = async (provider: "gemini" | "groq") => {
    const rawKey = (provider === "gemini" ? geminiKey : groqKey).trim();
    const model = (provider === "gemini" ? geminiModel : groqModel).trim();
    if (!rawKey) {
      toast({
        tone: "error",
        title: "API key required",
        description: `Paste your ${provider === "gemini" ? "Google Gemini" : "Groq"} API key first.`,
      });
      return;
    }
    setSavingKey(provider);
    try {
      const next = await api.saveLLMKey({
        provider,
        api_key: rawKey,
        model: model || undefined,
      });
      applyStatus(next);
      // Never retain plaintext API keys in browser state after saving to backend.
      if (provider === "gemini") {
        setGeminiKey("");
        setShowGeminiKey(false);
      } else {
        setGroqKey("");
        setShowGroqKey(false);
      }
      toast({
        tone: "success",
        title: `${provider === "gemini" ? "Google Gemini" : "Groq"} API key saved`,
        description: "Encrypted on the backend — persists across reloads and restarts.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: `Could not save ${provider === "gemini" ? "Gemini" : "Groq"} key`,
        description: err instanceof ApiError ? err.message : "Backend error.",
      });
    } finally {
      setSavingKey(null);
    }
  };

  const handleRemoveKey = async (provider: "gemini" | "groq") => {
    setRemovingKey(provider);
    try {
      const next = await api.deleteLLMKey(provider);
      applyStatus(next);
      toast({
        tone: "info",
        title: `Saved ${provider === "gemini" ? "Gemini" : "Groq"} key removed`,
        description:
          (provider === "gemini" ? next.cloud_source : next.groq_source) === "env"
            ? "Reverted to the key found in .env."
            : "No key is currently stored for this provider.",
      });
    } catch (err) {
      toast({
        tone: "error",
        title: "Could not remove saved key",
        description: err instanceof ApiError ? err.message : "Backend error.",
      });
    } finally {
      setRemovingKey(null);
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
    : "Gemini";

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
                  {status?.groq_configured ? `Groq · ${status.groq_model}` : "No Groq Key"}
                </Badge>
              ) : (
                <Badge tone={status?.cloud_configured ? "brand" : "neutral"}>
                  {status?.cloud_configured ? `${cloudLabel} · ${status.cloud_model}` : "No Gemini Key"}
                </Badge>
              )}
            </div>
            <p className="text-[11.5px] text-fg-muted">
              {activeMode === "ollama"
                ? "Local inference active — saves cloud API tokens."
                : activeMode === "groq"
                  ? status?.groq_configured
                    ? "Groq fast inference active."
                    : "Save your Groq API key in Settings once — persists automatically."
                  : status?.cloud_configured
                    ? "Cloud API active — switch to Groq or Ollama to save tokens."
                    : "Save your Gemini API key in Settings once — persists automatically."}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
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
          <Link
            href="/settings#ai-api-keys"
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-surface-2 px-2.5 text-[12px] font-medium text-fg-secondary hover:text-fg hover:border-fg-muted/40 transition-colors"
          >
            <KeyRound className="h-3.5 w-3.5" />
            API Keys
          </Link>
          <Button
            size="sm"
            variant="ghost"
            disabled={refreshing}
            onClick={() => void load(true)}
            aria-label="Refresh provider status"
            title="Refresh AI provider & Ollama status"
            className="group active:scale-95 transition-transform"
          >
            <RefreshCw
              className={cn(
                "h-3.5 w-3.5 transition-transform duration-300",
                refreshing ? "animate-spin text-brand" : "group-hover:rotate-45",
              )}
            />
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div id="ai-api-keys" className="rounded-lg border border-border bg-surface p-5 space-y-5">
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
            AI Model Provider &amp; API Keys
          </h2>
          <p className="mt-0.5 text-[12px] text-fg-secondary">
            Save your own Google Gemini or Groq API key once — encrypted persistently on the backend — and switch providers anytime.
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
          <Button
            size="sm"
            variant="ghost"
            disabled={refreshing}
            onClick={() => void load(true)}
            aria-label="Refresh AI status"
            title="Refresh AI provider & Ollama status"
            className="group active:scale-95 transition-transform"
          >
            <RefreshCw
              className={cn(
                "h-3.5 w-3.5 transition-transform duration-300",
                refreshing ? "animate-spin text-brand" : "group-hover:rotate-45",
              )}
            />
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
            Deep review &amp; patches (<code className="font-mono text-fg">{status?.cloud_model ?? "gemini-3.5-flash-lite"}</code>).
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

      {/* Persistent API Key Cards (Gemini & Groq) */}
      <div className="grid grid-cols-1 gap-4 border-t border-border pt-4 md:grid-cols-2">
        {/* Google Gemini Key */}
        <div className="rounded-lg border border-border bg-surface-2/40 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-fg">
              <KeyRound className="h-3.5 w-3.5 text-brand" />
              Google Gemini API Key
            </div>
            <Badge tone={status?.cloud_source === "saved" ? "success" : status?.cloud_source === "env" ? "brand" : "neutral"}>
              {status?.cloud_source === "saved"
                ? `Saved (${status.cloud_key_hint ?? "active"})`
                : status?.cloud_source === "env"
                  ? `From .env (${status.cloud_key_hint ?? "active"})`
                  : "Not Set"}
            </Badge>
          </div>
          <div className="space-y-2">
            <label htmlFor="gemini-api-key" className="block text-[11.5px] font-medium text-fg-muted">
              API Key {status?.cloud_configured ? "(enter a new key to replace)" : ""}
            </label>
            <div className="relative flex items-center">
              <input
                id="gemini-api-key"
                type={showGeminiKey ? "text" : "password"}
                value={geminiKey}
                onChange={(e) => setGeminiKey(e.target.value)}
                placeholder={status?.cloud_key_hint ? `Current: ${status.cloud_key_hint}` : "Paste Gemini API key..."}
                autoComplete="off"
                className="h-9 w-full rounded-md border border-border bg-surface px-3 pr-9 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowGeminiKey((v) => !v)}
                aria-label={showGeminiKey ? "Hide Gemini API key" : "Show Gemini API key"}
                className="absolute right-2.5 text-fg-muted hover:text-fg cursor-pointer"
              >
                {showGeminiKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
          <div>
            <label htmlFor="gemini-model" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
              Model (optional)
            </label>
            <input
              id="gemini-model"
              type="text"
              value={geminiModel}
              onChange={(e) => setGeminiModel(e.target.value)}
              placeholder="gemini-3.5-flash-lite"
              className="h-9 w-full rounded-md border border-border bg-surface px-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <a
              href="https://aistudio.google.com/apikey"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11.5px] text-brand hover:underline"
            >
              Get free Gemini key
              <ExternalLink className="h-3 w-3" />
            </a>
            <div className="flex items-center gap-2">
              {status?.cloud_source === "saved" && (
                <Button
                  size="sm"
                  variant="ghost"
                  loading={removingKey === "gemini"}
                  onClick={() => void handleRemoveKey("gemini")}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove
                </Button>
              )}
              <Button
                size="sm"
                variant="primary"
                loading={savingKey === "gemini"}
                onClick={() => void handleSaveKey("gemini")}
              >
                Save Gemini Key
              </Button>
            </div>
          </div>
        </div>

        {/* Groq Key */}
        <div className="rounded-lg border border-border bg-surface-2/40 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-fg">
              <Zap className="h-3.5 w-3.5 text-medium" />
              Groq API Key
            </div>
            <Badge tone={status?.groq_source === "saved" ? "success" : status?.groq_source === "env" ? "brand" : "neutral"}>
              {status?.groq_source === "saved"
                ? `Saved (${status.groq_key_hint ?? "active"})`
                : status?.groq_source === "env"
                  ? `From .env (${status.groq_key_hint ?? "active"})`
                  : "Not Set"}
            </Badge>
          </div>
          <div className="space-y-2">
            <label htmlFor="groq-api-key" className="block text-[11.5px] font-medium text-fg-muted">
              API Key {status?.groq_configured ? "(enter a new key to replace)" : ""}
            </label>
            <div className="relative flex items-center">
              <input
                id="groq-api-key"
                type={showGroqKey ? "text" : "password"}
                value={groqKey}
                onChange={(e) => setGroqKey(e.target.value)}
                placeholder={status?.groq_key_hint ? `Current: ${status.groq_key_hint}` : "Paste Groq API key (gsk_...)"}
                autoComplete="off"
                className="h-9 w-full rounded-md border border-border bg-surface px-3 pr-9 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowGroqKey((v) => !v)}
                aria-label={showGroqKey ? "Hide Groq API key" : "Show Groq API key"}
                className="absolute right-2.5 text-fg-muted hover:text-fg cursor-pointer"
              >
                {showGroqKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
          <div>
            <label htmlFor="groq-model" className="mb-1 block text-[11.5px] font-medium text-fg-muted">
              Model (optional)
            </label>
            <input
              id="groq-model"
              type="text"
              value={groqModel}
              onChange={(e) => setGroqModel(e.target.value)}
              placeholder="llama-3.3-70b-versatile"
              className="h-9 w-full rounded-md border border-border bg-surface px-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <a
              href="https://console.groq.com/keys"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11.5px] text-brand hover:underline"
            >
              Get free Groq key
              <ExternalLink className="h-3 w-3" />
            </a>
            <div className="flex items-center gap-2">
              {status?.groq_source === "saved" && (
                <Button
                  size="sm"
                  variant="ghost"
                  loading={removingKey === "groq"}
                  onClick={() => void handleRemoveKey("groq")}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove
                </Button>
              )}
              <Button
                size="sm"
                variant="primary"
                loading={savingKey === "groq"}
                onClick={() => void handleSaveKey("groq")}
              >
                Save Groq Key
              </Button>
            </div>
          </div>
        </div>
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
              onClick={() => void switchMode(activeMode, undefined, true)}
            >
              Save
            </Button>
          </div>
        </div>
      </div>

      <p className="text-[11.5px] text-fg-muted">
        API keys entered here are Fernet-encrypted and saved in <code className="font-mono text-fg">storage/llm_preferences.json</code> on the backend — they survive reloads and restarts, and plaintext keys are never sent back to the browser.
      </p>
    </div>
  );
}
