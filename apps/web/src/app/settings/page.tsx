"use client";

import * as React from "react";
import { motion } from "framer-motion";
import { Container, Github, Moon, RefreshCw, Server, Sun } from "lucide-react";
import { api, API_BASE, ApiError } from "@/lib/api";
import type { GitHubConnectionResponse, SandboxStatus } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { GitHubConnectCard } from "@/components/github/GitHubConnectCard";
import { LLMProviderToggle } from "@/components/llm/LLMProviderToggle";
import { useApp } from "@/components/layout/AppProvider";
import { cn } from "@/lib/utils";

export default function SettingsPage() {
  const { theme, toggleTheme, toast } = useApp();
  const [sandbox, setSandbox] = React.useState<SandboxStatus | null>(null);
  const [ghConnection, setGhConnection] = React.useState<GitHubConnectionResponse | null>(null);
  const [refreshingSandbox, setRefreshingSandbox] = React.useState(false);

  const refreshSandbox = React.useCallback(
    async (manual = false) => {
      const startedAt = Date.now();
      if (manual) setRefreshingSandbox(true);
      try {
        const res = await api.getSandboxStatus();
        if (manual) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 550) {
            await new Promise((resolve) => setTimeout(resolve, 550 - elapsed));
          }
        }
        setSandbox(res);
        if (manual) {
          toast({
            tone: res.docker_daemon_running && res.sandbox_image_available ? "success" : "info",
            title: "Sandbox status refreshed",
            description: `Daemon: ${res.docker_daemon_running ? "Running" : "Offline"} · Image: ${res.sandbox_image_available ? "Ready" : "Not Built"}`,
          });
        }
      } catch (err) {
        if (manual) {
          toast({
            tone: "error",
            title: "Could not refresh sandbox status",
            description: err instanceof ApiError ? err.message : "Backend API is unreachable.",
          });
        } else {
          setSandbox(null);
        }
      } finally {
        if (manual) setRefreshingSandbox(false);
      }
    },
    [toast],
  );

  React.useEffect(() => {
    void refreshSandbox(false);
    api.getGitHubConnection().then(setGhConnection).catch(() => setGhConnection(null));
  }, [refreshSandbox]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div>
        <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
          Settings
        </h1>
        <p className="mt-1 text-[13.5px] text-fg-secondary">
          Environment diagnostics, hardened sandbox profile, and appearance preferences.
        </p>
      </div>

      {/* Appearance */}
      <div className="rounded-lg border border-border bg-surface p-5 flex items-center justify-between gap-4">
        <div>
          <h2 className="text-[14.5px] font-semibold text-fg">Interface Theme</h2>
          <p className="text-[12px] text-fg-secondary">Switch between dark developer mode and high-contrast light mode.</p>
        </div>
        <Button variant="secondary" onClick={toggleTheme}>
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          {theme === "dark" ? "Switch to Light" : "Switch to Dark"}
        </Button>
      </div>

      {/* AI Model Provider Toggle (Gemini vs Local Ollama) */}
      <LLMProviderToggle />

      {/* Backend API */}
      <div className="rounded-lg border border-border bg-surface p-5 space-y-2">
        <div className="flex items-center gap-2 text-[14.5px] font-semibold text-fg">
          <Server className="h-4 w-4 text-brand" />
          Backend API Endpoint
        </div>
        <p className="font-mono text-[12.5px] text-fg-secondary">{API_BASE}</p>
        <p className="text-[11.5px] text-fg-muted">
          Override via <code className="font-mono">NEXT_PUBLIC_API_URL</code> in <code className="font-mono">apps/web/.env.local</code>.
        </p>
      </div>

      {/* Sandbox security profile */}
      <div className="rounded-lg border border-border bg-surface p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[14.5px] font-semibold text-fg">
            <Container className="h-4 w-4 text-brand" />
            Hardened Docker Sandbox
          </div>
          <div className="flex items-center gap-2">
            {sandbox && (
              <>
                <Badge tone={sandbox.docker_daemon_running ? "success" : "medium"}>
                  Daemon: {sandbox.docker_daemon_running ? "Running" : "Offline"}
                </Badge>
                <Badge tone={sandbox.sandbox_image_available ? "success" : "neutral"}>
                  Image: {sandbox.sandbox_image_available ? "Ready" : "Not Built"}
                </Badge>
              </>
            )}
            <Button
              size="sm"
              variant="ghost"
              disabled={refreshingSandbox}
              onClick={() => void refreshSandbox(true)}
              aria-label="Refresh sandbox status"
              title="Refresh Docker sandbox status"
              className="group active:scale-95 transition-transform"
            >
              <RefreshCw
                className={cn(
                  "h-3.5 w-3.5 transition-transform duration-300",
                  refreshingSandbox ? "animate-spin text-brand" : "group-hover:rotate-45",
                )}
              />
            </Button>
          </div>
        </div>
        {sandbox ? (
          <>
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 text-[12px]">
              {Object.entries(sandbox.security_profile).map(([k, v]) => (
                <div key={k} className="rounded border border-border bg-surface-2/60 px-3 py-2">
                  <div className="text-[10.5px] text-fg-muted">{k}</div>
                  <div className="mt-0.5 font-mono text-fg">{String(v)}</div>
                </div>
              ))}
            </div>
            <p className="text-[11.5px] text-fg-muted">{sandbox.isolation_note}</p>
          </>
        ) : (
          <p className="text-[12.5px] text-fg-muted">Sandbox status unavailable (backend offline).</p>
        )}
      </div>

      {/* GitHub account linking */}
      <div className="space-y-2">
        <div className="flex items-center gap-2 text-[14.5px] font-semibold text-fg">
          <Github className="h-4 w-4 text-brand" />
          GitHub Account Connection
        </div>
        <GitHubConnectCard connection={ghConnection} onChange={setGhConnection} />
      </div>
    </motion.div>
  );
}
