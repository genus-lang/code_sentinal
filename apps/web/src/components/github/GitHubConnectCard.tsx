"use client";

import * as React from "react";
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  ExternalLink,
  Github,
  KeyRound,
  Loader2,
  LogOut,
  ShieldCheck,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { GitHubConnectionResponse, StartDeviceFlowResponse } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Dialog } from "@/components/ui/Dialog";
import { useApp } from "@/components/layout/AppProvider";

interface GitHubConnectCardProps {
  connection: GitHubConnectionResponse | null;
  onChange: (next: GitHubConnectionResponse) => void;
  compact?: boolean;
}

function formatElapsedDuration(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return "0s";
  const parsed = Date.parse(iso.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(iso) ? iso : `${iso}Z`);
  if (Number.isNaN(parsed)) return "—";
  const totalSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function GitHubConnectCard({ connection, onChange, compact = false }: GitHubConnectCardProps) {
  const { toast } = useApp();
  const [nowMs, setNowMs] = React.useState(() => Date.now());

  // Modal states
  const [deviceOpen, setDeviceOpen] = React.useState(false);
  const [tokenOpen, setTokenOpen] = React.useState(false);
  const [disconnectOpen, setDisconnectOpen] = React.useState(false);

  // Device Authorization Flow state
  const [githubIdInput, setGithubIdInput] = React.useState("");
  const [clientIdInput, setClientIdInput] = React.useState("");
  const [deviceSession, setDeviceSession] = React.useState<StartDeviceFlowResponse | null>(null);
  const [deviceStatusMsg, setDeviceStatusMsg] = React.useState("");
  const [deviceError, setDeviceError] = React.useState<string | null>(null);
  const [copiedCode, setCopiedCode] = React.useState(false);
  const [startingDevice, setStartingDevice] = React.useState(false);
  const pollTimerRef = React.useRef<number | null>(null);

  // PAT Token state
  const [tokenInput, setTokenInput] = React.useState("");
  const [tokenError, setTokenError] = React.useState<string | null>(null);
  const [submitting, setSubmitting] = React.useState(false);
  const [oauthLoading, setOauthLoading] = React.useState(false);

  const stopPolling = React.useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  React.useEffect(() => () => stopPolling(), [stopPolling]);

  // Live session uptime timer (connection never auto-disconnects — stays linked until Disconnect).
  React.useEffect(() => {
    if (!connection?.connected) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [connection?.connected, connection?.account?.connected_at]);

  // Auto-poll GitHub once a device code session is active.
  React.useEffect(() => {
    if (!deviceOpen || !deviceSession) {
      stopPolling();
      return;
    }

    let cancelled = false;
    let delayMs = Math.max(deviceSession.interval, 4) * 1000;

    const tick = async () => {
      if (cancelled) return;
      try {
        const res = await api.pollGitHubDeviceFlow({
          device_code: deviceSession.device_code,
          client_id: clientIdInput.trim() || undefined,
          expected_username: deviceSession.expected_username || undefined,
        });
        if (cancelled) return;

        if (res.status === "connected" && res.connection) {
          stopPolling();
          onChange(res.connection);
          setDeviceSession(null);
          setDeviceOpen(false);
          setDeviceStatusMsg("");
          toast({
            tone: "success",
            title: `GitHub @${res.connection.account?.login ?? ""} linked`,
            description: "CodeSentinel can now access your authorized repositories and Pull Requests.",
          });
          return;
        }
        if (res.status === "slow_down") {
          delayMs = Math.max(res.interval ?? 10, 10) * 1000;
          setDeviceStatusMsg(res.message);
        } else if (res.status === "pending") {
          setDeviceStatusMsg("Waiting for you to approve on GitHub...");
        } else {
          // expired | denied | mismatch | error
          stopPolling();
          setDeviceSession(null);
          setDeviceError(res.message || "GitHub authorization did not complete.");
          return;
        }
      } catch (err) {
        if (!cancelled) {
          setDeviceStatusMsg(err instanceof Error ? err.message : "Retrying check...");
        }
      }
      if (!cancelled) {
        pollTimerRef.current = window.setTimeout(() => void tick(), delayMs);
      }
    };

    pollTimerRef.current = window.setTimeout(() => void tick(), delayMs);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [deviceOpen, deviceSession, clientIdInput, onChange, stopPolling, toast]);

  const handleStartDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setDeviceError(null);
    setStartingDevice(true);
    try {
      const session = await api.startGitHubDeviceFlow({
        github_username: githubIdInput.trim() || undefined,
        client_id: clientIdInput.trim() || undefined,
      });
      setDeviceSession(session);
      setDeviceStatusMsg("Waiting for you to approve on GitHub...");
    } catch (err) {
      setDeviceError(err instanceof ApiError ? err.message : "Could not start GitHub verification.");
    } finally {
      setStartingDevice(false);
    }
  };

  const handleCopyCode = async () => {
    if (!deviceSession) return;
    try {
      await navigator.clipboard.writeText(deviceSession.user_code);
      setCopiedCode(true);
      window.setTimeout(() => setCopiedCode(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleWebOAuth = async () => {
    setOauthLoading(true);
    try {
      const { auth_url } = await api.getGitHubOAuthUrl();
      const parsed = new URL(auth_url);
      if (parsed.protocol !== "https:" || parsed.hostname.toLowerCase() !== "github.com") {
        throw new Error("Unexpected OAuth authorization URL.");
      }
      window.location.href = parsed.toString();
    } catch (err) {
      setOauthLoading(false);
      toast({
        tone: "info",
        title: "Using GitHub verification code flow",
        description: err instanceof Error ? err.message : "Web OAuth unavailable.",
      });
      setDeviceOpen(true);
    }
  };

  const handleLinkToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    if (cleaned.length < 10) {
      setTokenError("Paste a valid GitHub Personal Access Token.");
      return;
    }
    setTokenError(null);
    setSubmitting(true);
    try {
      const next = await api.connectGitHubToken(cleaned);
      onChange(next);
      setTokenInput("");
      setTokenOpen(false);
      toast({
        tone: "success",
        title: `Linked GitHub account @${next.account?.login ?? ""}`,
        description: "Your public and private repositories are now available to import.",
      });
    } catch (err) {
      setTokenError(err instanceof ApiError ? err.message : "Could not verify GitHub token.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDisconnect = async () => {
    setSubmitting(true);
    try {
      const next = await api.disconnectGitHub();
      onChange(next);
      setDisconnectOpen(false);
      toast({ tone: "info", title: "GitHub account disconnected" });
    } catch (err) {
      toast({
        tone: "error",
        title: "Failed to disconnect",
        description: err instanceof ApiError ? err.message : "Backend error.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  if (connection?.connected && connection.account) {
    const acc = connection.account;
    return (
      <>
        <div className="rounded-lg border border-success/30 bg-surface p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-3 min-w-0">
            {acc.avatar_url ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img
                src={acc.avatar_url}
                alt={acc.login}
                className="h-10 w-10 rounded-full border border-border shrink-0"
              />
            ) : (
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-border bg-surface-2 text-fg">
                <Github className="h-5 w-5" />
              </div>
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[14px] font-semibold text-fg truncate">
                  {acc.name || acc.login}
                </span>
                {acc.html_url ? (
                  <a
                    href={acc.html_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-[12px] text-brand hover:underline"
                  >
                    @{acc.login}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <span className="font-mono text-[12px] text-fg-secondary">@{acc.login}</span>
                )}
                <Badge tone="success">
                  <CheckCircle2 className="h-3 w-3" />
                  Connected ({acc.auth_method.replace("_", " ").toUpperCase()})
                </Badge>
              </div>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-fg-muted">
                  <span className="inline-flex items-center gap-1 font-mono text-fg-secondary" title="Stays connected until you click Disconnect">
                    <Clock className="h-3 w-3 text-success" />
                    Active {formatElapsedDuration(acc.connected_at, nowMs)}
                  </span>
                  <span>·</span>
                  <span>Stays connected until you disconnect</span>
                  {!compact && acc.scopes.length > 0 && (
                    <>
                      <span>·</span>
                      <span className="font-mono">scopes: {acc.scopes.join(", ")}</span>
                    </>
                  )}
                </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={() => setDisconnectOpen(true)} className="shrink-0">
            <LogOut className="h-3.5 w-3.5" />
            Disconnect
          </Button>
        </div>

        <Dialog
          open={disconnectOpen}
          onClose={() => setDisconnectOpen(false)}
          title="Disconnect GitHub Account?"
          description={`This removes @${acc.login}'s encrypted token from CodeSentinel. Already imported repositories remain intact.`}
          footer={
            <>
              <Button variant="outline" onClick={() => setDisconnectOpen(false)}>Cancel</Button>
              <Button variant="danger" loading={submitting} onClick={() => void handleDisconnect()}>
                Disconnect
              </Button>
            </>
          }
        >
          <p>You can reconnect anytime via GitHub verification or a Personal Access Token.</p>
        </Dialog>
      </>
    );
  }

  return (
    <>
      <div className="rounded-lg border border-border bg-surface p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-border bg-surface-2 text-fg">
              <Github className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-[14.5px] font-semibold text-fg">Link your GitHub account</h3>
              <p className="mt-0.5 text-[12.5px] text-fg-secondary">
                Enter your GitHub ID, approve CodeSentinel on GitHub, and instantly manage repos, Pull Requests, and reviews.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button
              variant="primary"
              loading={oauthLoading}
              onClick={() => {
                if (connection?.oauth_configured) void handleWebOAuth();
                else setDeviceOpen(true);
              }}
            >
              <Github className="h-4 w-4" />
              Link with GitHub
            </Button>
            <Button variant="secondary" onClick={() => setTokenOpen(true)}>
              <KeyRound className="h-3.5 w-3.5" />
              Use Token
            </Button>
          </div>
        </div>

        <div className="flex items-center gap-2 rounded-md border border-border bg-surface-2/50 px-3 py-2 text-[11.5px] text-fg-muted">
          <ShieldCheck className="h-3.5 w-3.5 text-success shrink-0" />
          <span>
            You approve access directly on github.com. Tokens are encrypted at rest (Fernet AES) and never exposed to the browser.
          </span>
        </div>
      </div>

      {/* Device Authorization Flow Modal */}
      <Dialog
        open={deviceOpen}
        onClose={() => {
          stopPolling();
          setDeviceSession(null);
          setDeviceError(null);
          setDeviceOpen(false);
        }}
        title="Verify & Link Your GitHub Account"
        description="GitHub will ask you to confirm this code and grant CodeSentinel AI access."
        footer={
          !deviceSession ? (
            <>
              <Button variant="outline" onClick={() => setDeviceOpen(false)}>Cancel</Button>
              <Button type="submit" form="gh-device-form" loading={startingDevice}>
                <Github className="h-4 w-4" />
                Verify on GitHub
              </Button>
            </>
          ) : (
            <Button
              variant="outline"
              onClick={() => {
                stopPolling();
                setDeviceSession(null);
                setDeviceError(null);
              }}
            >
              Start Over
            </Button>
          )
        }
      >
        {!deviceSession ? (
          <form id="gh-device-form" onSubmit={handleStartDevice} className="space-y-4">
            <div>
              <label htmlFor="gh-username-input" className="mb-1.5 block text-[12px] font-medium text-fg">
                Your GitHub Username / ID
              </label>
              <input
                id="gh-username-input"
                type="text"
                autoFocus
                value={githubIdInput}
                onChange={(e) => setGithubIdInput(e.target.value)}
                placeholder="e.g. your-github-username"
                className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-fg-muted">
                We verify that the GitHub account you approve matches this username.
              </p>
            </div>

            {!connection?.device_flow_configured && (
              <div className="space-y-2 rounded-md border border-border bg-surface-2/60 p-3">
                <label htmlFor="gh-client-id" className="block text-[12px] font-medium text-fg">
                  One-time GitHub OAuth App Client ID
                </label>
                <input
                  id="gh-client-id"
                  type="text"
                  required
                  value={clientIdInput}
                  onChange={(e) => setClientIdInput(e.target.value)}
                  placeholder="Ov23li..."
                  className="h-9 w-full rounded-md border border-border bg-surface px-3 font-mono text-[12px] text-fg focus:border-brand focus:outline-none"
                />
                <p className="text-[11px] text-fg-muted leading-relaxed">
                  GitHub requires an OAuth App Client ID to show the official authorization screen.{" "}
                  <a
                    href="https://github.com/settings/applications/new"
                    target="_blank"
                    rel="noreferrer"
                    className="text-brand hover:underline inline-flex items-center gap-0.5"
                  >
                    Create one in 20 seconds <ExternalLink className="h-3 w-3" />
                  </a>
                  , check <strong>Enable Device Flow</strong> (no Client Secret needed!), or add{" "}
                  <code className="font-mono">GITHUB_CLIENT_ID</code> to <code className="font-mono">.env</code>.
                </p>
              </div>
            )}

            {deviceError && <p className="text-[12px] text-critical">{deviceError}</p>}
          </form>
        ) : (
          <div className="space-y-4 text-center py-2">
            <p className="text-[12.5px] text-fg-secondary">
              Copy this one-time verification code and approve it on GitHub:
            </p>
            <div className="flex items-center justify-center gap-2">
              <span className="rounded-lg border border-brand/40 bg-brand-subtle/30 px-5 py-3 font-mono text-[26px] font-bold tracking-[0.2em] text-fg select-all">
                {deviceSession.user_code}
              </span>
              <Button variant="secondary" size="sm" onClick={() => void handleCopyCode()}>
                {copiedCode ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
              </Button>
            </div>
            <a
              href={deviceSession.verification_uri}
              target="_blank"
              rel="noreferrer"
              className="inline-flex h-10 items-center justify-center gap-2 rounded-md bg-brand px-5 text-[13px] font-medium text-white hover:bg-brand-hover transition-colors"
            >
              Open GitHub to Authorize
              <ExternalLink className="h-4 w-4" />
            </a>
            <div className="flex items-center justify-center gap-2 text-[12px] text-fg-muted">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-brand" />
              <span>{deviceStatusMsg || "Waiting for your approval on GitHub..."}</span>
            </div>
          </div>
        )}
      </Dialog>

      {/* Personal Access Token Modal */}
      <Dialog
        open={tokenOpen}
        onClose={() => {
          setTokenOpen(false);
          setTokenInput("");
          setTokenError(null);
        }}
        title="Link GitHub with Personal Access Token"
        description="Alternative direct link without registering an OAuth App."
        footer={
          <>
            <Button
              variant="outline"
              onClick={() => {
                setTokenOpen(false);
                setTokenInput("");
                setTokenError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" form="gh-token-form" loading={submitting}>
              Verify &amp; Link Account
            </Button>
          </>
        }
      >
        <form id="gh-token-form" onSubmit={handleLinkToken} className="space-y-4">
          <div className="rounded-md border border-border bg-surface-2/60 p-3 text-[12px] space-y-2">
            <p className="font-medium text-fg">Quick 1-click setup on GitHub:</p>
            <a
              href="https://github.com/settings/tokens/new?scopes=repo,read:user&description=CodeSentinel+AI"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-brand font-medium hover:underline"
            >
              Generate pre-configured token on GitHub
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
            <p className="text-[11px] text-fg-muted">
              Pre-selects <code className="font-mono">repo</code> and <code className="font-mono">read:user</code> scopes.
              Choose <strong className="text-fg">No expiration</strong> on GitHub so it stays connected until you click Disconnect.
            </p>
          </div>

          <div>
            <label htmlFor="gh-pat-input" className="mb-1.5 block text-[12px] font-medium text-fg">
              GitHub Personal Access Token
            </label>
            <input
              id="gh-pat-input"
              type="password"
              autoFocus
              autoComplete="off"
              value={tokenInput}
              onChange={(e) => {
                setTokenInput(e.target.value);
                if (tokenError) setTokenError(null);
              }}
              placeholder="ghp_... or github_pat_..."
              className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
            />
            {tokenError && <p className="mt-1.5 text-[12px] text-critical">{tokenError}</p>}
          </div>
        </form>
      </Dialog>
    </>
  );
}
