"use client";

import * as React from "react";
import { Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { motion } from "framer-motion";
import {
  ArrowRight,
  CheckCircle2,
  FileCode2,
  FolderGit2,
  Github,
  Link2,
  UploadCloud,
  X,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { GitHubConnectionResponse, Repository, RepositoryDetail } from "@/lib/types";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { GitHubConnectCard } from "@/components/github/GitHubConnectCard";
import { GitHubRepoPicker } from "@/components/github/GitHubRepoPicker";
import { useApp } from "@/components/layout/AppProvider";
import { cn, formatBytes, formatRelativeTime } from "@/lib/utils";

type IntakeMode = "github" | "url" | "zip";

function RepositoriesInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { toast } = useApp();

  const [mode, setMode] = React.useState<IntakeMode>("url");
  const [ghConnection, setGhConnection] = React.useState<GitHubConnectionResponse | null>(null);
  const [repos, setRepos] = React.useState<Repository[]>([]);
  const [selectedPreview, setSelectedPreview] = React.useState<RepositoryDetail | null>(null);
  const initializedModeRef = React.useRef(false);

  // URL form state
  const [repoUrl, setRepoUrl] = React.useState("");
  const [branch, setBranch] = React.useState("");
  const [urlError, setUrlError] = React.useState<string | null>(null);
  const [connecting, setConnecting] = React.useState(false);

  // Upload state
  const [dragActive, setDragActive] = React.useState(false);
  const [uploadFile, setUploadFile] = React.useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = React.useState(0);
  const [uploading, setUploading] = React.useState(false);
  const [uploadError, setUploadError] = React.useState<string | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  const loadData = React.useCallback(async () => {
    try {
      const [repoList, conn] = await Promise.all([
        api.listRepositories(),
        api.getGitHubConnection(),
      ]);
      setRepos(repoList);
      setGhConnection(conn);
      if (!initializedModeRef.current) {
        initializedModeRef.current = true;
        // Preserve GitHub tab if redirected back from OAuth/error query param.
        if (searchParams.get("github")) {
          setMode("github");
        } else {
          setMode(conn.connected ? "github" : "url");
        }
      }
    } catch {
      // gracefully show empty state if offline
    }
  }, [searchParams]);

  React.useEffect(() => {
    void loadData();
  }, [loadData]);

  React.useEffect(() => {
    const ghState = searchParams.get("github");
    if (ghState === "connected") {
      setMode("github");
      toast({ tone: "success", title: "GitHub account connected via OAuth" });
    } else if (ghState === "error") {
      const reason = searchParams.get("reason") ?? "Authorization failed.";
      setMode("github");
      toast({ tone: "error", title: "GitHub connection failed", description: reason });
    }
  }, [searchParams, toast]);

  const validateUrl = (value: string): string | null => {
    const trimmed = value.trim();
    if (!trimmed) return "Enter a repository URL or owner/repo shorthand.";
    if (/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(?:\.git)?\/?$/.test(trimmed)) return null;
    if (/^git@[A-Za-z0-9._-]+:[A-Za-z0-9._/-]+(?:\.git)?\/?$/.test(trimmed)) return null;
    try {
      const u = new URL(trimmed);
      if (u.protocol !== "https:") return "Only HTTPS repository URLs are permitted.";
      if (["localhost", "127.0.0.1"].includes(u.hostname.toLowerCase())) {
        return "Local/private hosts are blocked for security reasons.";
      }
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts.length < 2) return "URL must include owner/namespace and repository name.";
      return null;
    } catch {
      return "Enter a valid HTTPS URL, git@host:owner/repo.git, or owner/repo shorthand.";
    }
  };

  const handleConnectUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    const err = validateUrl(repoUrl);
    if (err) {
      setUrlError(err);
      return;
    }
    setUrlError(null);
    setConnecting(true);
    try {
      const detail = await api.connectRepository({
        repository_url: repoUrl.trim(),
        branch: branch.trim() || undefined,
      });
      setSelectedPreview(detail);
      setRepos((prev) => [detail, ...prev.filter((r) => r.id !== detail.id)]);
      toast({
        tone: "success",
        title: "Repository connected",
        description: `Indexed ${detail.total_files} files from ${detail.repository_name}.`,
      });
    } catch (error) {
      const msg = error instanceof ApiError ? error.message : "Failed to connect repository.";
      setUrlError(msg);
      toast({ tone: "error", title: "Connection failed", description: msg });
    } finally {
      setConnecting(false);
    }
  };

  const handleFileChosen = async (file: File) => {
    setUploadError(null);
    const isZip = file.name.toLowerCase().endsWith(".zip");
    const isSource = /\.(py|pyi|js|jsx|ts|tsx|mjs|cjs|mts|cts|go|rs|java|kt|c|cpp|cc|h|hpp|rb|php|cs|swift|scala|sql|sh)$/i.test(file.name);
    if (!isZip && !isSource) {
      setUploadError("Please select a .zip archive or a supported source file (.py, .js, .ts, etc.).");
      return;
    }
    if (file.size > 50 * 1024 * 1024) {
      setUploadError("File exceeds the 50 MB upload limit.");
      return;
    }

    // Abort any in-flight upload before starting a new one to prevent races.
    abortRef.current?.abort();
    setUploadFile(file);
    setUploadProgress(0);
    setUploading(true);
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const detail = isZip
        ? await api.uploadZip(file, setUploadProgress, controller.signal)
        : await api.uploadSingleFile(file, setUploadProgress, controller.signal);
      setSelectedPreview(detail);
      setRepos((prev) => [detail, ...prev.filter((r) => r.id !== detail.id)]);
      toast({
        tone: "success",
        title: isZip ? "ZIP archive indexed" : "Source file indexed",
        description: `Parsed ${detail.total_files} file(s) from ${detail.repository_name}.`,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : "Upload failed.";
      if (msg === "Upload cancelled.") {
        setUploadError(null);
        setUploadFile(null);
        toast({ tone: "info", title: "Upload cancelled" });
      } else {
        setUploadError(msg);
        toast({ tone: "error", title: "Upload error", description: msg });
      }
    } finally {
      setUploading(false);
      abortRef.current = null;
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files[0];
    if (file) void handleFileChosen(file);
  };

  const cancelUpload = () => {
    abortRef.current?.abort();
    setUploading(false);
    setUploadProgress(0);
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div>
        <h1 className="text-[26px] font-semibold tracking-tight text-fg leading-tight">
          Add Repository
        </h1>
        <p className="mt-1 text-[13.5px] text-fg-secondary">
          Connect your codebase and let CodeSentinel analyze its quality in an isolated working copy.
        </p>
      </div>

      {/* When GitHub is NOT linked, keep a clean one-click banner above URL intake; when linked, show the account strip */}
      {ghConnection && !ghConnection.connected && mode !== "github" && (
        <div className="flex flex-col gap-2 rounded-lg border border-border bg-surface px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5 text-[12.5px] text-fg-secondary">
            <Github className="h-4 w-4 text-brand shrink-0" />
            <span>
              Paste a repository link below, or <strong className="text-fg">link GitHub</strong> to select your repos directly without pasting URLs.
            </span>
          </div>
          <Button size="sm" variant="secondary" onClick={() => setMode("github")} className="shrink-0">
            Link GitHub
          </Button>
        </div>
      )}

      {/* Three intake selector cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {[
          {
            id: "github" as const,
            title: ghConnection?.connected ? "Select from GitHub" : "Link GitHub Account",
            desc: ghConnection?.connected && ghConnection.account
              ? `Connected as @${ghConnection.account.login} — pick any public or private repo directly.`
              : "Link GitHub once to pick any of your public or private repos without pasting URLs.",
            icon: Github,
          },
          {
            id: "url" as const,
            title: "Repository URL",
            desc: "Clone any public HTTPS repo (GitHub, GitLab, Bitbucket, Codeberg) or owner/repo.",
            icon: Link2,
          },
          {
            id: "zip" as const,
            title: "Upload ZIP / Source File",
            desc: "Drag and drop a ZIP archive or a single source file with bomb & path protection.",
            icon: UploadCloud,
          },
        ].map((opt) => {
          const Icon = opt.icon;
          const active = mode === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => setMode(opt.id)}
              className={cn(
                "rounded-lg border p-4 text-left transition-all duration-150 cursor-pointer",
                active
                  ? "border-brand bg-brand-subtle/40 ring-1 ring-brand/30"
                  : "border-border bg-surface hover:border-fg-muted/40",
              )}
            >
              <div className="flex items-center gap-2.5">
                <div
                  className={cn(
                    "flex h-8 w-8 items-center justify-center rounded-md border",
                    active
                      ? "border-brand/30 bg-brand/15 text-brand"
                      : "border-border bg-surface-2 text-fg-secondary",
                  )}
                >
                  <Icon className="h-4 w-4" />
                </div>
                <span className="text-[14px] font-medium text-fg">{opt.title}</span>
              </div>
              <p className="mt-2.5 text-[12px] text-fg-secondary leading-relaxed">{opt.desc}</p>
            </button>
          );
        })}
      </div>

      {/* Active intake panel */}
      <div className="rounded-lg border border-border bg-surface p-5">
        {mode === "url" && (
          <form onSubmit={handleConnectUrl} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
              <div className="sm:col-span-3">
                <label htmlFor="repo-url" className="mb-1.5 block text-[12px] font-medium text-fg">
                  Git Repository URL
                </label>
                <input
                  id="repo-url"
                  type="text"
                  value={repoUrl}
                  onChange={(e) => {
                    setRepoUrl(e.target.value);
                    if (urlError) setUrlError(null);
                  }}
                  placeholder="https://github.com/owner/repo  |  gitlab / bitbucket / codeberg  |  owner/repo"
                  className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg placeholder:text-fg-muted focus:border-brand focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="repo-branch" className="mb-1.5 block text-[12px] font-medium text-fg">
                  Branch <span className="text-fg-muted font-normal">(optional)</span>
                </label>
                <input
                  id="repo-branch"
                  type="text"
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                  placeholder="auto-detect"
                  className="h-9 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-[12.5px] text-fg focus:border-brand focus:outline-none"
                />
              </div>
            </div>
            {urlError && (
              <p className="text-[12px] text-critical">{urlError}</p>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <p className="text-[11.5px] text-fg-muted">
                Uses sparse partial clones to fetch only source code (fast even on 200 MB+ repos). Supports default-branch auto-detection, `/tree/branch` links, and SSH-style URLs.
              </p>
              <Button type="submit" loading={connecting}>
                Connect &amp; Index Repository
              </Button>
            </div>
          </form>
        )}

        {mode === "zip" && (
          <div className="space-y-4">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              className={cn(
                "flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-10 text-center transition-colors cursor-pointer",
                dragActive
                  ? "border-brand bg-brand-subtle/30"
                  : "border-border bg-surface-2/40 hover:border-fg-muted/60",
              )}
            >
              <UploadCloud className="mb-3 h-7 w-7 text-brand" strokeWidth={1.6} />
              <p className="text-[13.5px] font-medium text-fg">
                Drop a .zip repository archive or source file here
              </p>
              <p className="mt-1 text-[12px] text-fg-muted">
                Supports .zip (up to 50 MB) or single source files (.py, .js, .ts, .tsx, .go, .rs)
              </p>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                className="mt-4"
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                Browse Files
              </Button>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                accept=".zip,.py,.pyi,.js,.jsx,.ts,.tsx,.mjs,.cjs,.mts,.cts,.go,.rs,.java,.kt,.c,.cpp,.cc,.h,.hpp,.rb,.php,.cs,.swift,.scala,.sql,.sh"
                onClick={(e) => e.stopPropagation()}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleFileChosen(f);
                  e.target.value = "";
                }}
              />
            </div>

            {uploadFile && (
              <div className="rounded-md border border-border bg-surface-2/60 p-3">
                <div className="flex items-center justify-between gap-2 text-[12.5px]">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileCode2 className="h-4 w-4 text-brand shrink-0" />
                    <span className="truncate font-medium text-fg">{uploadFile.name}</span>
                    <span className="font-mono text-[11px] text-fg-muted">
                      {formatBytes(uploadFile.size)}
                    </span>
                  </div>
                  {uploading && (
                    <button
                      type="button"
                      onClick={cancelUpload}
                      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] text-fg-secondary hover:text-critical cursor-pointer"
                    >
                      <X className="h-3 w-3" /> Cancel
                    </button>
                  )}
                </div>
                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-border">
                  <div
                    className="h-full bg-brand transition-all duration-150"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}

            {uploadError && <p className="text-[12px] text-critical">{uploadError}</p>}
          </div>
        )}

        {mode === "github" && (
          <div className="space-y-5">
            <GitHubConnectCard
              connection={ghConnection}
              onChange={(next) => {
                setGhConnection(next);
                // Switch seamlessly between picker (when linked) and URL intake (when unlinked).
                setMode(next.connected ? "github" : "url");
              }}
            />
            {ghConnection?.connected && (
              <div className="space-y-2.5 pt-1">
                <h3 className="text-[13.5px] font-semibold text-fg">Select a Repository to Import</h3>
                <GitHubRepoPicker
                  onImported={(detail) => {
                    setSelectedPreview(detail);
                    setRepos((prev) => [detail, ...prev.filter((r) => r.id !== detail.id)]);
                  }}
                />
              </div>
            )}
          </div>
        )}
      </div>

      {/* Selected repository preview */}
      {selectedPreview && (
        <div className="rounded-lg border border-brand/35 bg-surface p-5">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-success" />
                <span className="text-[12px] font-medium text-success">Ready for Analysis</span>
              </div>
              <h2 className="text-[18px] font-semibold text-fg">{selectedPreview.repository_name}</h2>
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <Badge tone="brand">{selectedPreview.language ?? "unknown"}</Badge>
                <Badge tone="neutral">{selectedPreview.source_type}</Badge>
                <Badge tone="neutral">branch: {selectedPreview.default_branch}</Badge>
                <span className="font-mono text-fg-muted">{selectedPreview.total_files} files</span>
                {selectedPreview.frameworks.map((fw) => (
                  <Badge key={fw} tone="neutral">
                    {fw}
                  </Badge>
                ))}
              </div>
            </div>
            <Button onClick={() => router.push(`/configure?repoId=${selectedPreview.id}`)}>
              Continue to Analysis Configuration
              <ArrowRight className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}

      {/* Existing ingested repositories */}
      <div className="rounded-lg border border-border bg-surface overflow-hidden">
        <div className="border-b border-border px-5 py-3.5">
          <h2 className="text-[14px] font-semibold text-fg">Connected Repositories ({repos.length})</h2>
        </div>
        {repos.length === 0 ? (
          <div className="px-5 py-8 text-center text-[12.5px] text-fg-muted">
            No repositories uploaded yet.
          </div>
        ) : (
          <div className="divide-y divide-border">
            {repos.map((r) => (
              <div
                key={r.id}
                className="flex flex-col gap-2 px-5 py-3 hover:bg-surface-2/50 transition-colors sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <FolderGit2 className="h-4 w-4 text-fg-muted shrink-0" />
                  <div className="min-w-0">
                    <p className="truncate text-[13px] font-medium text-fg">{r.repository_name}</p>
                    <p className="font-mono text-[11px] text-fg-muted">
                      {r.language ?? "unknown"} · {r.total_files} files · added {formatRelativeTime(r.created_at)}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone="neutral">{r.source_type}</Badge>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => router.push(`/configure?repoId=${r.id}`)}
                  >
                    Configure Analysis
                    <ArrowRight className="h-3 w-3" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </motion.div>
  );
}

export default function RepositoriesPage() {
  return (
    <Suspense fallback={<div className="text-[13px] text-fg-muted">Loading repositories...</div>}>
      <RepositoriesInner />
    </Suspense>
  );
}
