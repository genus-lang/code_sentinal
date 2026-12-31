"use client";

import * as React from "react";
import { ArrowRight, Globe, Lock, RefreshCw, Search, Star } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { GitHubRemoteRepo, RepositoryDetail } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Skeleton } from "@/components/ui/Skeleton";
import { useApp } from "@/components/layout/AppProvider";
import { cn, formatRelativeTime } from "@/lib/utils";

interface GitHubRepoPickerProps {
  onImported: (detail: RepositoryDetail) => void;
}

export function GitHubRepoPicker({ onImported }: GitHubRepoPickerProps) {
  const { toast } = useApp();
  const [repos, setRepos] = React.useState<GitHubRemoteRepo[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [query, setQuery] = React.useState("");
  const [visibility, setVisibility] = React.useState<"all" | "public" | "private">("all");
  const [importingId, setImportingId] = React.useState<number | null>(null);

  const loadRepos = React.useCallback(
    async (manual = false) => {
      const startedAt = Date.now();
      if (manual) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const list = await api.listLinkedGitHubRepos();
        if (manual) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 550) {
            await new Promise((resolve) => setTimeout(resolve, 550 - elapsed));
          }
        }
        setRepos(list);
        if (manual) {
          toast({
            tone: "success",
            title: "Repositories refreshed",
            description: `Loaded ${list.length} GitHub repositor${list.length === 1 ? "y" : "ies"}.`,
          });
        }
      } catch (err) {
        const msg = err instanceof ApiError ? err.message : "Could not load GitHub repositories.";
        setError(msg);
        if (manual) {
          toast({
            tone: "error",
            title: "Could not refresh repositories",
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
    void loadRepos(false);
  }, [loadRepos]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return repos.filter((r) => {
      if (visibility === "public" && r.private) return false;
      if (visibility === "private" && !r.private) return false;
      if (
        q &&
        !r.full_name.toLowerCase().includes(q) &&
        !(r.description ?? "").toLowerCase().includes(q) &&
        !(r.language ?? "").toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [repos, query, visibility]);

  const handleImport = async (repo: GitHubRemoteRepo) => {
    setImportingId(repo.id);
    try {
      const detail = await api.importLinkedGitHubRepo({
        full_name: repo.full_name,
        clone_url: repo.clone_url,
        branch: repo.default_branch,
        repository_name: repo.name,
      });
      toast({
        tone: "success",
        title: `Imported ${repo.full_name}`,
        description: `Indexed ${detail.total_files} file(s) from branch '${detail.default_branch}'.`,
      });
      onImported(detail);
    } catch (err) {
      toast({
        tone: "error",
        title: "Import failed",
        description: err instanceof ApiError ? err.message : "Could not clone repository.",
      });
    } finally {
      setImportingId(null);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-fg-muted" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search your public & private GitHub repositories..."
            className="h-9 w-full rounded-md border border-border bg-surface-2 pl-8 pr-3 text-[12.5px] text-fg placeholder:text-fg-muted focus:border-brand focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-1.5">
          {(["all", "public", "private"] as const).map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => setVisibility(v)}
              className={cn(
                "rounded-md border px-2.5 py-1.5 text-[11.5px] font-medium capitalize transition-colors cursor-pointer",
                visibility === v
                  ? "border-brand bg-brand-subtle text-brand"
                  : "border-border bg-surface-2 text-fg-secondary hover:text-fg",
              )}
            >
              {v}
            </button>
          ))}
          <Button
            variant="outline"
            size="sm"
            onClick={() => void loadRepos(true)}
            disabled={loading || refreshing}
            aria-label="Refresh GitHub repositories"
            title="Refresh GitHub repositories"
            className="group active:scale-95 transition-transform"
          >
            <RefreshCw
              className={cn(
                "h-3.5 w-3.5 transition-transform duration-300",
                loading || refreshing ? "animate-spin text-brand" : "group-hover:rotate-45",
              )}
            />
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-critical/30 bg-critical/10 px-3.5 py-2.5 text-[12.5px] text-critical">
          {error}
        </div>
      )}

      {loading ? (
        <div className="space-y-2">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-[64px] w-full" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-md border border-dashed border-border py-8 text-center text-[12.5px] text-fg-muted">
          No GitHub repositories match your filter.
        </div>
      ) : (
        <div className="max-h-[420px] overflow-y-auto divide-y divide-border rounded-lg border border-border bg-bg/40">
          {filtered.map((repo) => (
            <div
              key={repo.id}
              className="flex flex-col gap-3 px-4 py-3 hover:bg-surface-2/50 transition-colors sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="truncate font-mono text-[13px] font-medium text-fg">
                    {repo.full_name}
                  </span>
                  <Badge tone={repo.private ? "medium" : "neutral"}>
                    {repo.private ? <Lock className="h-2.5 w-2.5" /> : <Globe className="h-2.5 w-2.5" />}
                    {repo.private ? "Private" : "Public"}
                  </Badge>
                  {repo.language && <Badge tone="neutral">{repo.language}</Badge>}
                </div>
                {repo.description && (
                  <p className="truncate text-[12px] text-fg-secondary">{repo.description}</p>
                )}
                <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-fg-muted">
                  <span>branch: {repo.default_branch}</span>
                  <span className="inline-flex items-center gap-1">
                    <Star className="h-3 w-3" /> {repo.stargazers_count}
                  </span>
                  {repo.updated_at && <span>updated {formatRelativeTime(repo.updated_at)}</span>}
                </div>
              </div>
              <Button
                size="sm"
                loading={importingId === repo.id}
                disabled={importingId !== null && importingId !== repo.id}
                onClick={() => void handleImport(repo)}
                className="shrink-0"
              >
                Import
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
