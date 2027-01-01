"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { ArrowRight, FolderGit2, Search, SearchCode } from "lucide-react";
import { api } from "@/lib/api";
import type { Finding, Repository } from "@/lib/types";
import { useApp } from "./AppProvider";
import { SeverityBadge } from "@/components/findings/SeverityBadge";

export function GlobalSearchModal() {
  const router = useRouter();
  const { searchOpen, setSearchOpen } = useApp();
  const [query, setQuery] = React.useState("");
  const [repos, setRepos] = React.useState<Repository[]>([]);
  const [findings, setFindings] = React.useState<Array<Finding & { repoName: string }>>([]);
  const [loading, setLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState<string | null>(null);

  const closeModal = React.useCallback(() => {
    setSearchOpen(false);
    setQuery("");
    setSearchError(null);
  }, [setSearchOpen]);

  React.useEffect(() => {
    if (!searchOpen) return;
    let active = true;
    setLoading(true);
    setSearchError(null);
    (async () => {
      try {
        const repoList = await api.listRepositories();
        if (!active) return;
        setRepos(repoList);
        const allFindings: Array<Finding & { repoName: string }> = [];
        for (const r of repoList.slice(0, 6)) {
          try {
            const jobs = await api.listRepositoryAnalyses(r.id);
            if (jobs.length > 0) {
              const items = await api.getFindings(jobs[0].id);
              allFindings.push(...items.slice(0, 20).map((f) => ({ ...f, repoName: r.repository_name })));
            }
          } catch {
            // skip individual repo errors in search index
          }
        }
        if (active) setFindings(allFindings);
      } catch (err) {
        if (active) {
          setRepos([]);
          setFindings([]);
          setSearchError(err instanceof Error ? err.message : "Could not reach backend API.");
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [searchOpen]);

  React.useEffect(() => {
    if (!searchOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeModal();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [searchOpen, closeModal]);

  const q = query.trim().toLowerCase();
  const matchedRepos = repos.filter(
    (r) =>
      !q ||
      r.repository_name.toLowerCase().includes(q) ||
      (r.language ?? "").toLowerCase().includes(q),
  );
  const matchedFindings = findings
    .filter(
      (f) =>
        !q ||
        f.title.toLowerCase().includes(q) ||
        f.file_path.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q),
    )
    .slice(0, 8);

  const navigate = (href: string) => {
    setSearchOpen(false);
    setQuery("");
    router.push(href);
  };

  return (
    <AnimatePresence>
      {searchOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Global search"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            className="absolute inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={closeModal}
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: -8 }}
            transition={{ duration: 0.16 }}
            className="relative z-10 w-full max-w-xl overflow-hidden rounded-lg border border-border bg-surface shadow-2xl"
          >
            <div className="flex items-center gap-2.5 border-b border-border px-4 py-3">
              <Search className="h-4 w-4 text-fg-muted shrink-0" />
              <input
                autoFocus
                aria-label="Search repositories, files, or findings"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search repositories, files, or findings..."
                className="w-full bg-transparent text-[13.5px] text-fg placeholder:text-fg-muted focus:outline-none"
              />
              <kbd className="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-fg-muted">
                ESC
              </kbd>
            </div>
            <div className="max-h-[60vh] overflow-y-auto p-2 space-y-3">
              {loading && (
                <div className="px-3 py-6 text-center text-[12px] text-fg-muted">Indexing workspace...</div>
              )}

              {!loading && matchedRepos.length > 0 && (
                <div>
                  <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-fg-muted">
                    Repositories
                  </div>
                  {matchedRepos.slice(0, 5).map((repo) => (
                    <button
                      key={repo.id}
                      type="button"
                      onClick={() => navigate(`/configure?repoId=${repo.id}`)}
                      className="flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left hover:bg-surface-2 transition-colors cursor-pointer"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <FolderGit2 className="h-4 w-4 text-fg-muted shrink-0" />
                        <span className="truncate text-[13px] font-medium text-fg">
                          {repo.repository_name}
                        </span>
                        {repo.language && (
                          <span className="font-mono text-[11px] text-fg-muted">{repo.language}</span>
                        )}
                      </div>
                      <ArrowRight className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                    </button>
                  ))}
                </div>
              )}

              {!loading && matchedFindings.length > 0 && (
                <div>
                  <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-fg-muted">
                    Findings
                  </div>
                  {matchedFindings.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => navigate(`/findings?analysisId=${f.analysis_id}&findingId=${f.id}`)}
                      className="flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left hover:bg-surface-2 transition-colors cursor-pointer"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <SearchCode className="h-3.5 w-3.5 text-fg-muted shrink-0" />
                        <span className="truncate text-[12.5px] text-fg">{f.title}</span>
                        <span className="hidden sm:inline truncate font-mono text-[11px] text-fg-muted">
                          {f.file_path}:{f.line_start}
                        </span>
                      </div>
                      <SeverityBadge severity={f.severity} />
                    </button>
                  ))}
                </div>
              )}

              {!loading && searchError && (
                <div className="px-3 py-6 text-center text-[12.5px] text-critical">
                  {searchError}
                </div>
              )}

              {!loading && !searchError && matchedRepos.length === 0 && matchedFindings.length === 0 && (
                <div className="px-3 py-8 text-center text-[12.5px] text-fg-muted">
                  No matching repositories or findings found.
                </div>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
