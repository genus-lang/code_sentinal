"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ChevronRight, Menu, Moon, Search, Sun } from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useApp } from "./AppProvider";

const ROUTE_LABELS: Record<string, string> = {
  "/": "Overview",
  "/repositories": "Repositories",
  "/configure": "Configure Analysis",
  "/history": "Analysis History",
  "/findings": "Findings",
  "/review": "Code Review",
  "/reliability": "Reliability",
  "/github": "GitHub Integration",
  "/benchmarks": "Benchmarks",
  "/settings": "Settings",
};

export function Topbar({ onOpenMobile }: { onOpenMobile: () => void }) {
  const pathname = usePathname();
  const { theme, toggleTheme, setSearchOpen } = useApp();
  const [apiOnline, setApiOnline] = React.useState<boolean | null>(null);
  const [phaseLabel, setPhaseLabel] = React.useState<string>("");

  React.useEffect(() => {
    let mounted = true;
    api
      .health()
      .then((res) => {
        if (!mounted) return;
        setApiOnline(res.status === "ok");
        setPhaseLabel(res.phase === "12" ? "v1.2.0" : `p${res.phase}`);
      })
      .catch(() => {
        if (mounted) setApiOnline(false);
      });
    return () => {
      mounted = false;
    };
  }, [pathname]);

  const currentLabel = ROUTE_LABELS[pathname] ?? "Workspace";

  return (
    <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-border bg-sidebar/85 px-4 backdrop-blur-md lg:px-6">
      {/* Left: mobile menu + breadcrumb */}
      <div className="flex items-center gap-2.5 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation menu"
          className="rounded-md p-1.5 text-fg-secondary hover:bg-surface-2 hover:text-fg lg:hidden cursor-pointer"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="flex items-center gap-1.5 text-[12.5px] min-w-0">
          <Link href="/" className="text-fg-muted hover:text-fg transition-colors hidden sm:inline">
            CodeSentinel
          </Link>
          <ChevronRight className="h-3.5 w-3.5 text-fg-muted hidden sm:inline shrink-0" />
          <span className="truncate font-medium text-fg">{currentLabel}</span>
        </div>
      </div>

      {/* Right: search trigger, API status, theme toggle */}
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => setSearchOpen(true)}
          className="flex h-8 items-center gap-2 rounded-md border border-border bg-surface-2/70 px-2.5 text-[12px] text-fg-muted hover:border-fg-muted/40 hover:text-fg transition-colors cursor-pointer"
        >
          <Search className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Search repos &amp; findings...</span>
          <kbd className="hidden md:inline-flex items-center rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-fg-muted">
            Ctrl K
          </kbd>
        </button>

        <Link
          href="/settings"
          title="Backend API status"
          className={cn(
            "hidden sm:inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition-colors",
            apiOnline === true
              ? "border-success/30 bg-success/10 text-success"
              : apiOnline === false
                ? "border-critical/30 bg-critical/10 text-critical"
                : "border-border bg-surface-2 text-fg-muted",
          )}
        >
          <span
            className={cn(
              "h-1.5 w-1.5 rounded-full",
              apiOnline === true
                ? "bg-success"
                : apiOnline === false
                  ? "bg-critical"
                  : "bg-fg-muted animate-pulse",
            )}
          />
          {apiOnline === true
            ? `API Live ${phaseLabel}`
            : apiOnline === false
              ? "API Offline"
              : "Connecting"}
        </Link>

        <button
          type="button"
          onClick={toggleTheme}
          aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          className="flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface-2/60 text-fg-secondary hover:text-fg transition-colors cursor-pointer"
        >
          {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
      </div>
    </header>
  );
}
