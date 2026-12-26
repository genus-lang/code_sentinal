"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  FolderGit2,
  GitPullRequest,
  History,
  LayoutDashboard,
  Moon,
  SearchCode,
  Settings,
  Shield,
  SlidersHorizontal,
  Sun,
  X,
} from "lucide-react";
import { api, API_BASE } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useApp } from "./AppProvider";

interface NavItem {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  external?: boolean;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Overview",
    items: [{ label: "Dashboard", href: "/", icon: LayoutDashboard }],
  },
  {
    title: "Analysis",
    items: [
      { label: "Repositories", href: "/repositories", icon: FolderGit2 },
      { label: "Configure Analysis", href: "/configure", icon: SlidersHorizontal },
      { label: "Analysis History", href: "/history", icon: History },
      { label: "Findings", href: "/findings", icon: SearchCode },
    ],
  },
  {
    title: "Developer Tools",
    items: [
      { label: "Code Review", href: "/review", icon: Activity },
      { label: "Reliability", href: "/reliability", icon: Shield },
      { label: "GitHub Integration", href: "/github", icon: GitPullRequest },
      { label: "Benchmarks", href: "/benchmarks", icon: BarChart3 },
    ],
  },
  {
    title: "Management",
    items: [
      { label: "Settings", href: "/settings", icon: Settings },
      {
        label: "API Docs",
        href: `${API_BASE}/docs`,
        icon: BookOpen,
        external: true,
      },
    ],
  },
];

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({ collapsed, onToggleCollapse, mobileOpen, onCloseMobile }: SidebarProps) {
  const pathname = usePathname();
  const { theme, toggleTheme } = useApp();
  const [repoCount, setRepoCount] = React.useState<number | null>(null);
  const [apiVersion, setApiVersion] = React.useState<string | null>(null);
  const [backendStatus, setBackendStatus] = React.useState<"loading" | "online" | "offline">("loading");

  React.useEffect(() => {
    let active = true;
    Promise.all([api.health(), api.listRepositories()])
      .then(([health, repos]) => {
        if (!active) return;
        setApiVersion(`Phase ${health.phase}`);
        setRepoCount(repos.length);
        setBackendStatus("online");
      })
      .catch(() => {
        if (!active) return;
        setApiVersion(null);
        setRepoCount(null);
        setBackendStatus("offline");
      });
    return () => {
      active = false;
    };
  }, [pathname]);

  const renderContent = (isMobile: boolean) => (
    <div className="flex h-full flex-col bg-sidebar border-r border-border select-none">
      {/* Brand header */}
      <div className="flex h-14 items-center justify-between border-b border-border px-3.5 shrink-0">
        <Link
          href="/"
          onClick={onCloseMobile}
          className={cn("flex items-center gap-2.5 min-w-0", collapsed && !isMobile && "justify-center w-full")}
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-brand text-white shadow-sm shadow-brand/30">
            <Shield className="h-4 w-4" strokeWidth={2.2} />
          </div>
          {(!collapsed || isMobile) && (
            <div className="min-w-0">
              <div className="truncate text-[13.5px] font-semibold tracking-tight text-fg leading-none">
                CodeSentinel AI
              </div>
              <div className="mt-0.5 truncate text-[10.5px] text-fg-muted leading-none">
                Intelligent Code. Verified Fixes.
              </div>
            </div>
          )}
        </Link>
        {isMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="rounded-md p-1 text-fg-muted hover:bg-surface-2 hover:text-fg cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      {/* Navigation groups */}
      <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-2.5 py-3 space-y-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            {(!collapsed || isMobile) && (
              <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-fg-muted">
                {group.title}
              </div>
            )}
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active =
                  !item.external &&
                  (item.href === "/" ? pathname === "/" : pathname.startsWith(item.href));
                const classes = cn(
                  "group relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium transition-colors duration-150",
                  active
                    ? "bg-brand-subtle text-fg"
                    : "text-fg-secondary hover:bg-surface-2 hover:text-fg",
                  collapsed && !isMobile && "justify-center px-0",
                );

                if (item.external) {
                  return (
                    <li key={item.href}>
                      <a
                        href={item.href}
                        target="_blank"
                        rel="noreferrer"
                        title={collapsed && !isMobile ? item.label : undefined}
                        className={classes}
                      >
                        <Icon className="h-4 w-4 shrink-0 text-fg-muted group-hover:text-fg" />
                        {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
                      </a>
                    </li>
                  );
                }

                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={onCloseMobile}
                      title={collapsed && !isMobile ? item.label : undefined}
                      aria-current={active ? "page" : undefined}
                      className={classes}
                    >
                      {active && (
                        <span
                          aria-hidden="true"
                          className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-brand"
                        />
                      )}
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-colors",
                          active ? "text-brand" : "text-fg-muted group-hover:text-fg",
                        )}
                      />
                      {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      {/* Bottom controls */}
      <div className="border-t border-border p-2.5 space-y-1 shrink-0">
        <button
          type="button"
          onClick={toggleTheme}
          title={collapsed && !isMobile ? `Switch to ${theme === "dark" ? "light" : "dark"} mode` : undefined}
          className={cn(
            "flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-[12.5px] font-medium text-fg-secondary hover:bg-surface-2 hover:text-fg transition-colors cursor-pointer",
            collapsed && !isMobile && "justify-center px-0",
          )}
        >
          {theme === "dark" ? (
            <Sun className="h-4 w-4 shrink-0 text-fg-muted" />
          ) : (
            <Moon className="h-4 w-4 shrink-0 text-fg-muted" />
          )}
          {(!collapsed || isMobile) && <span>{theme === "dark" ? "Light Theme" : "Dark Theme"}</span>}
        </button>

        {!isMobile && (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className={cn(
              "flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-[12.5px] font-medium text-fg-secondary hover:bg-surface-2 hover:text-fg transition-colors cursor-pointer",
              collapsed && "justify-center px-0",
            )}
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4 shrink-0 text-fg-muted" />
            ) : (
              <>
                <ChevronLeft className="h-4 w-4 shrink-0 text-fg-muted" />
                <span>Collapse</span>
              </>
            )}
          </button>
        )}

        <div
          className={cn(
            "mt-1 flex items-center gap-2.5 rounded-md border border-border bg-surface-2/50 px-2.5 py-2",
            collapsed && !isMobile && "justify-center px-1",
          )}
        >
          <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-brand/20 text-[10.5px] font-mono font-semibold text-brand">
            {backendStatus === "online" && repoCount !== null ? repoCount : "…"}
          </div>
          {(!collapsed || isMobile) && (
            <div className="min-w-0 flex-1">
              <div className="truncate text-[12px] font-medium text-fg leading-none">
                {backendStatus === "online" && repoCount !== null
                  ? `${repoCount} Repositor${repoCount === 1 ? "y" : "ies"}`
                  : backendStatus === "offline"
                    ? "Backend Offline"
                    : "Connecting..."}
              </div>
              <div className="mt-0.5 truncate text-[10.5px] text-fg-muted leading-none font-mono">
                {backendStatus === "online" && apiVersion
                  ? apiVersion
                  : backendStatus === "offline"
                    ? "Disconnected"
                    : "Checking API"}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop fixed sidebar */}
      <aside
        className={cn(
          "hidden lg:block fixed inset-y-0 left-0 z-30 transition-[width] duration-200 ease-out",
          collapsed ? "w-[64px]" : "w-[244px]",
        )}
      >
        {renderContent(false)}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="absolute inset-0 bg-black/60 backdrop-blur-[1px]"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full w-[260px] shadow-2xl">{renderContent(true)}</aside>
        </div>
      )}
    </>
  );
}
