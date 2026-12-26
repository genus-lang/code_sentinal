"use client";

import * as React from "react";
import { MotionConfig } from "framer-motion";
import { cn } from "@/lib/utils";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { GlobalSearchModal } from "./GlobalSearchModal";

export function DashboardLayout({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = React.useState(false);
  const [mobileOpen, setMobileOpen] = React.useState(false);

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen bg-bg text-fg overflow-x-hidden">
        <Sidebar
          collapsed={collapsed}
          onToggleCollapse={() => setCollapsed((c) => !c)}
          mobileOpen={mobileOpen}
          onCloseMobile={() => setMobileOpen(false)}
        />
        <div
          className={cn(
            "flex min-h-screen flex-col transition-[padding-left] duration-200 ease-out",
            collapsed ? "lg:pl-[64px]" : "lg:pl-[244px]",
          )}
        >
          <Topbar onOpenMobile={() => setMobileOpen(true)} />
          <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 lg:px-6">
            {children}
          </main>
        </div>
        <GlobalSearchModal />
      </div>
    </MotionConfig>
  );
}
