"use client";

import * as React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";
import { cn } from "@/lib/utils";

export type Theme = "dark" | "light";

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  tone?: "success" | "error" | "info";
}

interface AppContextValue {
  theme: Theme;
  toggleTheme: () => void;
  toast: (item: Omit<ToastItem, "id">) => void;
  searchOpen: boolean;
  setSearchOpen: (open: boolean) => void;
}

const AppContext = React.createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = React.useState<Theme>("dark");
  const [toasts, setToasts] = React.useState<ToastItem[]>([]);
  const [searchOpen, setSearchOpen] = React.useState(false);

  const timersRef = React.useRef<Map<string, number>>(new Map());

  React.useEffect(() => {
    let saved: Theme | null = null;
    try {
      saved = window.localStorage.getItem("cs-theme") as Theme | null;
    } catch {
      saved = null;
    }
    if (saved === "light" || saved === "dark") {
      setTheme(saved);
      document.documentElement.setAttribute("data-theme", saved);
    } else {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    const timers = timersRef.current;
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const toggleTheme = React.useCallback(() => {
    setTheme((prev) => {
      const next: Theme = prev === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        window.localStorage.setItem("cs-theme", next);
      } catch {
        // storage restricted
      }
      return next;
    });
  }, []);

  const dismiss = React.useCallback((id: string) => {
    const t = timersRef.current.get(id);
    if (t !== undefined) {
      window.clearTimeout(t);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const toast = React.useCallback(
    (item: Omit<ToastItem, "id">) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { ...item, id }]);
      const timer = window.setTimeout(() => dismiss(id), 4200);
      timersRef.current.set(id, timer);
    },
    [dismiss],
  );

  return (
    <AppContext.Provider value={{ theme, toggleTheme, toast, searchOpen, setSearchOpen }}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
      >
        <AnimatePresence>
          {toasts.map((t) => {
            const Icon =
              t.tone === "success" ? CheckCircle2 : t.tone === "error" ? AlertCircle : Info;
            return (
              <motion.div
                key={t.id}
                initial={{ opacity: 0, y: 12, scale: 0.97 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: 8, scale: 0.97 }}
                transition={{ duration: 0.16 }}
                className={cn(
                  "pointer-events-auto flex items-start gap-2.5 rounded-lg border bg-surface px-3.5 py-3 shadow-xl",
                  t.tone === "error"
                    ? "border-critical/40"
                    : t.tone === "success"
                      ? "border-success/40"
                      : "border-border",
                )}
              >
                <Icon
                  className={cn(
                    "mt-0.5 h-4 w-4 shrink-0",
                    t.tone === "error"
                      ? "text-critical"
                      : t.tone === "success"
                        ? "text-success"
                        : "text-brand",
                  )}
                />
                <div className="min-w-0 flex-1">
                  <p className="text-[13px] font-medium text-fg">{t.title}</p>
                  {t.description && (
                    <p className="mt-0.5 text-[12px] text-fg-secondary">{t.description}</p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismiss(t.id)}
                  aria-label="Dismiss notification"
                  className="rounded p-0.5 text-fg-muted hover:text-fg cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </AppContext.Provider>
  );
}

export function useApp() {
  const ctx = React.useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used inside AppProvider");
  return ctx;
}
