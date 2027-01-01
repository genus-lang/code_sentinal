"use client";

import * as React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { X } from "lucide-react";
import { cn } from "@/lib/utils";

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  maxWidthClass?: string;
  disableClose?: boolean;
}

export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  maxWidthClass = "max-w-lg",
  disableClose = false,
}: DialogProps) {
  const titleId = React.useId();

  React.useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !disableClose) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose, disableClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
            className="absolute inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={() => {
              if (!disableClose) onClose();
            }}
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 6 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 6 }}
            transition={{ duration: 0.18, ease: "easeOut" }}
            className={cn(
              "relative z-10 w-full rounded-lg border border-border bg-surface shadow-2xl",
              maxWidthClass,
            )}
          >
            <div className="flex items-start justify-between border-b border-border px-5 py-4">
              <div>
                <h2 id={titleId} className="text-[15px] font-semibold text-fg">
                  {title}
                </h2>
                {description && (
                  <p className="mt-0.5 text-[12px] text-fg-secondary">{description}</p>
                )}
              </div>
              <button
                type="button"
                disabled={disableClose}
                onClick={onClose}
                aria-label="Close dialog"
                className="rounded-md p-1 text-fg-muted hover:bg-surface-2 hover:text-fg transition-colors cursor-pointer disabled:opacity-40 disabled:pointer-events-none"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="px-5 py-4 text-[13px] text-fg-secondary">{children}</div>
            {footer && (
              <div className="flex items-center justify-end gap-2 border-t border-border bg-surface-2/40 px-5 py-3">
                {footer}
              </div>
            )}
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
