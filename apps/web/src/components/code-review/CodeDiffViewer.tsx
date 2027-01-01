"use client";

import * as React from "react";
import { diffLines } from "diff";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

interface DiffRow {
  leftNum: number | null;
  rightNum: number | null;
  leftText: string;
  rightText: string;
  kind: "context" | "added" | "removed";
}

function buildSideBySideRows(original: string, modified: string): DiffRow[] {
  const parts = diffLines(original, modified);
  const rows: DiffRow[] = [];
  let leftLine = 1;
  let rightLine = 1;

  for (const part of parts) {
    const rawLines = part.value.replace(/\r?\n$/, "").split(/\r?\n/);
    if (part.value === "") continue;

    if (part.added) {
      for (const ln of rawLines) {
        rows.push({
          leftNum: null,
          rightNum: rightLine++,
          leftText: "",
          rightText: ln,
          kind: "added",
        });
      }
    } else if (part.removed) {
      for (const ln of rawLines) {
        rows.push({
          leftNum: leftLine++,
          rightNum: null,
          leftText: ln,
          rightText: "",
          kind: "removed",
        });
      }
    } else {
      for (const ln of rawLines) {
        rows.push({
          leftNum: leftLine++,
          rightNum: rightLine++,
          leftText: ln,
          rightText: ln,
          kind: "context",
        });
      }
    }
  }
  return rows;
}

interface CodeDiffViewerProps {
  filePath: string;
  originalCode: string;
  modifiedCode: string;
  editing: boolean;
  onChangeModified: (next: string) => void;
}

export function CodeDiffViewer({
  filePath,
  originalCode,
  modifiedCode,
  editing,
  onChangeModified,
}: CodeDiffViewerProps) {
  const [mobilePane, setMobilePane] = React.useState<"proposed" | "original">("proposed");
  const [copied, setCopied] = React.useState<"orig" | "mod" | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const rows = React.useMemo(
    () => buildSideBySideRows(originalCode, modifiedCode),
    [originalCode, modifiedCode],
  );

  const addedCount = rows.filter((r) => r.kind === "added").length;
  const removedCount = rows.filter((r) => r.kind === "removed").length;
  const lang = filePath.split(".").pop()?.toUpperCase() ?? "CODE";

  const copyCode = async (which: "orig" | "mod") => {
    try {
      await navigator.clipboard.writeText(which === "orig" ? originalCode : modifiedCode);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      setCopied(which);
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(null);
        copyTimerRef.current = null;
      }, 1500);
    } catch {
      // clipboard blocked
    }
  };

  return (
    <div className="flex flex-col overflow-hidden rounded-lg border border-border bg-surface">
      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-2/60 px-4 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <span className="truncate font-mono text-[12px] font-medium text-fg">{filePath}</span>
          <span className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-fg-muted">
            {lang}
          </span>
          <span className="font-mono text-[11px] text-success">+{addedCount}</span>
          <span className="font-mono text-[11px] text-critical">-{removedCount}</span>
        </div>

        <div className="flex items-center gap-1.5">
          {/* Mobile pane switch */}
          {!editing && (
            <div className="inline-flex rounded border border-border bg-surface p-0.5 md:hidden">
              <button
                type="button"
                onClick={() => setMobilePane("original")}
                className={cn(
                  "rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer",
                  mobilePane === "original" ? "bg-surface-2 text-fg" : "text-fg-muted",
                )}
              >
                Original
              </button>
              <button
                type="button"
                onClick={() => setMobilePane("proposed")}
                className={cn(
                  "rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer",
                  mobilePane === "proposed" ? "bg-surface-2 text-fg" : "text-fg-muted",
                )}
              >
                Proposed
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => void copyCode("orig")}
            className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-1 text-[11px] text-fg-secondary hover:text-fg cursor-pointer"
          >
            {copied === "orig" ? <Check className="h-3 w-3 text-success" /> : <Copy className="h-3 w-3" />}
            Orig
          </button>
          <button
            type="button"
            onClick={() => void copyCode("mod")}
            className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-1 text-[11px] text-fg-secondary hover:text-fg cursor-pointer"
          >
            {copied === "mod" ? <Check className="h-3 w-3 text-success" /> : <Copy className="h-3 w-3" />}
            New
          </button>
        </div>
      </div>

      {editing ? (
        <div className="p-3 bg-bg">
          <div className="mb-2 text-[11.5px] text-fg-muted">
            Editing proposed code directly. Saving recalculates the diff and clears prior validation/approval status.
          </div>
          <textarea
            aria-label="Edit proposed code"
            value={modifiedCode}
            onChange={(e) => onChangeModified(e.target.value)}
            spellCheck={false}
            className="h-[460px] w-full rounded-md border border-border bg-surface p-3 font-mono text-[12.5px] leading-relaxed text-fg focus:border-brand focus:outline-none"
          />
        </div>
      ) : (
        <div className="overflow-x-auto bg-bg">
          {/* Desktop side-by-side */}
          <div className="hidden md:grid md:grid-cols-2 min-w-[680px]">
            <div className="border-r border-border">
              <div className="border-b border-border bg-surface-2/40 px-3 py-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-fg-muted">
                Original Code
              </div>
              <div className="font-mono text-[12px] leading-[20px]">
                {rows.map((r, i) => (
                  <div
                    key={`l-${i}`}
                    className={cn(
                      "flex min-h-[20px] whitespace-pre",
                      r.kind === "removed" && "bg-critical/12 text-fg",
                      r.kind === "added" && "bg-surface-2/25",
                    )}
                  >
                    <span className="w-10 shrink-0 select-none border-r border-border/60 pr-2 text-right text-fg-muted/70 tabular-nums">
                      {r.leftNum ?? ""}
                    </span>
                    <span className="w-5 shrink-0 select-none text-center text-critical">
                      {r.kind === "removed" ? "-" : ""}
                    </span>
                    <span className="px-2 text-fg">{r.leftText}</span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="border-b border-border bg-surface-2/40 px-3 py-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-fg-muted">
                Proposed Code
              </div>
              <div className="font-mono text-[12px] leading-[20px]">
                {rows.map((r, i) => (
                  <div
                    key={`r-${i}`}
                    className={cn(
                      "flex min-h-[20px] whitespace-pre",
                      r.kind === "added" && "bg-success/12 text-fg",
                      r.kind === "removed" && "bg-surface-2/25",
                    )}
                  >
                    <span className="w-10 shrink-0 select-none border-r border-border/60 pr-2 text-right text-fg-muted/70 tabular-nums">
                      {r.rightNum ?? ""}
                    </span>
                    <span className="w-5 shrink-0 select-none text-center text-success">
                      {r.kind === "added" ? "+" : ""}
                    </span>
                    <span className="px-2 text-fg">{r.rightText}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Mobile single-pane toggle */}
          <div className="md:hidden font-mono text-[12px] leading-[20px]">
            {rows.map((r, i) => {
              const showRight = mobilePane === "proposed";
              const isHighlighted = showRight ? r.kind === "added" : r.kind === "removed";
              const txt = showRight ? r.rightText : r.leftText;
              const num = showRight ? r.rightNum : r.leftNum;
              if (num === null) return null;
              return (
                <div
                  key={`m-${i}`}
                  className={cn(
                    "flex min-h-[20px] whitespace-pre",
                    isHighlighted && (showRight ? "bg-success/12" : "bg-critical/12"),
                  )}
                >
                  <span className="w-9 shrink-0 select-none border-r border-border/60 pr-2 text-right text-fg-muted tabular-nums">
                    {num}
                  </span>
                  <span className="px-2 text-fg">{txt}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
