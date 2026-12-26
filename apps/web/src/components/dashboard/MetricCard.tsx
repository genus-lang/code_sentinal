import * as React from "react";
import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

interface MetricCardProps {
  label: string;
  value: string | number;
  sublabel?: string;
  icon: LucideIcon;
  tone?: "default" | "brand" | "critical" | "success";
}

const iconTone: Record<NonNullable<MetricCardProps["tone"]>, string> = {
  default: "bg-surface-2 text-fg-secondary border-border",
  brand: "bg-brand-subtle text-brand border-brand/25",
  critical: "bg-critical/10 text-critical border-critical/25",
  success: "bg-success/10 text-success border-success/25",
};

export function MetricCard({ label, value, sublabel, icon: Icon, tone = "default" }: MetricCardProps) {
  return (
    <div className="rounded-lg border border-border bg-surface p-4 transition-colors duration-150 hover:border-fg-muted/35">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[12px] font-medium text-fg-secondary">{label}</p>
          <p className="mt-2 font-mono text-[26px] font-semibold tracking-tight text-fg tabular-nums leading-none">
            {value}
          </p>
          {sublabel && <p className="mt-2 text-[11.5px] text-fg-muted truncate">{sublabel}</p>}
        </div>
        <div className={cn("flex h-8 w-8 shrink-0 items-center justify-center rounded-md border", iconTone[tone])}>
          <Icon className="h-4 w-4" strokeWidth={1.8} />
        </div>
      </div>
    </div>
  );
}
