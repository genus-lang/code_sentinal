import * as React from "react";
import { cn } from "@/lib/utils";

export type BadgeTone = "neutral" | "brand" | "critical" | "high" | "medium" | "low" | "success";

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
}

const toneMap: Record<BadgeTone, string> = {
  neutral: "bg-surface-2 text-fg-secondary border-border",
  brand: "bg-brand-subtle text-brand border-brand/25",
  critical: "bg-critical/10 text-critical border-critical/25",
  high: "bg-high/10 text-high border-high/25",
  medium: "bg-medium/10 text-medium border-medium/25",
  low: "bg-low/10 text-low border-low/25",
  success: "bg-success/10 text-success border-success/25",
};

export function Badge({ tone = "neutral", className, ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap",
        toneMap[tone],
        className,
      )}
      {...props}
    />
  );
}
