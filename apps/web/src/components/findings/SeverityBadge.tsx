"use client";

import * as React from "react";
import { AlertCircle, AlertTriangle, Info, ShieldAlert, Sparkles } from "lucide-react";
import type { FindingSeverity } from "@/lib/types";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { severityLabel } from "@/lib/utils";

const severityConfig: Record<
  FindingSeverity,
  { tone: BadgeTone; icon: React.ComponentType<{ className?: string }> }
> = {
  CRITICAL: { tone: "critical", icon: ShieldAlert },
  HIGH: { tone: "high", icon: AlertTriangle },
  MEDIUM: { tone: "medium", icon: AlertCircle },
  LOW: { tone: "low", icon: Info },
  INFO: { tone: "brand", icon: Sparkles },
};

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  const cfg = severityConfig[severity] ?? severityConfig.INFO;
  const Icon = cfg.icon;
  return (
    <Badge tone={cfg.tone}>
      <Icon className="h-3 w-3 shrink-0" />
      {severityLabel(severity)}
    </Badge>
  );
}
