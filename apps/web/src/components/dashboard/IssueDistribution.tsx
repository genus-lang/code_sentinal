"use client";

import * as React from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

interface IssueDistributionProps {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

const COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#3b82f6",
};

export function IssueDistribution({ critical, high, medium, low }: IssueDistributionProps) {
  const data = [
    { name: "Critical", value: critical, color: COLORS.Critical },
    { name: "High", value: high, color: COLORS.High },
    { name: "Medium", value: medium, color: COLORS.Medium },
    { name: "Low", value: low, color: COLORS.Low },
  ].filter((d) => d.value > 0);

  const total = critical + high + medium + low;

  return (
    <div className="rounded-lg border border-border bg-surface p-5 h-full flex flex-col">
      <div className="mb-4">
        <h2 className="text-[15px] font-semibold text-fg">Issue Distribution</h2>
        <p className="text-[12px] text-fg-secondary">Breakdown across latest repository analyses</p>
      </div>

      {total === 0 ? (
        <div className="flex flex-1 min-h-[210px] items-center justify-center rounded-md border border-dashed border-border text-[12.5px] text-fg-muted">
          No issues recorded yet
        </div>
      ) : (
        <div className="grid flex-1 grid-cols-1 items-center gap-4 sm:grid-cols-2">
          <div className="h-[210px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={58}
                  outerRadius={82}
                  paddingAngle={2}
                  stroke="none"
                >
                  {data.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--cs-surface)",
                    border: "1px solid var(--cs-border)",
                    borderRadius: "6px",
                    fontSize: "12px",
                    color: "var(--cs-fg)",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="space-y-2.5">
            {[
              { label: "Critical", value: critical, color: COLORS.Critical },
              { label: "High", value: high, color: COLORS.High },
              { label: "Medium", value: medium, color: COLORS.Medium },
              { label: "Low", value: low, color: COLORS.Low },
            ].map((row) => {
              const pct = total > 0 ? Math.round((row.value / total) * 100) : 0;
              return (
                <div key={row.label} className="flex items-center justify-between text-[12.5px]">
                  <div className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: row.color }} />
                    <span className="text-fg-secondary">{row.label}</span>
                  </div>
                  <div className="font-mono tabular-nums text-fg">
                    {row.value} <span className="text-fg-muted text-[11px]">({pct}%)</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
