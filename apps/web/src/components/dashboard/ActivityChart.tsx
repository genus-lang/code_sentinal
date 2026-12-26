"use client";

import * as React from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export interface ActivityPoint {
  date: string;
  analyses: number;
  findings: number;
}

export function ActivityChart({ data }: { data: ActivityPoint[] }) {
  return (
    <div className="rounded-lg border border-border bg-surface p-5 h-full flex flex-col">
      <div className="mb-4">
        <h2 className="text-[15px] font-semibold text-fg">Analysis Activity</h2>
        <p className="text-[12px] text-fg-secondary">Scans executed and issues surfaced over time</p>
      </div>

      {data.length === 0 ? (
        <div className="flex flex-1 min-h-[210px] items-center justify-center rounded-md border border-dashed border-border text-[12.5px] text-fg-muted">
          Run your first analysis to populate activity
        </div>
      ) : (
        <div className="h-[210px] w-full flex-1">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="csFindingsGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#6366f1" stopOpacity={0.32} />
                  <stop offset="95%" stopColor="#6366f1" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="csScansGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22c55e" stopOpacity={0.28} />
                  <stop offset="95%" stopColor="#22c55e" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="var(--cs-border)" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="date"
                tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: "var(--cs-fg-muted)", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "var(--cs-surface)",
                  border: "1px solid var(--cs-border)",
                  borderRadius: "6px",
                  fontSize: "12px",
                  color: "var(--cs-fg)",
                }}
              />
              <Area
                type="monotone"
                dataKey="findings"
                name="Findings"
                stroke="#6366f1"
                strokeWidth={2}
                fill="url(#csFindingsGrad)"
              />
              <Area
                type="monotone"
                dataKey="analyses"
                name="Analyses"
                stroke="#22c55e"
                strokeWidth={2}
                fill="url(#csScansGrad)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
