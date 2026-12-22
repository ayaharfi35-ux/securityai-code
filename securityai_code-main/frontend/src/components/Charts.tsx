import React from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, PieChart, Pie, CartesianGrid } from "recharts";

const COLORS: Record<string, string> = {
  CRITICAL: "#EF4444",
  HIGH: "#F97316",
  MEDIUM: "#EAB308",
  LOW: "#3B82F6",
  INFO: "#64748B",
};

interface SeverityChartProps {
  data: { severity: string; count: number }[];
}

export const SeverityBarChart: React.FC<SeverityChartProps> = ({ data }) => (
  <div className="h-60 w-full">
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#1E2636" vertical={false} />
        <XAxis dataKey="severity" stroke="#64748B" fontSize={11} tickLine={false} axisLine={{ stroke: "#1E2636" }} />
        <YAxis stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
        <Tooltip
          cursor={{ fill: "rgba(30, 41, 59, 0.4)" }}
          contentStyle={{
            backgroundColor: "#0E131F",
            borderColor: "#253047",
            borderRadius: "6px",
            fontSize: "12px",
            color: "#E2E8F0",
          }}
        />
        <Bar dataKey="count" radius={[3, 3, 0, 0]} maxBarSize={44}>
          {data.map((entry) => (
            <Cell key={entry.severity} fill={COLORS[entry.severity] || "#3B82F6"} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  </div>
);

export const SeverityPieChart: React.FC<SeverityChartProps> = ({ data }) => {
  const nonZero = data.filter((d) => d.count > 0);
  if (nonZero.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-xs text-slate-500">
        No findings recorded across completed scans yet.
      </div>
    );
  }
  return (
    <div className="h-60 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={nonZero} dataKey="count" nameKey="severity" innerRadius={54} outerRadius={82} paddingAngle={2} stroke="#111622" strokeWidth={2}>
            {nonZero.map((entry) => (
              <Cell key={entry.severity} fill={COLORS[entry.severity] || "#3B82F6"} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              backgroundColor: "#0E131F",
              borderColor: "#253047",
              borderRadius: "6px",
              fontSize: "12px",
              color: "#E2E8F0",
            }}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
};
