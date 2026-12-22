import React from "react";

interface StatCardProps {
  label: string;
  value: string | number;
  icon: React.ReactNode;
  accent?: "blue" | "cyan" | "red" | "orange" | "amber" | "emerald";
  hint?: string;
}

const iconColorMap: Record<NonNullable<StatCardProps["accent"]>, string> = {
  blue: "text-blue-400",
  cyan: "text-sky-400",
  red: "text-red-400",
  orange: "text-orange-400",
  amber: "text-amber-400",
  emerald: "text-emerald-400",
};

export const StatCard: React.FC<StatCardProps> = ({ label, value, icon, accent = "blue", hint }) => {
  return (
    <div className="rounded-lg border border-[#1E2636] bg-[#111622] px-4 py-4 transition-colors hover:border-[#2A354B]">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{label}</p>
        <span className={`${iconColorMap[accent]} opacity-85`}>{icon}</span>
      </div>
      <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-100 tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-[11px] text-slate-500">{hint}</p>}
    </div>
  );
};
