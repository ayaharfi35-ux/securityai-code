import React from "react";
import { severityClasses, statusClasses } from "../utils/formatters";

const dotColor = (val: string) => {
  switch (val.toUpperCase()) {
    case "CRITICAL":
    case "FAILED":
      return "bg-red-400";
    case "HIGH":
      return "bg-orange-400";
    case "MEDIUM":
      return "bg-amber-400";
    case "LOW":
    case "RUNNING":
      return "bg-blue-400";
    case "COMPLETED":
      return "bg-emerald-400";
    default:
      return "bg-slate-400";
  }
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => (
  <span
    className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${severityClasses(
      severity
    )}`}
  >
    <span className={`h-1.5 w-1.5 rounded-full ${dotColor(severity)}`} />
    {severity}
  </span>
);

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${statusClasses(
      status
    )}`}
  >
    <span className={`h-1.5 w-1.5 rounded-full ${dotColor(status)}`} />
    {status}
  </span>
);
