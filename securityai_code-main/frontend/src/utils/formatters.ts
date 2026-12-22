import { AnalysisStatus, Severity } from "../types";

export function formatDate(value?: string | null): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function severityClasses(severity: Severity | string): string {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return "bg-red-500/10 text-red-400 border-red-500/30";
    case "HIGH":
      return "bg-orange-500/10 text-orange-400 border-orange-500/30";
    case "MEDIUM":
      return "bg-amber-500/10 text-amber-300 border-amber-500/30";
    case "LOW":
      return "bg-sky-500/10 text-sky-300 border-sky-500/30";
    default:
      return "bg-slate-500/10 text-slate-300 border-slate-600/40";
  }
}

export function statusClasses(status: AnalysisStatus | string): string {
  switch (status.toUpperCase()) {
    case "COMPLETED":
      return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    case "RUNNING":
      return "bg-blue-500/10 text-blue-300 border-blue-500/30";
    case "FAILED":
      return "bg-red-500/10 text-red-400 border-red-500/30";
    default:
      return "bg-slate-500/10 text-slate-300 border-slate-600/40";
  }
}

export function extractErrorMessage(err: unknown, fallback = "Operation failed."): string {
  if (typeof err === "object" && err !== null) {
    const anyErr = err as { response?: { data?: { detail?: unknown } }; message?: string };
    const detail = anyErr.response?.data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail.length > 0) {
      return detail.map((d) => (typeof d === "object" && d && "msg" in d ? String(d.msg) : String(d))).join("; ");
    }
    if (anyErr.message) return anyErr.message;
  }
  return fallback;
}
