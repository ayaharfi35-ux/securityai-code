import React from "react";
import { Link } from "react-router-dom";
import { FileCode, FileDown } from "lucide-react";
import type { Analysis } from "../types";
import { StatusBadge } from "./SeverityBadge";
import { formatDate } from "../utils/formatters";

interface AnalysisCardProps {
  analysis: Analysis;
  onGenerateReport?: (analysisId: number) => void;
}

export const AnalysisCard: React.FC<AnalysisCardProps> = ({ analysis, onGenerateReport }) => (
  <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-3">
        <div className="rounded-md bg-[#161F33] border border-[#243047] p-2 text-slate-300">
          <FileCode className="h-4 w-4" />
        </div>
        <div>
          <div className="flex items-center gap-2">
            <span className="font-semibold text-slate-100 text-xs">
              Scan #{analysis.id} {analysis.project_name ? `· ${analysis.project_name}` : ""}
            </span>
            <StatusBadge status={analysis.status} />
          </div>
          <p className="text-[11px] text-slate-400 mt-0.5 font-mono">
            {analysis.source_filename || "N/A"} · [{analysis.selected_scanners.join(", ") || "bandit"}]
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <Link
          to={`/vulnerabilities?analysis_id=${analysis.id}`}
          className="rounded-md border border-[#253047] bg-[#151C2C] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500"
        >
          Findings ({analysis.total_vulnerabilities})
        </Link>
        {onGenerateReport && analysis.status === "COMPLETED" && (
          <button
            onClick={() => onGenerateReport(analysis.id)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
          >
            <FileDown className="h-3.5 w-3.5" />
            Export PDF
          </button>
        )}
      </div>
    </div>

    <div className="mt-3.5 grid grid-cols-5 gap-2 text-center text-[11px] font-mono tabular-nums">
      <div className="rounded border border-red-500/20 bg-red-500/5 py-1 text-red-400">CRIT {analysis.critical_count}</div>
      <div className="rounded border border-orange-500/20 bg-orange-500/5 py-1 text-orange-400">HIGH {analysis.high_count}</div>
      <div className="rounded border border-amber-500/20 bg-amber-500/5 py-1 text-amber-300">MED {analysis.medium_count}</div>
      <div className="rounded border border-blue-500/20 bg-blue-500/5 py-1 text-blue-300">LOW {analysis.low_count}</div>
      <div className="rounded border border-[#1E2636] bg-[#0D121D] py-1 text-slate-400">INFO {analysis.info_count}</div>
    </div>

    {analysis.error_message && (
      <p className="mt-3 rounded border border-red-500/30 bg-red-950/20 px-3 py-2 text-xs text-red-300 font-mono">
        {analysis.error_message}
      </p>
    )}
    <p className="mt-2.5 text-[11px] text-slate-500">Created {formatDate(analysis.created_at)}</p>
  </div>
);
