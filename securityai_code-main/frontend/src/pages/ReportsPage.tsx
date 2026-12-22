import React, { useEffect, useState } from "react";
import { FileDown, FilePlus2, FileText } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { analysesApi, reportsApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import type { Analysis, ReportItem } from "../types";
import { extractErrorMessage, formatDate } from "../utils/formatters";

export const ReportsPage: React.FC = () => {
  const { notify } = useToast();
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = useState("");
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState("");

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const [repRes, anaRes] = await Promise.all([
        reportsApi.list({ page_size: 50 }),
        analysesApi.list({ status: "COMPLETED", page_size: 50 }),
      ]);
      setReports(repRes.items);
      setAnalyses(anaRes.items);
      if (anaRes.items.length > 0 && !selectedAnalysisId) {
        setSelectedAnalysisId(String(anaRes.items[0].id));
      }
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to load reports."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleGenerate = async () => {
    if (!selectedAnalysisId) return;
    setGenerating(true);
    try {
      await reportsApi.generate(Number(selectedAnalysisId));
      notify("PDF report generated.", "success");
      load();
    } catch (err) {
      notify(extractErrorMessage(err, "Report generation failed."), "error");
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (report: ReportItem) => {
    try {
      const blob = await reportsApi.downloadBlob(report.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `SecureCodeAI_Report_${report.id}_Analysis_${report.analysis_id}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify(extractErrorMessage(err, "Could not download PDF report."), "error");
    }
  };

  return (
    <AppLayout title="PDF Reports" subtitle="Generate and export audit-ready ReportLab assessments">
      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && (
        <div className="space-y-5">
          <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4 flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
            <select
              value={selectedAnalysisId}
              onChange={(e) => setSelectedAnalysisId(e.target.value)}
              className="flex-1 rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              disabled={analyses.length === 0}
            >
              {analyses.length === 0 ? (
                <option value="">No completed scans available</option>
              ) : (
                analyses.map((a) => (
                  <option key={a.id} value={a.id}>
                    Scan #{a.id} — {a.project_name || `Project #${a.project_id}`} ({a.total_vulnerabilities} findings)
                  </option>
                ))
              )}
            </select>
            <button
              onClick={handleGenerate}
              disabled={generating || !selectedAnalysisId}
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
            >
              <FilePlus2 className="h-3.5 w-3.5" />
              {generating ? "Generating..." : "Generate PDF"}
            </button>
          </div>

          {reports.length === 0 ? (
            <EmptyState
              title="No reports generated yet"
              description="Select a completed scan above and click Generate PDF."
            />
          ) : (
            <div className="divide-y divide-[#1A2130] rounded-lg border border-[#1E2636] bg-[#111622]">
              {reports.map((r) => (
                <div key={r.id} className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5">
                  <div className="flex items-center gap-3">
                    <div className="rounded-md bg-[#161F33] border border-[#243047] p-2 text-slate-300">
                      <FileText className="h-4 w-4" />
                    </div>
                    <div>
                      <p className="text-xs font-semibold text-slate-100">
                        Report #{r.id} · {r.project_name || `Scan #${r.analysis_id}`}
                      </p>
                      <p className="text-[11px] text-slate-400 font-mono">
                        Scan #{r.analysis_id} · {r.format} · {formatDate(r.generated_at)}
                      </p>
                    </div>
                  </div>
                  <button
                    onClick={() => handleDownload(r)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#253047] bg-[#151C2C] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-blue-500/50 hover:text-white"
                  >
                    <FileDown className="h-3.5 w-3.5" /> Download PDF
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </AppLayout>
  );
};
