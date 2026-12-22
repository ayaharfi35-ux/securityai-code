import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Play, Loader2, CheckCircle2, AlertCircle, FileDown } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { UploadZone } from "../components/UploadZone";
import { AnalysisCard } from "../components/AnalysisCard";
import { LoadingState, ErrorState } from "../components/States";
import { analysesApi, projectsApi, reportsApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import type { Analysis, Project, ScannerAvailability } from "../types";
import { extractErrorMessage } from "../utils/formatters";

export const CodeAnalysisPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { notify } = useToast();

  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>(searchParams.get("project_id") || "");
  const [scannerInfo, setScannerInfo] = useState<ScannerAvailability | null>(null);
  const [selectedScanners, setSelectedScanners] = useState<string[]>(["pattern_sast", "bandit"]);
  const [autoExplain, setAutoExplain] = useState(true);
  const [file, setFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  const [activeAnalysis, setActiveAnalysis] = useState<Analysis | null>(null);

  const loadInit = async () => {
    setLoading(true);
    setError("");
    try {
      const [projRes, scanRes] = await Promise.all([
        projectsApi.list({ page_size: 100 }),
        analysesApi.scanners(),
      ]);
      setProjects(projRes.items);
      if (!selectedProjectId && projRes.items.length > 0) {
        setSelectedProjectId(String(projRes.items[0].id));
      }
      setScannerInfo(scanRes);
      const avail = scanRes.scanners.filter((s) => s.available).map((s) => s.name);
      if (avail.length > 0) {
        setSelectedScanners(avail);
      }
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to initialize analysis workspace."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadInit();
  }, []);

  useEffect(() => {
    if (!activeAnalysis || (activeAnalysis.status !== "RUNNING" && activeAnalysis.status !== "PENDING")) {
      return;
    }
    const timer = setInterval(async () => {
      try {
        const updated = await analysesApi.get(activeAnalysis.id);
        setActiveAnalysis(updated);
        if (updated.status === "COMPLETED") {
          notify(`Scan #${updated.id} completed (${updated.total_vulnerabilities} finding(s)).`, "success");
          setRunning(false);
        } else if (updated.status === "FAILED") {
          notify(`Scan #${updated.id} failed.`, "error");
          setRunning(false);
        }
      } catch {
        // Ignore transient poll error
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [activeAnalysis, notify]);

  const toggleScanner = (name: string) => {
    setSelectedScanners((prev) =>
      prev.includes(name) ? prev.filter((item) => item !== name) : [...prev, name]
    );
  };

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) {
      notify("Select or create a project first.", "error");
      return;
    }
    if (!file) {
      notify("Select a ZIP archive or source file to analyze.", "error");
      return;
    }
    if (selectedScanners.length === 0) {
      notify("Select at least one scanner.", "error");
      return;
    }

    setRunning(true);
    try {
      const uploaded = await analysesApi.upload(Number(selectedProjectId), file);
      const started = await analysesApi.start(uploaded.id, selectedScanners, autoExplain);
      setActiveAnalysis(started);
      notify("Security scan started.", "info");
      if (started.status === "COMPLETED" || started.status === "FAILED") {
        setRunning(false);
      }
    } catch (err) {
      notify(extractErrorMessage(err, "Upload or scan failed."), "error");
      setRunning(false);
    }
  };

  const handleGeneratePdf = async (analysisId: number) => {
    try {
      const rep = await reportsApi.generate(analysisId);
      const blob = await reportsApi.downloadBlob(rep.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `SecureCodeAI_Analysis_${analysisId}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
      notify("PDF report downloaded.", "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Failed to generate PDF report."), "error");
    }
  };

  return (
    <AppLayout
      title="Code Scans"
      subtitle="Upload archives or source files for static analysis without code execution"
    >
      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={loadInit} />}
      {!loading && !error && (
        <div className="space-y-5">
          {projects.length === 0 ? (
            <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-4 text-xs text-amber-200">
              Create a project first before uploading source code.{" "}
              <Link to="/projects" className="font-semibold text-blue-400 underline">
                Go to Projects
              </Link>
            </div>
          ) : (
            <form onSubmit={handleStartScan} className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-5">
              <div>
                <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                  Target Project
                </label>
                <select
                  value={selectedProjectId}
                  onChange={(e) => setSelectedProjectId(e.target.value)}
                  className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.programming_language})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                  Source Artifact
                </label>
                <UploadZone selectedFile={file} onFileSelect={setFile} disabled={running} />
              </div>

              <div>
                <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                  Analyzers ({scannerInfo?.execution_mode || "local"} mode)
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {scannerInfo?.scanners.map((s) => {
                    const checked = selectedScanners.includes(s.name);
                    return (
                      <label
                        key={s.name}
                        className={`flex items-start gap-3 rounded-md border p-3 cursor-pointer transition-colors ${
                          checked
                            ? "border-blue-500/50 bg-blue-500/5"
                            : "border-[#1E2636] bg-[#0D121D] hover:border-[#2C374E]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleScanner(s.name)}
                          className="mt-0.5 accent-blue-600"
                        />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-mono font-semibold text-slate-100 uppercase">{s.name}</span>
                            {s.available ? (
                              <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                                <CheckCircle2 className="h-3 w-3" /> {s.mode}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[11px] text-amber-400">
                                <AlertCircle className="h-3 w-3" /> unavailable
                              </span>
                            )}
                          </div>
                          <p className="mt-1 text-[11px] text-slate-400">{s.details}</p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-3 border-t border-[#1E2636]">
                <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoExplain}
                    onChange={(e) => setAutoExplain(e.target.checked)}
                    className="accent-blue-600"
                  />
                  Generate AI explanations and remediation guidance automatically
                </label>

                <button
                  type="submit"
                  disabled={running}
                  className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors"
                >
                  {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {running ? "Scanning..." : "Run Security Scan"}
                </button>
              </div>
            </form>
          )}

          {activeAnalysis && (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Latest Result</h2>
                {activeAnalysis.status === "COMPLETED" && (
                  <button
                    onClick={() => handleGeneratePdf(activeAnalysis.id)}
                    className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
                  >
                    <FileDown className="h-3.5 w-3.5" /> Export PDF Report
                  </button>
                )}
              </div>
              <AnalysisCard analysis={activeAnalysis} onGenerateReport={handleGeneratePdf} />
            </div>
          )}
        </div>
      )}
    </AppLayout>
  );
};
