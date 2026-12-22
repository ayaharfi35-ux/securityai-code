import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Search, RefreshCw, ShieldAlert } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { VulnerabilityTable } from "../components/VulnerabilityTable";
import { SeverityBadge } from "../components/SeverityBadge";
import { Modal } from "../components/Modal";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { vulnerabilitiesApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import type { Vulnerability } from "../types";
import { extractErrorMessage } from "../utils/formatters";

export const VulnerabilitiesPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { notify } = useToast();

  const initialAnalysisId = searchParams.get("analysis_id");
  const [items, setItems] = useState<Vulnerability[]>([]);
  const [severityFilter, setSeverityFilter] = useState("");
  const [scannerFilter, setScannerFilter] = useState("");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [selected, setSelected] = useState<Vulnerability | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [groupByCwe, setGroupByCwe] = useState(false);

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await vulnerabilitiesApi.list({
        analysis_id: initialAnalysisId ? Number(initialAnalysisId) : undefined,
        severity: severityFilter || undefined,
        scanner: scannerFilter || undefined,
        q: query || undefined,
        page_size: 100,
      });
      setItems(res.items);
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to load findings."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [severityFilter, scannerFilter, initialAnalysisId]);

  const handleExplainOrFix = async (vuln: Vulnerability, refreshFix = false) => {
    setAiLoading(true);
    try {
      const suggestion = refreshFix
        ? await vulnerabilitiesApi.suggestFix(vuln.id)
        : await vulnerabilitiesApi.explain(vuln.id, true);
      const updated = { ...vuln, ai_suggestion: suggestion };
      setSelected(updated);
      setItems((prev) => prev.map((item) => (item.id === vuln.id ? updated : item)));
      notify("Remediation guidance updated.", "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Could not generate guidance."), "error");
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <AppLayout
      title="Findings"
      subtitle={
        initialAnalysisId
          ? `Filtered to Scan #${initialAnalysisId}`
          : "Normalized security findings across all projects"
      }
    >
      <div className="mb-4 grid grid-cols-1 md:grid-cols-4 gap-2.5">
        <div className="relative md:col-span-2">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            placeholder="Search by title, file path, or CWE..."
            className="w-full rounded-md border border-[#1E2636] bg-[#111622] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-md border border-[#1E2636] bg-[#111622] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="INFO">INFO</option>
        </select>
        <select
          value={scannerFilter}
          onChange={(e) => setScannerFilter(e.target.value)}
          className="rounded-md border border-[#1E2636] bg-[#111622] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
        >
          <option value="">All Engines</option>
          <option value="pattern_sast">Pattern SAST (Java/Python)</option>
          <option value="bandit">Bandit</option>
          <option value="semgrep">Semgrep</option>
          <option value="gitleaks">Gitleaks</option>
          <option value="osv">OSV-Scanner</option>
        </select>
      </div>

      <div className="mb-4 flex items-center justify-between">
        <span className="text-xs text-slate-500 tabular-nums">{items.length} finding(s)</span>
        <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={groupByCwe}
            onChange={(e) => setGroupByCwe(e.target.checked)}
            className="accent-blue-600"
          />
          Group findings by CWE
        </label>
      </div>

      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && items.length === 0 && (
        <EmptyState
          title="No findings match current filters"
          description="Run a code scan or clear active filters to inspect stored findings."
        />
      )}
      {!loading && !error && items.length > 0 && !groupByCwe && (
        <VulnerabilityTable vulnerabilities={items} onInspect={setSelected} />
      )}
      {!loading && !error && items.length > 0 && groupByCwe && (
        <div className="space-y-5">
          {Object.entries(
            items.reduce<Record<string, Vulnerability[]>>((acc, item) => {
              const key = item.cwe_id || "UNCLASSIFIED";
              acc[key] = acc[key] || [];
              acc[key].push(item);
              return acc;
            }, {})
          ).map(([cwe, group]) => (
            <div key={cwe} className="space-y-2">
              <div className="flex items-center justify-between px-1">
                <h3 className="text-xs font-mono font-semibold text-blue-400">{cwe}</h3>
                <span className="text-[11px] text-slate-500 tabular-nums">{group.length} finding(s)</span>
              </div>
              <VulnerabilityTable vulnerabilities={group} onInspect={setSelected} />
            </div>
          ))}
        </div>
      )}

      <Modal
        open={!!selected}
        title={selected ? selected.title : "Finding Details"}
        onClose={() => setSelected(null)}
        maxWidth="max-w-3xl"
      >
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              <span className="rounded border border-[#242E42] bg-[#0D121D] px-2 py-0.5 font-mono text-blue-400">
                {selected.cwe_id || "No CWE"}
              </span>
              <span className="rounded border border-[#242E42] bg-[#0D121D] px-2 py-0.5 font-mono uppercase text-slate-300">
                {selected.scanner_name}
              </span>
              <span className="font-mono text-slate-400">
                {selected.file_path || "N/A"}
                {selected.line_number ? `:${selected.line_number}` : ""}
              </span>
            </div>

            <div className="rounded-md border border-[#1E2636] bg-[#0D121D] p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Description</p>
              <p className="text-slate-200 leading-relaxed">{selected.description}</p>
            </div>

            {selected.evidence && (
              <div className="rounded-md border border-[#1E2636] bg-[#090D16] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Redacted Evidence
                </p>
                <pre className="overflow-x-auto text-[11px] font-mono text-slate-200 whitespace-pre-wrap">
                  {selected.evidence}
                </pre>
              </div>
            )}

            <div className="rounded-md border border-[#1E2636] bg-[#0D121D] p-4 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Remediation Guidance
                </span>
                <button
                  onClick={() => handleExplainOrFix(selected, true)}
                  disabled={aiLoading}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#253047] bg-[#151C2C] px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-blue-500/50 disabled:opacity-50"
                >
                  <RefreshCw className={`h-3 w-3 ${aiLoading ? "animate-spin" : ""}`} />
                  {selected.ai_suggestion ? "Regenerate Guidance" : "Generate Guidance"}
                </button>
              </div>

              {selected.ai_suggestion ? (
                <div className="space-y-3 text-slate-300">
                  <div>
                    <p className="text-[11px] uppercase text-slate-500 font-semibold">Explanation</p>
                    <p className="mt-1 leading-relaxed">{selected.ai_suggestion.explanation}</p>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="rounded border border-[#1E2636] bg-[#111622] p-3">
                      <p className="text-[11px] uppercase text-slate-500 font-semibold">Security Impact</p>
                      <p className="mt-1 leading-relaxed">{selected.ai_suggestion.impact}</p>
                    </div>
                    <div className="rounded border border-[#1E2636] bg-[#111622] p-3">
                      <p className="text-[11px] uppercase text-slate-500 font-semibold">Root Cause</p>
                      <p className="mt-1 leading-relaxed">{selected.ai_suggestion.root_cause}</p>
                    </div>
                  </div>
                  <div>
                    <p className="text-[11px] uppercase text-slate-500 font-semibold">Recommended Correction</p>
                    <p className="mt-1 leading-relaxed">{selected.ai_suggestion.suggested_fix}</p>
                  </div>
                  {selected.ai_suggestion.secure_pattern && (
                    <div>
                      <p className="text-[11px] uppercase text-slate-500 font-semibold mb-1">Secure Pattern</p>
                      <pre className="rounded border border-[#1E2636] bg-[#090D16] p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                        {selected.ai_suggestion.secure_pattern}
                      </pre>
                    </div>
                  )}
                  <div className="flex items-start gap-2 rounded border border-amber-500/25 bg-amber-950/15 p-2.5 text-[11px] text-amber-200">
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5 text-amber-400" />
                    <span>
                      {selected.ai_suggestion.disclaimer}{" "}
                      {selected.ai_suggestion.is_fallback ? "(Offline fallback mode)" : ""}
                    </span>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-500">
                  Click &quot;Generate Guidance&quot; to produce an explanation and remediation pattern.
                </p>
              )}
            </div>
          </div>
        )}
      </Modal>
    </AppLayout>
  );
};
