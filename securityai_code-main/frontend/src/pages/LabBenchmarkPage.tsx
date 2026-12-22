import React, { useEffect, useState } from "react";
import {
  FlaskConical,
  Play,
  CheckCircle2,
  XCircle,
  BarChart3,
  Cpu,
  ShieldAlert,
  Loader2,
  Terminal,
} from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Legend, CartesianGrid } from "recharts";
import { AppLayout } from "../layouts/AppLayout";
import { SeverityBadge } from "../components/SeverityBadge";
import { LoadingState } from "../components/States";
import { labApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import { extractErrorMessage } from "../utils/formatters";

type TabType = "assistant" | "evaluate" | "soutenance";

export const LabBenchmarkPage: React.FC = () => {
  const { notify } = useToast();
  const [activeTab, setActiveTab] = useState<TabType>("assistant");

  const [capabilities, setCapabilities] = useState<{
    ollama_available: boolean;
    sast_baseline_available: boolean;
    ml_classifier_available: boolean;
  } | null>(null);

  const [cases, setCases] = useState<any[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [language, setLanguage] = useState<"auto" | "python" | "java">("auto");
  const [code, setCode] = useState(
    `public ResultSet getUser(Connection conn, String user) throws SQLException {\n    Statement stmt = conn.createStatement();\n    String sql = "SELECT * FROM users WHERE name = '" + user + "'";\n    return stmt.executeQuery(sql);\n}`
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<any | null>(null);

  const [patchCode, setPatchCode] = useState("");
  const [patchResult, setPatchResult] = useState<any | null>(null);
  const [validatingPatch, setValidatingPatch] = useState(false);

  const [evalData, setEvalData] = useState<any | null>(null);
  const [evalLoading, setEvalLoading] = useState(false);

  const [demoData, setDemoData] = useState<any | null>(null);
  const [demoLoading, setDemoLoading] = useState(false);

  useEffect(() => {
    labApi.status().then(setCapabilities).catch(() => {});
    labApi
      .benchmark()
      .then((res) => setCases(res.cases || []))
      .catch(() => {});
  }, []);

  const handleLoadCase = (caseId: string) => {
    setSelectedCaseId(caseId);
    const found = cases.find((c) => c.id === caseId);
    if (found) {
      setCode(found.code);
      setLanguage(found.language);
      setPatchCode(found.fixed_code || "");
      setAnalysisResult(null);
      setPatchResult(null);
    }
  };

  const handleAnalyze = async () => {
    if (!code.trim()) return;
    setAnalyzing(true);
    setPatchResult(null);
    try {
      const res = await labApi.analyzeSnippet({
        code,
        language: language === "auto" ? undefined : language,
      });
      setAnalysisResult(res);
      if (!patchCode && res.findings?.length > 0 && res.findings[0].ai_explanation?.secure_pattern) {
        setPatchCode(res.findings[0].ai_explanation.secure_pattern);
      }
      notify(`Lab analysis completed: ${res.total_findings} SAST finding(s).`, "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Failed to analyze lab snippet."), "error");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleValidatePatch = async () => {
    if (!patchCode.trim()) return;
    setValidatingPatch(true);
    try {
      const targetCwe = analysisResult?.findings?.[0]?.cwe_id;
      const lang = analysisResult?.language || (language === "auto" ? "python" : language);
      const res = await labApi.validateFix({
        fixed_code: patchCode,
        target_cwe: targetCwe,
        language: lang,
      });
      setPatchResult(res);
      notify(res.is_valid ? "Patch validated cleanly." : "Patch still contains issues.", res.is_valid ? "success" : "error");
    } catch (err) {
      notify(extractErrorMessage(err, "Failed to validate patch."), "error");
    } finally {
      setValidatingPatch(false);
    }
  };

  const loadEvaluation = async () => {
    setEvalLoading(true);
    try {
      const res = await labApi.evaluate();
      setEvalData(res);
    } catch (err) {
      notify(extractErrorMessage(err, "Could not run benchmark evaluation."), "error");
    } finally {
      setEvalLoading(false);
    }
  };

  const runSoutenance = async () => {
    setDemoLoading(true);
    try {
      const res = await labApi.soutenanceDemo();
      setDemoData(res);
      notify("Soutenance demonstration executed.", "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Could not execute soutenance demo."), "error");
    } finally {
      setDemoLoading(false);
    }
  };

  const chartData = evalData
    ? [
        {
          metric: "Macro Precision",
          SAST_Baseline: Math.round(evalData.approaches.sast_baseline.macro_precision * 100),
          ML_TFIDF: Math.round(evalData.approaches.ml_tfidf.macro_precision * 100),
          Hybrid: Math.round(evalData.approaches.hybrid_sast_ml.macro_precision * 100),
        },
        {
          metric: "Macro Recall",
          SAST_Baseline: Math.round(evalData.approaches.sast_baseline.macro_recall * 100),
          ML_TFIDF: Math.round(evalData.approaches.ml_tfidf.macro_recall * 100),
          Hybrid: Math.round(evalData.approaches.hybrid_sast_ml.macro_recall * 100),
        },
        {
          metric: "Macro F1",
          SAST_Baseline: Math.round(evalData.approaches.sast_baseline.macro_f1 * 100),
          ML_TFIDF: Math.round(evalData.approaches.ml_tfidf.macro_f1 * 100),
          Hybrid: Math.round(evalData.approaches.hybrid_sast_ml.macro_f1 * 100),
        },
      ]
    : [];

  return (
    <AppLayout
      title="Lab & Benchmark"
      subtitle="Java/Python SAST Baseline, TF-IDF ML CWE Classifier & NIST/OWASP Evaluation"
      actions={
        capabilities && (
          <div className="hidden md:flex items-center gap-2 text-[11px] font-mono">
            <span className="rounded border border-[#1E2636] bg-[#111622] px-2.5 py-1 text-slate-300">
              SAST + ML Ready
            </span>
            <span className="rounded border border-[#1E2636] bg-[#111622] px-2.5 py-1 text-slate-400">
              Ollama: {capabilities.ollama_available ? "Connected" : "Fallback"}
            </span>
          </div>
        )
      }
    >
      <div className="flex flex-wrap gap-1.5 mb-5 border-b border-[#1C2333] pb-3">
        {[
          { id: "assistant", label: "Lab Snippet Assistant", icon: FlaskConical },
          { id: "evaluate", label: "Benchmark Evaluation", icon: BarChart3 },
          { id: "soutenance", label: "Soutenance Demo", icon: Terminal },
        ].map((t) => {
          const Icon = t.icon;
          const active = activeTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => {
                setActiveTab(t.id as TabType);
                if (t.id === "evaluate" && !evalData) loadEvaluation();
              }}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                active
                  ? "bg-blue-600 text-white"
                  : "border border-[#1E2636] bg-[#111622] text-slate-400 hover:text-slate-200 hover:border-[#2A354B]"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {activeTab === "assistant" && (
        <div className="space-y-5">
          <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="md:col-span-2">
                <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                  NIST SARD / Juliet Java / OWASP Benchmark Case
                </label>
                <select
                  value={selectedCaseId}
                  onChange={(e) => handleLoadCase(e.target.value)}
                  className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  <option value="">Custom snippet or select benchmark case...</option>
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      [{c.source_dataset}] {c.id} ({c.language.toUpperCase()} · {c.cwe_id}) — {c.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                  Language
                </label>
                <select
                  value={language}
                  onChange={(e) => setLanguage(e.target.value as "auto" | "python" | "java")}
                  className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  <option value="auto">Auto-detect (Java / Python)</option>
                  <option value="java">Java</option>
                  <option value="python">Python</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                Source Code Input
              </label>
              <textarea
                rows={8}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="w-full rounded-md border border-[#253047] bg-[#090D16] p-3.5 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex justify-end">
              <button
                onClick={handleAnalyze}
                disabled={analyzing}
                className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors"
              >
                {analyzing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {analyzing ? "Analyzing..." : "Analyze Snippet (SAST + ML + AI)"}
              </button>
            </div>
          </div>

          {analysisResult && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-4">
                <div className="flex items-center gap-2 text-slate-200 font-semibold text-xs uppercase tracking-wider">
                  <Cpu className="h-4 w-4 text-blue-400" />
                  <span>ML CWE Classifier</span>
                </div>
                <div className="rounded-md border border-[#1E2636] bg-[#0D121D] p-3.5">
                  <p className="text-[11px] text-slate-400">Predicted Class</p>
                  <p className="text-lg font-mono font-semibold text-white mt-0.5">
                    {analysisResult.ml_classification.predicted_label}
                  </p>
                  <p className="text-xs text-blue-400 mt-1 tabular-nums">
                    Confidence: {(analysisResult.ml_classification.confidence * 100).toFixed(1)}%
                  </p>
                  <p className="text-[11px] text-slate-500 mt-2">{analysisResult.ml_classification.engine}</p>
                </div>
                <div className="space-y-2">
                  {Object.entries(analysisResult.ml_classification.probabilities).map(([label, prob]) => (
                    <div key={label} className="text-[11px]">
                      <div className="flex justify-between text-slate-300 mb-1 font-mono tabular-nums">
                        <span>{label}</span>
                        <span>{(Number(prob) * 100).toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-[#1B2232] overflow-hidden">
                        <div
                          className="h-full bg-blue-500 rounded-full"
                          style={{ width: `${Math.round(Number(prob) * 100)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="lg:col-span-2 space-y-4">
                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                    Findings Grouped by CWE ({analysisResult.total_findings})
                  </h3>
                  {analysisResult.grouped_findings.length === 0 ? (
                    <p className="text-xs text-emerald-400">No SAST baseline pattern violations detected.</p>
                  ) : (
                    <div className="space-y-3">
                      {analysisResult.grouped_findings.map((group: any) => (
                        <div key={group.cwe_id} className="rounded-md border border-[#1E2636] bg-[#0D121D] p-4 space-y-3">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-xs font-semibold text-blue-400">{group.cwe_id}</span>
                            <span className="text-[11px] text-slate-400 tabular-nums">{group.count} finding(s)</span>
                          </div>
                          {group.findings.map((f: any, i: number) => (
                            <div key={i} className="border-t border-[#1C2333] pt-3 space-y-2 text-xs">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-slate-100">{f.title}</span>
                                <SeverityBadge severity={f.severity} />
                              </div>
                              <p className="text-slate-400 font-mono text-[11px]">
                                Line {f.line_number}: <span className="text-slate-200">{f.evidence}</span>
                              </p>
                              <div className="rounded border border-[#1E2636] bg-[#090D16] p-3 space-y-1.5">
                                <p className="text-slate-300 font-medium text-[11px]">
                                  Remediation Guidance ({f.ai_explanation.provider})
                                </p>
                                <p className="text-slate-400 leading-relaxed">{f.ai_explanation.explanation}</p>
                                <p className="text-emerald-400">{f.ai_explanation.suggested_fix}</p>
                              </div>
                            </div>
                          ))}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-3">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Patch Validation
                  </h3>
                  <textarea
                    rows={5}
                    value={patchCode}
                    onChange={(e) => setPatchCode(e.target.value)}
                    placeholder="Paste or edit fixed Java/Python code to verify syntax and CWE elimination..."
                    className="w-full rounded-md border border-[#253047] bg-[#090D16] p-3 font-mono text-xs text-emerald-300 focus:border-emerald-500 focus:outline-none"
                  />
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <button
                      onClick={handleValidatePatch}
                      disabled={validatingPatch || !patchCode.trim()}
                      className="rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      {validatingPatch ? "Validating..." : "Validate Fix (Syntax + SAST + ML)"}
                    </button>
                    {patchResult && (
                      <span
                        className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                          patchResult.is_valid ? "text-emerald-400" : "text-red-400"
                        }`}
                      >
                        {patchResult.is_valid ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                        {patchResult.notes} (ML: {patchResult.ml_predicted_label})
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === "evaluate" && (
        <div className="space-y-5">
          {evalLoading && <LoadingState label="Running NIST SARD / OWASP Benchmark evaluation..." />}
          {!evalLoading && evalData && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4">
                  <p className="text-[11px] text-slate-400 uppercase tracking-wider">Benchmark Split</p>
                  <p className="text-xl font-semibold text-white mt-1 tabular-nums">
                    {evalData.dataset.train_count} Train / {evalData.dataset.test_count} Test
                  </p>
                  <p className="text-[11px] font-mono text-blue-400 mt-1">{evalData.dataset.selected_cwes.join(", ")}</p>
                </div>
                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4">
                  <p className="text-[11px] text-slate-400 uppercase tracking-wider">SAST Baseline F1</p>
                  <p className="text-xl font-semibold text-white mt-1 tabular-nums">
                    {(evalData.approaches.sast_baseline.macro_f1 * 100).toFixed(1)}%
                  </p>
                  <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
                    FP on SAFE: {evalData.approaches.sast_baseline.false_positives_on_safe} / {evalData.approaches.sast_baseline.safe_cases_count}
                  </p>
                </div>
                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4">
                  <p className="text-[11px] text-slate-400 uppercase tracking-wider">ML TF-IDF F1</p>
                  <p className="text-xl font-semibold text-white mt-1 tabular-nums">
                    {(evalData.approaches.ml_tfidf.macro_f1 * 100).toFixed(1)}%
                  </p>
                  <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
                    FP on SAFE: {evalData.approaches.ml_tfidf.false_positives_on_safe} / {evalData.approaches.ml_tfidf.safe_cases_count}
                  </p>
                </div>
                <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4">
                  <p className="text-[11px] text-slate-400 uppercase tracking-wider">Validated Fix Rate</p>
                  <p className="text-xl font-semibold text-emerald-400 mt-1 tabular-nums">
                    {(evalData.fix_validation.validated_fix_rate * 100).toFixed(1)}%
                  </p>
                  <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
                    {evalData.fix_validation.validated_patches} / {evalData.fix_validation.total_patches_tested} patches verified
                  </p>
                </div>
              </div>

              <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-4">
                  Approach Comparison (% Macro Precision / Recall / F1)
                </h3>
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E2636" vertical={false} />
                      <XAxis dataKey="metric" stroke="#64748B" fontSize={11} />
                      <YAxis stroke="#64748B" fontSize={11} domain={[0, 100]} />
                      <Tooltip contentStyle={{ backgroundColor: "#0E131F", borderColor: "#253047", fontSize: "12px", color: "#E2E8F0" }} />
                      <Legend wrapperStyle={{ fontSize: "11px" }} />
                      <Bar dataKey="SAST_Baseline" fill="#2563EB" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="ML_TFIDF" fill="#38BDF8" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="Hybrid" fill="#10B981" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-lg border border-[#1E2636] bg-[#111622] overflow-x-auto">
                <table className="w-full text-left text-xs tabular-nums">
                  <thead className="border-b border-[#1E2636] bg-[#0D121D] text-[11px] text-slate-400 uppercase">
                    <tr>
                      <th className="px-4 py-3">CWE</th>
                      <th className="px-4 py-3">SAST Precision</th>
                      <th className="px-4 py-3">SAST Recall</th>
                      <th className="px-4 py-3">ML Precision</th>
                      <th className="px-4 py-3">ML Recall</th>
                      <th className="px-4 py-3">Hybrid F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1A2130]">
                    {evalData.dataset.selected_cwes.map((cwe: string) => {
                      const s = evalData.approaches.sast_baseline.per_cwe[cwe];
                      const m = evalData.approaches.ml_tfidf.per_cwe[cwe];
                      const h = evalData.approaches.hybrid_sast_ml.per_cwe[cwe];
                      return (
                        <tr key={cwe}>
                          <td className="px-4 py-3 font-mono font-semibold text-blue-400">{cwe}</td>
                          <td className="px-4 py-3">{(s.precision * 100).toFixed(1)}%</td>
                          <td className="px-4 py-3">{(s.recall * 100).toFixed(1)}%</td>
                          <td className="px-4 py-3">{(m.precision * 100).toFixed(1)}%</td>
                          <td className="px-4 py-3">{(m.recall * 100).toFixed(1)}%</td>
                          <td className="px-4 py-3 text-emerald-400 font-semibold">{(h.f1 * 100).toFixed(1)}%</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-950/15 p-3.5 text-xs text-amber-200">
                <ShieldAlert className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                <p>{evalData.limitations}</p>
              </div>
            </>
          )}
        </div>
      )}

      {activeTab === "soutenance" && (
        <div className="space-y-5">
          <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Soutenance End-to-End Verification</h2>
              <p className="text-xs text-slate-400 mt-1">
                Scans <code className="font-mono text-slate-300">samples/lab_mini_project</code> (CWE-89 &amp; CWE-78), applies the remediation patch, re-scans, and runs safe <code className="font-mono text-slate-300">pytest</code> checks.
              </p>
            </div>
            <button
              onClick={runSoutenance}
              disabled={demoLoading}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {demoLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              {demoLoading ? "Running..." : "Run Soutenance Demo"}
            </button>
          </div>

          {demoData && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="rounded-lg border border-red-500/30 bg-[#111622] p-5 space-y-3.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-red-400">
                    1. Before Fix (Vulnerable)
                  </h3>
                  <span className="text-xs font-mono text-red-300">
                    {demoData.before_fix.detected_cwes.join(", ")}
                  </span>
                </div>
                <pre className="rounded-md bg-[#090D16] border border-[#1E2636] p-3 text-[11px] font-mono text-slate-300 overflow-x-auto">
                  {demoData.vulnerable_code}
                </pre>
                <div className="rounded-md bg-red-950/20 border border-red-500/30 p-3">
                  <p className="text-[11px] font-semibold text-red-300 mb-1">
                    Pytest Output (Passed: {String(demoData.before_fix.pytest_passed)})
                  </p>
                  <pre className="text-[11px] font-mono text-red-200 whitespace-pre-wrap max-h-52 overflow-y-auto">
                    {demoData.before_fix.pytest_output}
                  </pre>
                </div>
              </div>

              <div className="rounded-lg border border-emerald-500/30 bg-[#111622] p-5 space-y-3.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                    2. After Fix (Verified)
                  </h3>
                  <span className="text-xs font-mono text-emerald-300">
                    Findings: {demoData.after_fix.findings_count}
                  </span>
                </div>
                <pre className="rounded-md bg-[#090D16] border border-[#1E2636] p-3 text-[11px] font-mono text-emerald-200 overflow-x-auto">
                  {demoData.fixed_code}
                </pre>
                <div className="rounded-md bg-emerald-950/20 border border-emerald-500/30 p-3">
                  <p className="text-[11px] font-semibold text-emerald-300 mb-1">
                    Pytest Output (Passed: {String(demoData.after_fix.pytest_passed)})
                  </p>
                  <pre className="text-[11px] font-mono text-emerald-200 whitespace-pre-wrap max-h-52 overflow-y-auto">
                    {demoData.after_fix.pytest_output}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </AppLayout>
  );
};
