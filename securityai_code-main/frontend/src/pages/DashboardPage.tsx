import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FolderGit2,
  ScanSearch,
  Bug,
  ShieldAlert,
  Flame,
  AlertTriangle,
  Info,
  Gauge,
  Plus,
} from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { StatCard } from "../components/StatCard";
import { SeverityBarChart, SeverityPieChart } from "../components/Charts";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { analysesApi } from "../services/api";
import type { DashboardSummary } from "../types";
import { extractErrorMessage, formatDate } from "../utils/formatters";

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await analysesApi.dashboard();
      setData(res);
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to load dashboard metrics."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <AppLayout
      title="Overview"
      subtitle="Posture metrics across owned projects and completed scans"
      actions={
        <Link
          to="/analysis"
          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
        >
          <Plus className="h-3.5 w-3.5" /> New Scan
        </Link>
      }
    >
      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && data && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
            <StatCard label="Projects" value={data.total_projects} icon={<FolderGit2 className="h-4 w-4" />} accent="blue" />
            <StatCard
              label="Analyses"
              value={data.total_analyses}
              hint={`${data.completed_analyses} completed`}
              icon={<ScanSearch className="h-4 w-4" />}
              accent="cyan"
            />
            <StatCard
              label="Total Findings"
              value={data.total_vulnerabilities}
              icon={<Bug className="h-4 w-4" />}
              accent="orange"
            />
            <StatCard
              label="Security Score"
              value={`${data.security_score} / 100`}
              hint="Severity-weighted"
              icon={<Gauge className="h-4 w-4" />}
              accent={data.security_score >= 80 ? "emerald" : data.security_score >= 50 ? "amber" : "red"}
            />
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
            <StatCard label="Critical" value={data.critical_count} icon={<Flame className="h-4 w-4" />} accent="red" />
            <StatCard label="High" value={data.high_count} icon={<ShieldAlert className="h-4 w-4" />} accent="orange" />
            <StatCard label="Medium" value={data.medium_count} icon={<AlertTriangle className="h-4 w-4" />} accent="amber" />
            <StatCard label="Low" value={data.low_count} icon={<Info className="h-4 w-4" />} accent="cyan" />
          </div>

          <div className="rounded-md border border-[#1E2636] bg-[#0D121D] px-4 py-2 text-[11px] text-slate-400 flex flex-wrap items-center gap-2">
            <span className="font-medium text-slate-300">Score Formula:</span>
            <code className="font-mono text-slate-400">{data.security_score_formula}</code>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-4">
                Findings by Severity
              </h2>
              <SeverityBarChart data={data.severity_distribution} />
            </div>
            <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-4">
                Severity Distribution
              </h2>
              <SeverityPieChart data={data.severity_distribution} />
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
              <div className="flex items-center justify-between mb-3.5">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Recent Analyses</h2>
                <Link to="/analysis" className="text-xs text-blue-400 hover:underline">
                  New scan
                </Link>
              </div>
              {data.recent_analyses.length === 0 ? (
                <EmptyState
                  title="No analyses yet"
                  description="Upload source code on the Code Scans page to execute your first security scan."
                />
              ) : (
                <div className="divide-y divide-[#1A2130] border border-[#1E2636] rounded-md bg-[#0D121D]">
                  {data.recent_analyses.map((a) => (
                    <div key={a.id} className="flex items-center justify-between px-3.5 py-2.5">
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-slate-200 truncate">
                          {a.project_name || `Project #${a.project_id}`} · #{a.id}
                        </p>
                        <p className="text-[11px] text-slate-500 font-mono truncate">
                          {a.source_filename || "Source"} · {formatDate(a.created_at)}
                        </p>
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0">
                        <span className="text-[11px] text-slate-400 tabular-nums">{a.total_vulnerabilities}</span>
                        <StatusBadge status={a.status} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
              <div className="flex items-center justify-between mb-3.5">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Recent Findings</h2>
                <Link to="/vulnerabilities" className="text-xs text-blue-400 hover:underline">
                  View all
                </Link>
              </div>
              {data.recent_vulnerabilities.length === 0 ? (
                <EmptyState
                  title="No findings recorded"
                  description="Completed scan findings will appear here with severity tags."
                />
              ) : (
                <div className="divide-y divide-[#1A2130] border border-[#1E2636] rounded-md bg-[#0D121D]">
                  {data.recent_vulnerabilities.map((v) => (
                    <Link
                      key={v.id}
                      to={`/vulnerabilities?analysis_id=${v.analysis_id}`}
                      className="flex items-center justify-between px-3.5 py-2.5 hover:bg-[#161D2E] transition-colors"
                    >
                      <div className="min-w-0 pr-3">
                        <p className="text-xs font-medium text-slate-200 truncate">{v.title}</p>
                        <p className="text-[11px] font-mono text-slate-500 truncate">
                          {v.file_path || "N/A"}
                          {v.line_number ? `:${v.line_number}` : ""} · {v.scanner_name}
                        </p>
                      </div>
                      <SeverityBadge severity={v.severity} />
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </AppLayout>
  );
};
