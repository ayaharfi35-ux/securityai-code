import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, Play, FolderGit2 } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { AnalysisCard } from "../components/AnalysisCard";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { projectsApi, reportsApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import type { Analysis, Project } from "../types";
import { extractErrorMessage, formatDate } from "../utils/formatters";

export const ProjectDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { notify } = useToast();

  const [project, setProject] = useState<Project | null>(null);
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = async () => {
    if (!id) return;
    setLoading(true);
    setError("");
    try {
      const [proj, hist] = await Promise.all([projectsApi.get(Number(id)), projectsApi.analyses(Number(id))]);
      setProject(proj);
      setAnalyses(hist);
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to load project details."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [id]);

  const handleGenerateReport = async (analysisId: number) => {
    try {
      await reportsApi.generate(analysisId);
      notify("PDF report generated.", "success");
      navigate("/reports");
    } catch (err) {
      notify(extractErrorMessage(err, "Could not generate PDF report."), "error");
    }
  };

  return (
    <AppLayout
      title={project ? project.name : "Project Details"}
      subtitle={project ? `${project.programming_language} · Created ${formatDate(project.created_at)}` : undefined}
      actions={
        <div className="flex items-center gap-2">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1 rounded-md border border-[#253047] bg-[#111622] px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-500"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back
          </Link>
          {project && (
            <Link
              to={`/analysis?project_id=${project.id}`}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
            >
              <Play className="h-3.5 w-3.5" /> Upload &amp; Scan
            </Link>
          )}
        </div>
      }
    >
      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && project && (
        <div className="space-y-5">
          <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
            <div className="flex items-start gap-3.5">
              <div className="rounded-md bg-[#161F33] border border-[#243047] p-2.5 text-slate-300">
                <FolderGit2 className="h-5 w-5" />
              </div>
              <div className="flex-1">
                <h2 className="text-sm font-semibold text-white">{project.name}</h2>
                <p className="mt-1 text-xs text-slate-400">
                  {project.description || "No description provided for this project."}
                </p>
                <div className="mt-3.5 flex flex-wrap gap-2 text-[11px] font-mono text-slate-300">
                  <span className="rounded border border-[#1E2636] bg-[#0D121D] px-2.5 py-1">
                    Language: {project.programming_language}
                  </span>
                  <span className="rounded border border-[#1E2636] bg-[#0D121D] px-2.5 py-1 tabular-nums">
                    Scans: {project.analyses_count}
                  </span>
                  <span className="rounded border border-[#1E2636] bg-[#0D121D] px-2.5 py-1 tabular-nums">
                    Findings: {project.total_vulnerabilities}
                  </span>
                </div>
              </div>
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Scan History</h3>
            {analyses.length === 0 ? (
              <EmptyState
                title="No security scans yet"
                description="Upload a ZIP archive or source file to start scanning this project."
                action={
                  <Link
                    to={`/analysis?project_id=${project.id}`}
                    className="rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
                  >
                    Start First Scan
                  </Link>
                }
              />
            ) : (
              <div className="space-y-3">
                {analyses.map((a) => (
                  <AnalysisCard key={a.id} analysis={a} onGenerateReport={handleGenerateReport} />
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </AppLayout>
  );
};
