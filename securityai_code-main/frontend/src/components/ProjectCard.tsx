import React from "react";
import { Link } from "react-router-dom";
import { FolderGit2, Edit3, Trash2, ChevronRight } from "lucide-react";
import type { Project } from "../types";
import { StatusBadge } from "./SeverityBadge";
import { formatDate } from "../utils/formatters";

interface ProjectCardProps {
  project: Project;
  onEdit: (project: Project) => void;
  onDelete: (project: Project) => void;
}

export const ProjectCard: React.FC<ProjectCardProps> = ({ project, onEdit, onDelete }) => (
  <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-4 flex flex-col justify-between transition-colors hover:border-[#2C374E]">
    <div>
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="rounded-md bg-[#161F33] border border-[#243047] p-2 text-slate-300 shrink-0">
            <FolderGit2 className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <Link to={`/projects/${project.id}`} className="text-sm font-semibold text-slate-100 hover:text-blue-400 truncate block">
              {project.name}
            </Link>
            <span className="text-[11px] font-mono text-slate-400">{project.programming_language}</span>
          </div>
        </div>
        {project.latest_analysis_status && <StatusBadge status={project.latest_analysis_status} />}
      </div>
      <p className="mt-3 text-xs text-slate-400 line-clamp-2 min-h-[2rem] leading-relaxed">
        {project.description || "No project description provided."}
      </p>
    </div>

    <div className="mt-4 pt-3 border-t border-[#1E2636] flex items-center justify-between text-xs text-slate-400">
      <div className="flex items-center gap-3 tabular-nums">
        <span>{project.analyses_count} scan(s)</span>
        <span className="text-slate-600">·</span>
        <span>{project.total_vulnerabilities} finding(s)</span>
      </div>
      <div className="flex items-center gap-1">
        <button
          onClick={() => onEdit(project)}
          className="rounded p-1.5 text-slate-400 hover:bg-[#192133] hover:text-slate-100"
          title="Edit project"
        >
          <Edit3 className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => onDelete(project)}
          className="rounded p-1.5 text-slate-400 hover:bg-red-500/10 hover:text-red-400"
          title="Delete project"
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
        <Link
          to={`/projects/${project.id}`}
          className="ml-1 inline-flex items-center gap-0.5 rounded-md bg-[#161F33] border border-[#253149] px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-blue-500/50 hover:text-white"
        >
          Open <ChevronRight className="h-3.5 w-3.5" />
        </Link>
      </div>
    </div>
    <p className="mt-2 text-[11px] text-slate-500">Updated {formatDate(project.updated_at)}</p>
  </div>
);
