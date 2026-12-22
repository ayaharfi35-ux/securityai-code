import React, { useEffect, useState } from "react";
import { Plus, Search } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { ProjectCard } from "../components/ProjectCard";
import { Modal } from "../components/Modal";
import { LoadingState, ErrorState, EmptyState } from "../components/States";
import { projectsApi } from "../services/api";
import { useToast } from "../contexts/ToastContext";
import type { Project } from "../types";
import { extractErrorMessage } from "../utils/formatters";

const LANGUAGES = ["Python", "JavaScript", "TypeScript", "Java", "PHP", "Go", "Multi-Language"];

export const ProjectsPage: React.FC = () => {
  const { notify } = useToast();
  const [projects, setProjects] = useState<Project[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [language, setLanguage] = useState("Python");
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<Project | null>(null);

  const fetchProjects = async (query?: string) => {
    setLoading(true);
    setError("");
    try {
      const res = await projectsApi.list({ q: query || undefined, page_size: 50 });
      setProjects(res.items);
    } catch (err) {
      setError(extractErrorMessage(err, "Failed to load projects."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchProjects();
  }, []);

  const openCreate = () => {
    setEditing(null);
    setName("");
    setDescription("");
    setLanguage("Python");
    setModalOpen(true);
  };

  const openEdit = (p: Project) => {
    setEditing(p);
    setName(p.name);
    setDescription(p.description);
    setLanguage(p.programming_language);
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (editing) {
        await projectsApi.update(editing.id, { name, description, programming_language: language });
        notify("Project updated.", "success");
      } else {
        await projectsApi.create({ name, description, programming_language: language });
        notify("Project created.", "success");
      }
      setModalOpen(false);
      fetchProjects(search);
    } catch (err) {
      notify(extractErrorMessage(err, "Could not save project."), "error");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await projectsApi.remove(deleteTarget.id);
      notify(`Deleted project "${deleteTarget.name}".`, "success");
      setDeleteTarget(null);
      fetchProjects(search);
    } catch (err) {
      notify(extractErrorMessage(err, "Could not delete project."), "error");
    }
  };

  return (
    <AppLayout
      title="Projects"
      subtitle="Manage software repositories and security history"
      actions={
        <button
          onClick={openCreate}
          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
        >
          <Plus className="h-3.5 w-3.5" /> New Project
        </button>
      }
    >
      <div className="mb-5 flex flex-col sm:flex-row gap-2.5">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && fetchProjects(search)}
            placeholder="Filter projects by name, description, or language..."
            className="w-full rounded-md border border-[#1E2636] bg-[#111622] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
        <button
          onClick={() => fetchProjects(search)}
          className="rounded-md border border-[#253047] bg-[#111622] px-4 py-2 text-xs font-medium text-slate-200 hover:border-slate-500"
        >
          Search
        </button>
      </div>

      {loading && <LoadingState />}
      {!loading && error && <ErrorState message={error} onRetry={() => fetchProjects(search)} />}
      {!loading && !error && projects.length === 0 && (
        <EmptyState
          title="No projects found"
          description="Create your first software project to upload source code and run automated security analyses."
          action={
            <button
              onClick={openCreate}
              className="rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
            >
              Create Project
            </button>
          }
        />
      )}

      {!loading && !error && projects.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {projects.map((p) => (
            <ProjectCard key={p.id} project={p} onEdit={openEdit} onDelete={setDeleteTarget} />
          ))}
        </div>
      )}

      <Modal open={modalOpen} title={editing ? "Edit Project" : "New Project"} onClose={() => setModalOpen(false)}>
        <form onSubmit={handleSave} className="space-y-4">
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Project Name
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              minLength={2}
              placeholder="e.g. Auth Microservice"
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Primary Language
            </label>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              {LANGUAGES.map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Description
            </label>
            <textarea
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short description of the application or service..."
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="rounded-md border border-[#253047] px-3.5 py-1.5 text-xs text-slate-300 hover:bg-[#192133]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {saving ? "Saving..." : editing ? "Save Changes" : "Create Project"}
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={!!deleteTarget} title="Delete Project" onClose={() => setDeleteTarget(null)}>
        <p className="text-xs text-slate-300 leading-relaxed">
          Confirm deletion of <span className="font-semibold text-white">{deleteTarget?.name}</span>. All associated
          analyses, findings, and PDF reports will be permanently removed.
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button
            onClick={() => setDeleteTarget(null)}
            className="rounded-md border border-[#253047] px-3.5 py-1.5 text-xs text-slate-300 hover:bg-[#192133]"
          >
            Cancel
          </button>
          <button
            onClick={handleDelete}
            className="rounded-md bg-red-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-red-500"
          >
            Delete Project
          </button>
        </div>
      </Modal>
    </AppLayout>
  );
};
