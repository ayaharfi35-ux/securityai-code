import axios from "axios";
import type {
  AISuggestion,
  Analysis,
  AnalysisListResponse,
  DashboardSummary,
  Project,
  ProjectListResponse,
  ReportItem,
  ReportListResponse,
  ScannerAvailability,
  TokenResponse,
  User,
  Vulnerability,
  VulnerabilityListResponse,
} from "../types";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("securecode_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !window.location.pathname.match(/^\/(login|register|$)/)) {
      localStorage.removeItem("securecode_token");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

export const authApi = {
  register: async (payload: { full_name: string; email: string; password: string }): Promise<TokenResponse> => {
    const { data } = await api.post<TokenResponse>("/auth/register", payload);
    return data;
  },
  login: async (payload: { email: string; password: string }): Promise<TokenResponse> => {
    const { data } = await api.post<TokenResponse>("/auth/login", payload);
    return data;
  },
  logout: async (): Promise<void> => {
    await api.post("/auth/logout");
  },
  me: async (): Promise<User> => {
    const { data } = await api.get<User>("/auth/me");
    return data;
  },
  updateProfile: async (payload: { full_name: string }): Promise<User> => {
    const { data } = await api.put<User>("/users/me", payload);
    return data;
  },
  changePassword: async (payload: { current_password: string; new_password: string }): Promise<{ message: string }> => {
    const { data } = await api.post<{ message: string }>("/users/me/change-password", payload);
    return data;
  },
};

export const projectsApi = {
  list: async (params?: { q?: string; page?: number; page_size?: number }): Promise<ProjectListResponse> => {
    const { data } = await api.get<ProjectListResponse>("/projects", { params });
    return data;
  },
  get: async (id: number): Promise<Project> => {
    const { data } = await api.get<Project>(`/projects/${id}`);
    return data;
  },
  create: async (payload: { name: string; description: string; programming_language: string }): Promise<Project> => {
    const { data } = await api.post<Project>("/projects", payload);
    return data;
  },
  update: async (id: number, payload: { name?: string; description?: string; programming_language?: string }): Promise<Project> => {
    const { data } = await api.put<Project>(`/projects/${id}`, payload);
    return data;
  },
  remove: async (id: number): Promise<void> => {
    await api.delete(`/projects/${id}`);
  },
  analyses: async (id: number): Promise<Analysis[]> => {
    const { data } = await api.get<Analysis[]>(`/projects/${id}/analyses`);
    return data;
  },
};

export const analysesApi = {
  dashboard: async (): Promise<DashboardSummary> => {
    const { data } = await api.get<DashboardSummary>("/analyses/dashboard");
    return data;
  },
  scanners: async (): Promise<ScannerAvailability> => {
    const { data } = await api.get<ScannerAvailability>("/analyses/scanners");
    return data;
  },
  upload: async (projectId: number, file: File, scanType = "full"): Promise<Analysis> => {
    const formData = new FormData();
    formData.append("project_id", String(projectId));
    formData.append("scan_type", scanType);
    formData.append("file", file);
    const { data } = await api.post<Analysis>("/analyses/upload", formData, {
      headers: { "Content-Type": "multipart/form-data" },
    });
    return data;
  },
  start: async (analysisId: number, scanners: string[], autoExplain = true): Promise<Analysis> => {
    const { data } = await api.post<Analysis>(`/analyses/${analysisId}/start`, {
      scanners,
      auto_explain: autoExplain,
    });
    return data;
  },
  list: async (params?: { project_id?: number; status?: string; page?: number; page_size?: number }): Promise<AnalysisListResponse> => {
    const { data } = await api.get<AnalysisListResponse>("/analyses", { params });
    return data;
  },
  get: async (analysisId: number): Promise<Analysis> => {
    const { data } = await api.get<Analysis>(`/analyses/${analysisId}`);
    return data;
  },
  status: async (analysisId: number) => {
    const { data } = await api.get<Pick<Analysis, "id" | "project_id" | "status" | "scanner_status" | "error_message" | "total_vulnerabilities" | "started_at" | "completed_at">>(`/analyses/${analysisId}/status`);
    return data;
  },
  vulnerabilities: async (analysisId: number, params?: { severity?: string; scanner?: string; q?: string; page?: number; page_size?: number }): Promise<VulnerabilityListResponse> => {
    const { data } = await api.get<VulnerabilityListResponse>(`/analyses/${analysisId}/vulnerabilities`, { params });
    return data;
  },
};

export const vulnerabilitiesApi = {
  list: async (params?: { severity?: string; scanner?: string; project_id?: number; analysis_id?: number; q?: string; page?: number; page_size?: number }): Promise<VulnerabilityListResponse> => {
    const { data } = await api.get<VulnerabilityListResponse>("/vulnerabilities", { params });
    return data;
  },
  get: async (id: number): Promise<Vulnerability> => {
    const { data } = await api.get<Vulnerability>(`/vulnerabilities/${id}`);
    return data;
  },
  explain: async (id: number, forceRefresh = false): Promise<AISuggestion> => {
    const { data } = await api.post<AISuggestion>(`/vulnerabilities/${id}/explain`, null, {
      params: { force_refresh: forceRefresh },
    });
    return data;
  },
  suggestFix: async (id: number): Promise<AISuggestion> => {
    const { data } = await api.post<AISuggestion>(`/vulnerabilities/${id}/suggest-fix`);
    return data;
  },
};

export const reportsApi = {
  list: async (params?: { analysis_id?: number; page?: number; page_size?: number }): Promise<ReportListResponse> => {
    const { data } = await api.get<ReportListResponse>("/reports", { params });
    return data;
  },
  generate: async (analysisId: number): Promise<ReportItem> => {
    const { data } = await api.post<ReportItem>(`/analyses/${analysisId}/report`);
    return data;
  },
  downloadBlob: async (reportId: number): Promise<Blob> => {
    const { data } = await api.get<Blob>(`/reports/${reportId}/download`, {
      responseType: "blob",
    });
    return data;
  },
};

export const labApi = {
  status: async () => {
    const { data } = await api.get<{
      ollama_available: boolean;
      sast_baseline_available: boolean;
      ml_classifier_available: boolean;
    }>("/lab/status");
    return data;
  },
  analyzeSnippet: async (payload: { code: string; language?: string; filename?: string }) => {
    const { data } = await api.post("/lab/analyze-snippet", payload);
    return data;
  },
  validateFix: async (payload: { fixed_code: string; target_cwe?: string; language: string }) => {
    const { data } = await api.post("/lab/validate-fix", payload);
    return data;
  },
  benchmark: async () => {
    const { data } = await api.get("/lab/benchmark");
    return data;
  },
  evaluate: async () => {
    const { data } = await api.get("/lab/evaluate");
    return data;
  },
  soutenanceDemo: async () => {
    const { data } = await api.post("/lab/soutenance-demo");
    return data;
  },
};
