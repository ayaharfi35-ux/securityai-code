export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type AnalysisStatus = "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";

export interface User {
  id: number;
  full_name: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: User;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  programming_language: string;
  owner_id: number;
  created_at: string;
  updated_at: string;
  analyses_count: number;
  latest_analysis_status: AnalysisStatus | null;
  total_vulnerabilities: number;
}

export interface ProjectListResponse {
  items: Project[];
  total: number;
  page: number;
  page_size: number;
}

export interface ScannerRunState {
  status: "COMPLETED" | "FAILED" | "UNAVAILABLE";
  findings_count: number;
  execution_mode: string;
  error?: string | null;
}

export interface Analysis {
  id: number;
  project_id: number;
  project_name?: string | null;
  status: AnalysisStatus;
  scan_type: string;
  source_filename?: string | null;
  selected_scanners: string[];
  scanner_status: Record<string, ScannerRunState>;
  error_message?: string | null;
  total_vulnerabilities: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface AnalysisListResponse {
  items: Analysis[];
  total: number;
  page: number;
  page_size: number;
}

export interface ScannerAvailabilityItem {
  name: string;
  available: boolean;
  mode: string;
  details: string;
}

export interface ScannerAvailability {
  execution_mode: string;
  docker_available: boolean;
  scanners: ScannerAvailabilityItem[];
}

export interface AISuggestion {
  id: number;
  vulnerability_id: number;
  explanation: string;
  impact: string;
  root_cause: string;
  suggested_fix: string;
  secure_pattern: string;
  priority: string;
  is_fallback: boolean;
  disclaimer: string;
  generated_at: string;
}

export interface Vulnerability {
  id: number;
  analysis_id: number;
  project_id?: number | null;
  project_name?: string | null;
  title: string;
  description: string;
  severity: Severity;
  vulnerability_type: string;
  file_path: string;
  line_number?: number | null;
  cwe_id?: string | null;
  scanner_name: string;
  recommendation: string;
  evidence?: string | null;
  created_at: string;
  ai_suggestion?: AISuggestion | null;
}

export interface VulnerabilityListResponse {
  items: Vulnerability[];
  total: number;
  page: number;
  page_size: number;
}

export interface ReportItem {
  id: number;
  analysis_id: number;
  project_id?: number | null;
  project_name?: string | null;
  file_path: string;
  format: string;
  generated_at: string;
}

export interface ReportListResponse {
  items: ReportItem[];
  total: number;
  page: number;
  page_size: number;
}

export interface DashboardSummary {
  total_projects: number;
  total_analyses: number;
  completed_analyses: number;
  total_vulnerabilities: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  security_score: number;
  security_score_formula: string;
  severity_distribution: { severity: Severity; count: number }[];
  recent_analyses: Analysis[];
  recent_vulnerabilities: Vulnerability[];
}
