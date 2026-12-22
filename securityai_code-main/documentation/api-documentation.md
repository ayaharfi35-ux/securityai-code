# REST API Documentation

Base prefix: `/api/v1` (Interactive Swagger/OpenAPI UI at `/docs`).

## Authentication

- `POST /api/v1/auth/register` — Register user (`full_name`, `email`, `password` >= 8 chars), returns JWT + user profile.
- `POST /api/v1/auth/login` — Authenticate with email/password, returns JWT Bearer token.
- `POST /api/v1/auth/logout` — Authenticated logout acknowledgement.
- `GET /api/v1/auth/me` — Current authenticated user details.
- `GET /api/v1/users/me` / `PUT /api/v1/users/me` — Retrieve/update current user profile.
- `POST /api/v1/users/me/change-password` — Verify current password and hash new password with Argon2id.

## Projects

- `GET /api/v1/projects?q=&page=1&page_size=20` — List owned projects.
- `POST /api/v1/projects` — Create a project (`201`).
- `GET /api/v1/projects/{id}` — Retrieve owned project (`403` if owned by another user).
- `PUT /api/v1/projects/{id}` — Update owned project.
- `DELETE /api/v1/projects/{id}` — Delete owned project (`204`).
- `GET /api/v1/projects/{id}/analyses` — List analyses for a project.

## Analyses & Scanners

- `GET /api/v1/analyses/scanners` — Live availability of `bandit`, `semgrep`, `gitleaks`, `osv`.
- `GET /api/v1/analyses/dashboard` — Aggregated metrics, severity distribution, recent scans, and security score.
- `POST /api/v1/analyses/upload` — Multipart upload (`project_id`, `scan_type`, `file`), validates & extracts safely (`201`).
- `POST /api/v1/analyses/{id}/start` — Start selected scanners (`{"scanners": ["bandit"], "auto_explain": true}`).
- `GET /api/v1/analyses` — List user analyses.
- `GET /api/v1/analyses/{id}` — Analysis details.
- `GET /api/v1/analyses/{id}/status` — Lightweight polling status.
- `GET /api/v1/analyses/{id}/vulnerabilities` — Paginated findings for an analysis.

## Vulnerabilities & AI

- `GET /api/v1/vulnerabilities` — Search/filter findings (`severity`, `scanner`, `project_id`, `analysis_id`, `q`).
- `GET /api/v1/vulnerabilities/{id}` — Finding details + AI suggestion.
- `POST /api/v1/vulnerabilities/{id}/explain` — Generate AI explanation (or deterministic fallback).
- `POST /api/v1/vulnerabilities/{id}/suggest-fix` — Regenerate remediation and secure code pattern.

## Reports

- `GET /api/v1/reports` — List generated PDF reports.
- `POST /api/v1/analyses/{id}/report` — Generate ReportLab PDF for an analysis (`201`).
- `GET /api/v1/reports/{id}/download` — Authorized `application/pdf` file download.

## Lab Assistant, Benchmark & Soutenance

- `GET /api/v1/lab/status` — Check local Ollama LLM, SAST baseline, and ML classifier readiness.
- `POST /api/v1/lab/analyze-snippet` — Analyze a Java/Python lab snippet with SAST Baseline + TF-IDF ML CWE Classifier + GenAI explanations, grouped by CWE.
- `POST /api/v1/lab/validate-fix` — Validate a proposed patch via syntax parsing, SAST re-scan, and ML classifier check.
- `GET /api/v1/lab/benchmark` — Retrieve curated NIST SARD / Juliet Java & OWASP Benchmark test cases.
- `GET /api/v1/lab/evaluate` — Evaluate SAST Baseline vs ML TF-IDF vs Hybrid (Precision, Recall, F1 per CWE, False Positives, Validated Fix Rate).
- `POST /api/v1/lab/soutenance-demo` — Run the end-to-end mini-project demo (2 CWE detections -> apply fix -> safe `pytest` suite passing).
