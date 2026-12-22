# SecureCode-AI Architecture

## System Overview

SecureCode-AI follows a layered, security-first client-server architecture:

1. **Presentation Layer (`frontend/`)**: React + TypeScript SPA styled with Tailwind CSS, using Axios with JWT Bearer interceptors and Recharts for vulnerability analytics.
2. **API & Authorization Layer (`backend/app/routes/`, `backend/app/core/`)**: FastAPI routers under `/api/v1` enforcing JWT validation, Argon2id password verification, Pydantic schema validation, and strict project/analysis/report ownership checks.
3. **Service Layer (`backend/app/services/`)**:
   - `upload_service.py`: Validates file extensions, magic bytes, file sizes, and extracts ZIP archives safely without path traversal or symlinks.
   - `scanner.py` + scanner adapters (`bandit_service.py`, `semgrep_service.py`, `gitleaks_service.py`, `dependency_scanner.py`): Executes static analyzers in isolated workspaces or non-privileged Docker containers and normalizes outputs into `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`.
   - `ai_service.py`: Redacts secrets, builds evidence-grounded prompts, queries OpenAI SDK, validates JSON responses, and falls back deterministically when offline.
   - `report_service.py`: Generates structured PDF reports using ReportLab.
4. **Persistence Layer (`backend/app/models/`, `backend/alembic/`)**: PostgreSQL schema managed via SQLAlchemy 2.0 and Alembic migrations.

## Database Entity Relationships

- `users (1) ──< projects (N)` (`owner_id` FK, cascade delete)
- `projects (1) ──< analyses (N)` (`project_id` FK, cascade delete)
- `analyses (1) ──< vulnerabilities (N)` (`analysis_id` FK, cascade delete)
- `vulnerabilities (1) ── (0..1) ai_suggestions` (`vulnerability_id` unique FK, cascade delete)
- `analyses (1) ──< reports (N)` (`analysis_id` FK, cascade delete)

## Analysis Pipeline Workflow

1. User uploads source ZIP or file via `POST /api/v1/analyses/upload` -> validated and extracted to temporary workspace -> `Analysis(status="PENDING")` saved.
2. User starts scan via `POST /api/v1/analyses/{id}/start` -> status transitions to `RUNNING` -> background worker executes selected scanners.
3. Results are normalized and secret-redacted -> stored in `vulnerabilities`.
4. Optional AI explanations are generated -> stored in `ai_suggestions`.
5. If all selected scanners succeeded, `Analysis.status` becomes `COMPLETED` (if any selected scanner failed or was unavailable, status becomes `FAILED` with diagnostic details).
6. Temporary extracted source workspace is removed in a `finally:` block.
