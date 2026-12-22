# SecureCode-AI

**SecureCode-AI** is an AI-powered defensive cybersecurity platform that analyzes software source code, detects vulnerabilities, uncovers exposed secrets, audits third-party dependencies, generates evidence-grounded AI remediation guidance, and produces executive PDF security reports.

## Key Features

- **Account & Access Control**: Registration, login, Argon2id password hashing, JWT authentication, profile management, and strict project ownership checks (IDOR protection).
- **Project Management**: Full CRUD, search, programming language tracking, and per-project analysis history.
- **Secure Source Code Upload**: Supports `.zip` archives and individual source files (Python, JS/TS, Java, PHP, Go, etc.) with extension/magic-byte checks, ZIP Slip path traversal blocking, symlink rejection, ZIP bomb protection, and zero execution of uploaded code.
- **Multi-Engine Security Scanning**:
  - **Bandit**: Python AST static security analysis.
  - **Semgrep**: Multi-language SAST for SQL injection, XSS, command injection, insecure deserialization, and weak cryptography.
  - **Gitleaks**: Exposed credential and secret detection with automatic redaction.
  - **OSV-Scanner**: Dependency CVE auditing for `requirements.txt`, `package.json`, `package-lock.json`, `pyproject.toml`, and `pom.xml`.
- **AI Remediation Engine**: Supports **local Ollama LLM** (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`), official **OpenAI Python SDK**, automatic secret redaction, response validation, developer-review disclaimers, and deterministic offline fallback mode.
- **Lab Assistant, Benchmark Evaluation & Soutenance Demo (`/lab`)**:
  - Analyzes Java and Python lab snippets using a **SAST Pattern Baseline** (`CWE-89`, `CWE-78`, `CWE-79`), a **TF-IDF ML CWE Classifier** (`scikit-learn` / sklearn-compatible engine), and **GenAI remediation with syntax + SAST patch validation**.
  - Evaluates **Precision, Recall, F1 per CWE, False Positives, and Validated Fix Rate** on a curated **NIST SARD / Juliet Java & OWASP Benchmark** split (`ai-engine/datasets/lab_benchmark.json`).
  - Includes a one-click **Soutenance Demo** (`samples/lab_mini_project/`) demonstrating 2 CWE detections (`CWE-89` & `CWE-78`), automated fix application, and passing `pytest` verification.
- **PDF Security Reports**: Professional ReportLab PDF reports with executive summaries, severity distribution, scanner telemetry, CWE references, and remediation guidance.
- **Interactive Cybersecurity Dashboard**: Dark-themed React + TypeScript + Tailwind CSS + Recharts SaaS interface backed by real API endpoints.

## Architecture Overview

- **Backend**: Python 3.11, FastAPI, SQLAlchemy 2.0, Alembic, Pydantic, PyJWT, Argon2, ReportLab, OpenAI SDK, Bandit.
- **Database**: PostgreSQL 16 (with pure-Python `pg8000` / `psycopg2-binary` driver compatibility).
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Axios, React Router, Lucide React, Recharts.
- **Infrastructure**: Docker, Docker Compose, and PowerShell automation scripts for Windows.

See [documentation/architecture.md](documentation/architecture.md) for full details and ER schema.

## Folder Structure

```text
SecureCode-AI/
├── backend/                # FastAPI API, ORM models, Alembic migrations, scanners, AI & PDF services
├── frontend/               # React + TypeScript + Tailwind cybersecurity SaaS UI
├── database/               # PostgreSQL init script and database docs
├── ai-engine/              # Prompt templates and AI safety docs
├── security-scanners/      # Semgrep, Gitleaks, and OSV-Scanner configs
├── documentation/          # Architecture, installation, API, user guide, and security docs
├── tests/integration/      # End-to-end workflow integration tests
├── scripts/                # Windows PowerShell automation scripts
├── docker-compose.yml      # PostgreSQL + Backend + Frontend container stack
├── .env.example            # Environment variable template
└── README.md
```

## Prerequisites

- **Python 3.11+**
- **Node.js 18+** and **npm**
- **PostgreSQL 15+** (or **Docker Desktop**)
- Optional local scanner binaries: `semgrep`, `gitleaks`, `osv-scanner` (`bandit` is installed automatically inside `backend/venv`)

## Windows Installation & Startup

```powershell
# 1. Run automated setup (preserves existing venv, installs dependencies, creates .env)
.\scripts\setup.ps1

# 2. Ensure PostgreSQL is running and apply Alembic migrations
cd backend
.\venv\Scripts\python.exe -m alembic upgrade head
cd ..

# 3. Start Backend (Terminal 1)
.\scripts\start-backend.ps1

# 4. Start Frontend (Terminal 2)
.\scripts\start-frontend.ps1
```

Open `http://localhost:5173` in your browser. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## Linux / macOS Installation

```bash
python3 -m venv backend/venv
source backend/venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env
cd backend && alembic upgrade head && cd ..
cd frontend && npm install && cd ..
```

Start backend: `cd backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload`
Start frontend: `cd frontend && npm run dev`

## Docker Startup

```powershell
cp .env.example .env
docker compose up --build -d
```

- Frontend: `http://localhost:5173`
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`
- PostgreSQL: `localhost:5432`

## Environment Variables

Configure `.env` based on `.env.example`:

- `DATABASE_URL`: PostgreSQL connection string (`postgresql+psycopg2://securecode:securecode_password@localhost:5432/securecode_ai`)
- `JWT_SECRET_KEY`: Strong random secret used to sign JWT tokens
- `ACCESS_TOKEN_EXPIRE_MINUTES`: JWT lifetime in minutes (default `60`)
- `OPENAI_API_KEY`: Optional OpenAI API key (leave empty for deterministic fallback mode)
- `OPENAI_MODEL`: OpenAI model identifier (default `gpt-4o-mini`)
- `FRONTEND_URL`: Allowed CORS origin (default `http://localhost:5173`)
- `BACKEND_URL`: Backend base URL (default `http://localhost:8000`)

## Security Score Formula

The dashboard and PDF reports compute a 0–100 security score across completed analyses using:

```text
score = max(0, 100 - min(100, critical * 15 + high * 8 + medium * 3 + low * 1 + info * 0.25))
```

## Running Tests

```powershell
.\scripts\run-tests.ps1
```

Or run backend tests directly:

```powershell
.\backend\venv\Scripts\python.exe -m pytest backend\app\tests tests\integration -v
```

## Troubleshooting

- **PostgreSQL connection refused**: Start local PostgreSQL or run `docker compose up -d postgres`, verify `DATABASE_URL` in `.env`, then run `alembic upgrade head`.
- **Semgrep / Gitleaks / OSV-Scanner marked Unavailable**: `bandit` runs out-of-the-box via `backend/venv`. Install `semgrep`, `gitleaks`, or `osv-scanner` on your `PATH`, or run the stack with Docker containers.
- **OpenAI API key missing**: SecureCode-AI automatically uses its CWE-aware defensive fallback mode and clearly marks responses with `is_fallback=true` and the developer-review disclaimer.
