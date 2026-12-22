# SecureCode-AI Database

SecureCode-AI uses **PostgreSQL** with **SQLAlchemy 2.x** and **Alembic** migrations.

## Tables

- `users`: User accounts, Argon2 password hashes, roles (`user`, `analyst`, `admin`), and active flags.
- `projects`: Owned software projects with target language metadata.
- `analyses`: Security scan jobs (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`), scanner telemetry, and severity counters.
- `vulnerabilities`: Normalized findings from Semgrep, Gitleaks, OSV-Scanner, and Bandit.
- `ai_suggestions`: AI-generated (or fallback) explanations, impact assessments, root causes, and remediation patterns linked to vulnerabilities.
- `reports`: Generated PDF security reports stored on disk with authorized download endpoints.

## Running Migrations

```powershell
cd backend
.\venv\Scripts\python.exe -m alembic upgrade head
```

## Creating a New Migration

```powershell
cd backend
.\venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"
```
