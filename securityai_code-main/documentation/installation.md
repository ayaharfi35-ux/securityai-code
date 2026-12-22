# Installation Guide

## Windows (PowerShell)

1. Verify prerequisites: Python 3.11+, Node.js 18+, npm, and optionally Docker Desktop.
2. Run the automated setup script from the repository root:
   ```powershell
   .\scripts\setup.ps1
   ```
3. Configure `.env` (created automatically from `.env.example`):
   - Set a strong `JWT_SECRET_KEY`.
   - Set `DATABASE_URL` pointing to your PostgreSQL instance.
   - Optionally set `OPENAI_API_KEY` (leave blank for offline fallback mode).
4. Start PostgreSQL and run Alembic migrations:
   ```powershell
   cd backend
   .\venv\Scripts\python.exe -m alembic upgrade head
   ```
5. Start the backend and frontend servers in separate PowerShell windows:
   ```powershell
   .\scripts\start-backend.ps1
   .\scripts\start-frontend.ps1
   ```

## Linux / macOS

1. Create virtual environment and install dependencies:
   ```bash
   python3 -m venv backend/venv
   source backend/venv/bin/activate
   pip install -r backend/requirements.txt
   ```
2. Install frontend packages:
   ```bash
   cd frontend && npm install && cd ..
   ```
3. Copy `.env.example` to `.env`, start PostgreSQL, and run `alembic upgrade head` inside `backend/`.
4. Start Uvicorn (`uvicorn app.main:app --reload`) and Vite (`npm run dev`).

## Optional Security Scanner Binaries

- **Bandit**: Included in `backend/requirements.txt`.
- **Semgrep**: `pip install semgrep` (on Linux/macOS/64-bit Python) or Docker `semgrep/semgrep`.
- **Gitleaks**: Install binary from Gitleaks releases or use Docker `zricethezav/gitleaks`.
- **OSV-Scanner**: Install `osv-scanner` binary from Google OSV-Scanner releases or use Docker `ghcr.io/google/osv-scanner`.
