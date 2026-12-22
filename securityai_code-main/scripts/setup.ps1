$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Host "=== SecureCode-AI Windows Setup ===" -ForegroundColor Cyan

# 1. Verify Python, Node.js, npm, Docker
foreach ($cmd in @("python", "node", "npm")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Write-Error "Required tool '$cmd' was not found in PATH."
    }
}

Write-Host ("Python: " + (python --version))
Write-Host ("Node.js: " + (node --version))
Write-Host ("npm: " + (npm --version))

if (Get-Command docker -ErrorAction SilentlyContinue) {
    Write-Host ("Docker: " + (docker --version))
} else {
    Write-Warning "Docker not found. Local mode will be used; install Docker Desktop for containerized PostgreSQL/scanners."
}

# 2. Preserve or create backend virtual environment
$VenvPath = Join-Path $RootDir "backend\venv"
if (-not (Test-Path $VenvPath)) {
    Write-Host "Creating Python virtual environment at backend\venv..." -ForegroundColor Yellow
    python -m venv $VenvPath
} else {
    Write-Host "Preserving existing virtual environment at backend\venv." -ForegroundColor Green
}

$VenvPython = Join-Path $VenvPath "Scripts\python.exe"

# 3. Install backend dependencies safely (handling 32-bit Windows Python wheel constraints)
Write-Host "Installing backend dependencies..." -ForegroundColor Yellow
$ArchCheck = & $VenvPython -c "import struct; print(struct.calcsize('P') * 8)"
if ($ArchCheck.Trim() -eq "32") {
    Write-Host "Detected 32-bit Windows Python; installing SQLAlchemy/Alembic without greenlet C-build." -ForegroundColor Yellow
    & $VenvPython -m pip install --no-deps sqlalchemy==2.0.36 alembic
    & $VenvPython -m pip install fastapi "uvicorn[standard]" Mako pg8000 pydantic pydantic-settings email-validator PyJWT argon2-cffi python-multipart python-dotenv reportlab openai bandit pytest httpx requests
} else {
    & $VenvPython -m pip install -r (Join-Path $RootDir "backend\requirements.txt")
}

# 4. Install frontend dependencies
Write-Host "Installing frontend dependencies..." -ForegroundColor Yellow
Push-Location (Join-Path $RootDir "frontend")
npm install
Pop-Location

# 5. Verify .env configuration
$EnvFile = Join-Path $RootDir ".env"
$EnvExample = Join-Path $RootDir ".env.example"
if (-not (Test-Path $EnvFile)) {
    Copy-Item $EnvExample $EnvFile
    Write-Host "Created .env from .env.example. Update DATABASE_URL and JWT_SECRET_KEY before production use." -ForegroundColor Yellow
} else {
    Write-Host ".env file already exists." -ForegroundColor Green
}

Write-Host ""
Write-Host "PostgreSQL Configuration:" -ForegroundColor Cyan
Write-Host "  1. Ensure PostgreSQL is running (either locally on port 5432 or via 'docker compose up -d postgres')."
Write-Host "  2. Update DATABASE_URL in .env if using custom credentials."
Write-Host "  3. Run migrations: cd backend; .\venv\Scripts\python.exe -m alembic upgrade head"
Write-Host "Setup complete!" -ForegroundColor Green
