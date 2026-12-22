$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RootDir "backend\venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Error "Backend virtual environment missing. Run scripts\setup.ps1 first."
}

Set-Location $RootDir
Write-Host "Running SecureCode-AI automated test suite..." -ForegroundColor Cyan
& $VenvPython -m pytest backend\app\tests tests\integration -v
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Verifying frontend TypeScript + Vite build..." -ForegroundColor Cyan
Push-Location (Join-Path $RootDir "frontend")
npm run build
$BuildExit = $LASTEXITCODE
Pop-Location
exit $BuildExit
