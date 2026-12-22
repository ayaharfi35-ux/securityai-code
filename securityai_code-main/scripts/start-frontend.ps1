$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$FrontendDir = Join-Path $RootDir "frontend"

Set-Location $FrontendDir
Write-Host "Starting SecureCode-AI Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
npm run dev
