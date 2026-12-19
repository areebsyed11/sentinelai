# SentinelAI launcher (Windows PowerShell)
#
#   .\start_sentinelai.ps1          API on :8000 + live-reloading dashboard on :5173 (two windows)
#   .\start_sentinelai.ps1 -Prod    build the dashboard once and serve everything from :8000
#
# First run creates backend\.venv, installs dependencies and copies .env.example to .env.
param([switch]$Prod)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

if (-not (Test-Path "$Backend\.env")) {
    Copy-Item "$Backend\.env.example" "$Backend\.env"
    Write-Host "Created backend\.env. Add a model provider key there (GROQ_API_KEY or GEMINI_API_KEY) or on the Models & settings page." -ForegroundColor Yellow
}

$Python = "$Backend\.venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    Write-Host "Creating Python virtual environment (first run)..." -ForegroundColor Cyan
    python -m venv "$Backend\.venv"
    & $Python -m pip install --upgrade pip
    & $Python -m pip install -r "$Backend\requirements.txt"
}

if (-not (Test-Path "$Frontend\node_modules")) {
    Write-Host "Installing dashboard dependencies (first run)..." -ForegroundColor Cyan
    Push-Location $Frontend; npm install; Pop-Location
}

if ($Prod) {
    Write-Host "Building the dashboard..." -ForegroundColor Cyan
    Push-Location $Frontend; npm run build; Pop-Location
    Write-Host "SentinelAI on http://127.0.0.1:8000  (API docs at /docs). Ctrl+C to stop." -ForegroundColor Green
    Push-Location $Backend
    try { & $Python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 } finally { Pop-Location }
    exit
}

Write-Host "Starting the API on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Backend'; & '$Python' -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Write-Host "Starting the dashboard on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Frontend'; npm run dev"
Write-Host "SentinelAI is starting. Open http://localhost:5173" -ForegroundColor Green
