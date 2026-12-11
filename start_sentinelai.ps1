# SentinelAI One-Command Launcher (Windows PowerShell)
# Starts FastAPI backend on http://127.0.0.1:8000 and React SOC Dashboard on http://localhost:5173

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not (Test-Path "$Root\backend\.env")) {
    Copy-Item "$Root\backend\.env.example" "$Root\backend\.env"
    Write-Host "Created backend\.env from .env.example. Add your LLM API key there or in the dashboard Settings page." -ForegroundColor Yellow
}
# Prefer the project virtualenv (backend\.venv) so the backend runs with its installed dependencies
$Python = "python"
if (Test-Path "$Root\backend\.venv\Scripts\python.exe") { $Python = "$Root\backend\.venv\Scripts\python.exe" }

Write-Host "Starting SentinelAI Backend (FastAPI) on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Root\backend'; & '$Python' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

Start-Sleep -Seconds 2
Write-Host "Starting SentinelAI SOC Dashboard (React + Vite) on http://localhost:5173 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Root\frontend'; if (-not (Test-Path node_modules)) { npm install }; npm run dev"

Write-Host "SentinelAI launched! Open http://localhost:5173 in your browser." -ForegroundColor Yellow
