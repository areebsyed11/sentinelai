#!/usr/bin/env bash
# SentinelAI launcher (Linux / macOS)
#
#   ./start_sentinelai.sh          API on :8000 + live-reloading dashboard on :5173
#   ./start_sentinelai.sh --prod   build the dashboard once and serve everything from :8000
#
# First run creates backend/.venv, installs dependencies and copies .env.example to .env.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$ROOT/backend"
FRONTEND="$ROOT/frontend"

if [ ! -f "$BACKEND/.env" ]; then
  cp "$BACKEND/.env.example" "$BACKEND/.env"
  echo "Created backend/.env. Add a model provider key there (GROQ_API_KEY or GEMINI_API_KEY) or on the Models & settings page."
fi

PYTHON="$BACKEND/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
  echo "Creating Python virtual environment (first run)..."
  python3 -m venv "$BACKEND/.venv"
  "$PYTHON" -m pip install --upgrade pip
  "$PYTHON" -m pip install -r "$BACKEND/requirements.txt"
fi

if [ ! -d "$FRONTEND/node_modules" ]; then
  echo "Installing dashboard dependencies (first run)..."
  (cd "$FRONTEND" && npm install)
fi

if [ "${1:-}" = "--prod" ]; then
  (cd "$FRONTEND" && npm run build)
  echo "SentinelAI on http://127.0.0.1:8000  (API docs at /docs). Ctrl+C to stop."
  cd "$BACKEND" && exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
fi

echo "Starting the API on http://127.0.0.1:8000 ..."
(cd "$BACKEND" && "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 8000) &
BACKEND_PID=$!
trap 'kill $BACKEND_PID 2>/dev/null || true' EXIT

echo "Starting the dashboard on http://localhost:5173 ..."
cd "$FRONTEND" && npm run dev
