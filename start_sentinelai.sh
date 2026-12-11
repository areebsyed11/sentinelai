#!/usr/bin/env bash
# SentinelAI one-command launcher (Linux / macOS)
# Starts the FastAPI backend on http://127.0.0.1:8000 and the React dashboard on http://localhost:5173
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"

if [ ! -f "$ROOT/backend/.env" ]; then
  cp "$ROOT/backend/.env.example" "$ROOT/backend/.env"
  echo "Created backend/.env from .env.example. Add your LLM API key there or in the dashboard's Settings page."
fi

echo "Starting SentinelAI backend on http://127.0.0.1:8000 ..."
PYTHON=python3
[ -x "$ROOT/backend/.venv/bin/python" ] && PYTHON="$ROOT/backend/.venv/bin/python"
(cd "$ROOT/backend" && "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 8000) &
BACKEND_PID=$!
trap 'kill $BACKEND_PID 2>/dev/null' EXIT

cd "$ROOT/frontend"
[ -d node_modules ] || npm install
echo "Starting SentinelAI dashboard on http://localhost:5173 ..."
npm run dev
