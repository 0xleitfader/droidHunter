#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PATH="${VENV_PATH:-$ROOT_DIR/.venv}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
API_HOST="${API_HOST:-127.0.0.1}"
UI_HOST="${UI_HOST:-127.0.0.1}"
API_PORT="${API_PORT:-8000}"
UI_PORT="${UI_PORT:-3000}"

cd "$ROOT_DIR"

if [ ! -d "$VENV_PATH" ]; then
  "$PYTHON_BIN" -m venv "$VENV_PATH"
fi

source "$VENV_PATH/bin/activate"
pip install -r "$ROOT_DIR/backend/requirements.txt"

if [ ! -d "$ROOT_DIR/web/node_modules" ]; then
  (cd "$ROOT_DIR/web" && npm ci)
fi

uvicorn backend.api:app --host "$API_HOST" --port "$API_PORT" &
API_PID=$!

cleanup() {
  if kill -0 "$API_PID" >/dev/null 2>&1; then
    kill "$API_PID"
  fi
}
trap cleanup EXIT

echo "API running on http://$API_HOST:$API_PORT"
echo "Web UI running on http://$UI_HOST:$UI_PORT"

(cd "$ROOT_DIR/web" && UI_HOST="$UI_HOST" PORT="$UI_PORT" npm start)
