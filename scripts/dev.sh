#!/usr/bin/env bash
# Local dev launcher: create venv if needed, install editable, serve.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -d .venv ]; then
  echo "[*] Creating virtual environment…"
  if command -v uv >/dev/null 2>&1; then
    uv venv .venv
  else
    python3 -m venv .venv
  fi
fi
# shellcheck disable=SC1091
source .venv/bin/activate

if ! python -c "import fastapi, uvicorn, cryptography" >/dev/null 2>&1; then
  echo "[*] Installing dependencies…"
  if command -v uv >/dev/null 2>&1; then
    uv pip install -e .
  else
    pip install -e .
  fi
fi

echo "[*] Starting Volk on http://${VOLK_BIND:-127.0.0.1}:${VOLK_PORT:-8765} (read-only)"
exec volk serve
