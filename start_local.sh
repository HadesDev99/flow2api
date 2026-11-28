#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p data tmp
if [ ! -f config/setting.toml ]; then
  cp config/setting_example.toml config/setting.toml
fi

if [ ! -d .venv ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv --python 3.11 .venv
    uv pip install --python .venv/bin/python -r requirements.txt
  elif command -v python3.11 >/dev/null 2>&1; then
    python3.11 -m venv .venv
    .venv/bin/pip install -r requirements.txt
  elif command -v python3.12 >/dev/null 2>&1; then
    python3.12 -m venv .venv
    .venv/bin/pip install -r requirements.txt
  else
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
  fi
fi

export PORT="${PORT:-38000}"
exec .venv/bin/python main.py
