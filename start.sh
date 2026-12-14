#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "[Error] Node.js 20+ is required. Install from https://nodejs.org"
  exit 1
fi

echo "Starting ClearAudit at http://127.0.0.1:4180 ..."
if command -v open >/dev/null 2>&1; then
  (sleep 1 && open "http://127.0.0.1:4180") &
elif command -v xdg-open >/dev/null 2>&1; then
  (sleep 1 && xdg-open "http://127.0.0.1:4180") &
fi

node server.mjs
