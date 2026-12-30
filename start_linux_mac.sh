#!/usr/bin/env bash
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 not found. Please install Python 3.9+."
  exit 1
fi
URL="http://127.0.0.1:8795"
(sleep 1.2 && (command -v xdg-open >/dev/null 2>&1 && xdg-open "$URL" >/dev/null 2>&1 || (command -v open >/dev/null 2>&1 && open "$URL" >/dev/null 2>&1))) &
python3 soc_server.py
