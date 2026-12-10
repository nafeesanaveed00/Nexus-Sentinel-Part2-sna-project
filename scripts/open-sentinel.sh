#!/usr/bin/env bash
# One-click launcher: starts NEXUS SENTINEL if it is not running, then opens it in the browser.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
URL="http://localhost:4173"
if ! curl -s -o /dev/null --max-time 2 "$URL" || ! curl -s -o /dev/null --max-time 2 http://127.0.0.1:8000/api/health; then
  command -v notify-send >/dev/null && notify-send "NEXUS SENTINEL" "Starting... please wait a few seconds."
  "$ROOT/scripts/stop.sh" >/dev/null 2>&1
  "$ROOT/scripts/start.sh" >"$ROOT/logs/launcher.log" 2>&1
  for _ in $(seq 1 30); do curl -s -o /dev/null --max-time 2 "$URL" && break; sleep 1; done
fi
xdg-open "$URL" >/dev/null 2>&1 &
