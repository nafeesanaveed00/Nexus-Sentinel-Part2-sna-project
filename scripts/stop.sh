#!/usr/bin/env bash
# NEXUS SENTINEL - stop the processes started by scripts/start.sh
set -uo pipefail
RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.run"
# Kill a process and all of its descendants (npx -> sh -> node would otherwise survive).
kill_tree() {
  local pid=$1 child
  for child in $(pgrep -P "$pid" 2>/dev/null); do kill_tree "$child"; done
  kill -TERM "$pid" 2>/dev/null
}
for svc in frontend backend; do
  f="$RUN/$svc.pid"
  if [[ -f "$f" ]] && kill -0 "$(cat "$f")" 2>/dev/null; then
    pid="$(cat "$f")"
    kill_tree "$pid"
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null
    echo "Stopped $svc (pid $pid)."
  else
    echo "$svc not running."
  fi
  rm -f "$f"
done
rm -f "$RUN/frontend.port"
# Free the SENTINEL ports from any leftover server of ours (e.g. an orphan from an older run).
for port in 4173 5173 8000; do
  for pid in $(ss -tlnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    [[ "$(stat -c %U /proc/$pid 2>/dev/null)" == "$USER" ]] || continue
    grep -qaE "vite|uvicorn" /proc/$pid/cmdline 2>/dev/null || continue
    kill -TERM "$pid" 2>/dev/null && echo "Stopped leftover server on :$port (pid $pid)."
  done
done
sleep 1
