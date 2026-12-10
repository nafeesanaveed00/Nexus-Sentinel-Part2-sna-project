#!/usr/bin/env bash
# NEXUS SENTINEL - stop the processes started by scripts/start.sh
set -uo pipefail
RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.run"
for svc in frontend backend; do
  f="$RUN/$svc.pid"
  if [[ -f "$f" ]] && kill -0 "$(cat "$f")" 2>/dev/null; then
    pid="$(cat "$f")"
    pkill -TERM -P "$pid" 2>/dev/null
    kill -TERM "$pid" 2>/dev/null
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null
    echo "Stopped $svc (pid $pid)."
  else
    echo "$svc not running."
  fi
  rm -f "$f"
done
rm -f "$RUN/frontend.port"
