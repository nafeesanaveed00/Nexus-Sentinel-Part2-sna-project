#!/usr/bin/env bash
# NEXUS SENTINEL - show process and health status
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/.run"
for svc in backend frontend; do
  if [[ -f "$RUN/$svc.pid" ]] && kill -0 "$(cat "$RUN/$svc.pid")" 2>/dev/null; then
    echo "$svc: running (pid $(cat "$RUN/$svc.pid"))"
  else
    echo "$svc: stopped"
  fi
done
printf "API health: "
curl -fsS http://127.0.0.1:8000/api/health 2>/dev/null || echo "unreachable"
echo
if [[ -f "$RUN/frontend.port" ]]; then
  p="$(cat "$RUN/frontend.port")"
  printf "UI (:%s): " "$p"
  curl -fsS -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:$p/" 2>/dev/null || echo "unreachable"
fi
