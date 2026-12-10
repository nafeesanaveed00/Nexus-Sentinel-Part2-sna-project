#!/usr/bin/env bash
# ==============================================================================
# NEXUS SENTINEL - start backend (FastAPI :8000, loopback only) and frontend.
#
#   ./scripts/start.sh         # production: built UI served by `vite preview` on :4173
#   ./scripts/start.sh --dev   # development: hot reload, UI on :5173
#
# The UI listens on all interfaces so the Windows host can open http://<vm-ip>:<port>;
# the API stays on 127.0.0.1 and is reached only through the UI proxy.
# ==============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.local/bin:$HOME/.local/opt/node/bin:$PATH"
MODE="prod"
[[ "${1:-}" == "--dev" ]] && MODE="dev"
RUN="$ROOT/.run"
LOGS="$ROOT/logs"
mkdir -p "$RUN" "$LOGS"

running() { [[ -f "$RUN/$1.pid" ]] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }

[[ -x "$ROOT/backend/.venv/bin/python" ]] || { echo "Backend not installed. Run ./scripts/install-ubuntu.sh first."; exit 1; }

if running backend; then
  echo "Backend already running (pid $(cat "$RUN/backend.pid"))."
else
  echo "Starting backend (FastAPI on 127.0.0.1:8000)…"
  cd "$ROOT/backend"
  RELOAD=""
  [[ $MODE == dev ]] && RELOAD="--reload"
  nohup .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 $RELOAD \
    >"$LOGS/backend.log" 2>&1 &
  echo $! >"$RUN/backend.pid"
fi

for _ in $(seq 1 40); do
  curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS http://127.0.0.1:8000/api/health >/dev/null || { echo "Backend failed to start - see logs/backend.log"; tail -20 "$LOGS/backend.log"; exit 1; }

if running frontend; then
  echo "Frontend already running (pid $(cat "$RUN/frontend.pid"))."
else
  cd "$ROOT/frontend"
  if [[ $MODE == dev ]]; then
    PORT=5173
    nohup npx vite --port $PORT >"$LOGS/frontend.log" 2>&1 &
  else
    PORT=4173
    [[ -f dist/index.html ]] || npm run build --silent
    nohup npx vite preview --port $PORT --strictPort >"$LOGS/frontend.log" 2>&1 &
  fi
  echo $! >"$RUN/frontend.pid"
  echo "$PORT" >"$RUN/frontend.port"
fi

PORT="$(cat "$RUN/frontend.port")"
for _ in $(seq 1 40); do
  curl -fsS "http://127.0.0.1:$PORT/" >/dev/null 2>&1 && break
  sleep 0.5
done

IP="$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')"
cat <<EOF

  NEXUS SENTINEL is running ($MODE)
    Local:   http://localhost:$PORT
    Network: http://${IP:-<vm-ip>}:$PORT   (open from the Windows host)
    API:     http://127.0.0.1:8000/docs   (local only)
    Logs:    $LOGS/
EOF
