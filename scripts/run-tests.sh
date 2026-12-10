#!/usr/bin/env bash
# NEXUS SENTINEL - run all automated checks (backend pytest + frontend type-check/build)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.local/opt/node/bin:$PATH"
echo "==> Backend tests"
(cd "$ROOT/backend" && .venv/bin/python -m pytest -q -p no:warnings)
echo "==> Frontend type-check and production build"
(cd "$ROOT/frontend" && npx tsc -b && npx vite build --logLevel warn)
if [[ "${1:-}" == "--e2e" ]]; then
  echo "==> Browser end-to-end tests"
  (cd "$ROOT/frontend" && npx playwright test)
fi
echo "All checks passed."
