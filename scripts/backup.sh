#!/usr/bin/env bash
# ==============================================================================
# NEXUS SENTINEL - command-line database backup (same format as the UI).
#   ./scripts/backup.sh ["note"]
# Cron example (daily 02:30):
#   30 2 * * * /path/to/Nexus-Sentinel-Part2-sna-project/scripts/backup.sh "nightly" >> /path/to/logs/backup.log 2>&1
# ==============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
NOTE="${1:-cli backup}" .venv/bin/python - <<'PY'
import os
from app.services.backup import create_backup, verify_backup
meta = create_backup("cli", kind="scheduled", note=os.environ["NOTE"])
res = verify_backup(meta["filename"])
print(f"{meta['filename']}  {meta['size_bytes']} bytes  sha256={meta['sha256'][:16]}…  verified={res['ok']}")
PY
