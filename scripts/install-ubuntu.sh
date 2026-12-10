#!/usr/bin/env bash
# ==============================================================================
# NEXUS SENTINEL - Ubuntu installer
#
#   ./scripts/install-ubuntu.sh            # use apt (sudo) when available, else user-local tools
#   ./scripts/install-ubuntu.sh --no-sudo  # never call sudo; install uv + Node.js under ~/.local
#
# Installs: Python 3.12 venv + backend deps, Node.js 22 + frontend deps, production build.
# Safe to re-run. Does not touch network settings, Samba or the Part 1 repository.
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NO_SUDO=0
[[ "${1:-}" == "--no-sudo" ]] && NO_SUDO=1
NODE_MAJOR=22
LOCAL_OPT="$HOME/.local/opt"
LOCAL_BIN="$HOME/.local/bin"

c() { printf "\033[1;36m==>\033[0m %s\n" "$*"; }
w() { printf "\033[1;33m[!]\033[0m %s\n" "$*"; }
ok() { printf "\033[1;32m[ok]\033[0m %s\n" "$*"; }

can_sudo() { [[ $NO_SUDO -eq 0 ]] && command -v sudo >/dev/null && sudo -n true 2>/dev/null; }

c "NEXUS SENTINEL installer - project: $ROOT"
. /etc/os-release 2>/dev/null && echo "    OS: ${PRETTY_NAME:-unknown}"
mkdir -p "$LOCAL_BIN" "$LOCAL_OPT"
export PATH="$LOCAL_BIN:$LOCAL_OPT/node/bin:$PATH"

# ---------------------------------------------------------------- system packages
if can_sudo; then
  c "Installing system packages with apt (python3-venv, curl, iputils-ping, xz-utils)"
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip curl iputils-ping xz-utils ca-certificates >/dev/null
else
  w "No passwordless sudo (or --no-sudo): using user-local toolchain under ~/.local"
fi

# ---------------------------------------------------------------- Python
BACKEND="$ROOT/backend"
if [[ ! -x "$BACKEND/.venv/bin/python" ]]; then
  if python3 -c 'import ensurepip, sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    c "Creating Python venv with system python3"
    python3 -m venv "$BACKEND/.venv"
  else
    if ! command -v uv >/dev/null; then
      c "Installing uv (Python manager) into $LOCAL_BIN"
      tmp="$(mktemp -d)"
      T=uv-x86_64-unknown-linux-gnu.tar.gz
      curl -fsSL "https://github.com/astral-sh/uv/releases/latest/download/$T" -o "$tmp/$T"
      curl -fsSL "https://github.com/astral-sh/uv/releases/latest/download/$T.sha256" -o "$tmp/$T.sha256"
      (cd "$tmp" && sha256sum -c "$T.sha256" >/dev/null)
      tar -xzf "$tmp/$T" -C "$tmp"
      cp "$tmp"/uv-x86_64-unknown-linux-gnu/uv "$tmp"/uv-x86_64-unknown-linux-gnu/uvx "$LOCAL_BIN/"
      rm -rf "$tmp"
    fi
    c "Creating Python 3.12 venv with uv"
    uv venv -q --python 3.12 "$BACKEND/.venv"
  fi
fi
c "Installing backend dependencies"
if [[ -x "$BACKEND/.venv/bin/pip" ]]; then
  "$BACKEND/.venv/bin/pip" install -q --upgrade pip
  "$BACKEND/.venv/bin/pip" install -q -r "$BACKEND/requirements.txt"
else
  uv pip install -q --python "$BACKEND/.venv/bin/python" -r "$BACKEND/requirements.txt"
fi
ok "Backend ready ($("$BACKEND/.venv/bin/python" --version))"

# ---------------------------------------------------------------- Node.js
node_ok() { command -v node >/dev/null && [[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ]]; }
if ! node_ok; then
  c "Installing Node.js ${NODE_MAJOR} LTS into $LOCAL_OPT (checksum verified)"
  tmp="$(mktemp -d)"
  base="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
  curl -fsSL "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt"
  F="$(grep -o "node-v[0-9.]*-linux-x64.tar.xz" "$tmp/SHASUMS256.txt" | head -1)"
  curl -fsSL "$base/$F" -o "$tmp/$F"
  (cd "$tmp" && grep " $F\$" SHASUMS256.txt | sha256sum -c - >/dev/null)
  tar -xJf "$tmp/$F" -C "$LOCAL_OPT"
  ln -sfn "$LOCAL_OPT/${F%.tar.xz}" "$LOCAL_OPT/node"
  rm -rf "$tmp"
fi
ok "Node $(node --version)"

c "Installing frontend dependencies and building"
cd "$ROOT/frontend"
if [[ -f package-lock.json ]]; then npm ci --no-audit --no-fund --loglevel=error; else npm install --no-audit --no-fund --loglevel=error; fi
npm run build --silent
ok "Frontend built to frontend/dist"

mkdir -p "$ROOT/logs" "$ROOT/.run"
chmod +x "$ROOT"/scripts/*.sh

cat <<EOF

  NEXUS SENTINEL installed.

    Start (production):  ./scripts/start.sh
    Start (development): ./scripts/start.sh --dev
    Stop:                ./scripts/stop.sh
    Status:              ./scripts/status.sh
    Tests:               ./scripts/run-tests.sh

  Add Node to your PATH for manual use:  export PATH="\$HOME/.local/opt/node/bin:\$PATH"
EOF
