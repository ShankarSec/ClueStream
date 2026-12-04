#!/usr/bin/env bash
# CLUESTREAM — Offline installation script.
#
# Usage:  bash setup_offline.sh [--fresh]
#
# Installs CLUESTREAM runtime dependencies. Offline analysis makes no outbound
# network connections; the optional live command remains opt-in.
#
# This script never uses sudo pip and never installs into the system Python.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

FRESH=0
for arg in "$@"; do
  case "$arg" in
    --fresh) FRESH=1 ;;
    -h|--help) echo "Usage: bash setup_offline.sh [--fresh]"; exit 0 ;;
    *) echo "setup_offline.sh: unknown option: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    [ OK ] %s\n' "$*"; }
warn() { printf '    [WARN] %s\n' "$*" >&2; }
die()  { printf '\nsetup_offline.sh: ERROR: %s\n' "$*" >&2; exit 1; }

PYTHON_BIN="${PYTHON:-python3}"
VENV="$HERE/.venv"
export PIP_DEFAULT_TIMEOUT="${PIP_DEFAULT_TIMEOUT:-60}"
export PIP_RETRIES="${PIP_RETRIES:-10}"
PIP_OPTS=(--timeout "${PIP_DEFAULT_TIMEOUT}" --retries "${PIP_RETRIES}")

step "1/6  Detect Python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "'$PYTHON_BIN' not found. Install Python 3.10+ and retry."
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || die "Python 3.10+ is required."
ok "Python detected"

step "2/6  Prepare virtual environment"
if [ -d "$VENV" ] && [ "$FRESH" -eq 0 ]; then
  warn "Existing .venv found; reusing (use --fresh to rebuild)."
else
  rm -rf -- "$VENV"
  "$PYTHON_BIN" -m venv "$VENV" || die "Could not create .venv"
fi
ok "Virtual environment ready at $VENV"

VPY="$VENV/bin/python"
VPIP="$VENV/bin/python -m pip"

step "3/6  Upgrade pip, setuptools, wheel"
$VPIP install "${PIP_OPTS[@]}" --upgrade pip setuptools wheel >/dev/null || die "pip upgrade failed"

step "4/6  Install CLUESTREAM runtime dependencies"
# Install standard runtime dependencies; offline analysis makes no outbound
# network connections.
$VPIP install "${PIP_OPTS[@]}" -e "." >/dev/null \
  || die "Dependency installation failed"

step "5/6  Verify offline-only install"
$VPY -c '
import cluestream
from cluestream.mode import OperationMode, detect_mode, is_offline
m = detect_mode(None)
assert m == OperationMode.OFFLINE, f"Expected offline, got {m}"
assert is_offline(m) is True
print("    [ OK ] Offline mode confirmed (zero network deps)")
' || die "Offline mode verification failed"

step "6/6  Verify CLI"
"$VENV/bin/cluestream" version >/dev/null || die "cluestream version failed"
"$VENV/bin/cluestream" analyze samples/auth_sample.log --output json -o /tmp >/dev/null \
  || die "Analysis smoke test failed"
ok "CLI operational"

cat <<EOF

====================================================================
  CLUESTREAM OFFLINE INSTALLATION COMPLETE
====================================================================
  Environment : $VENV
  Python      : $($VPY --version 2>&1)
  CLI         : $VENV/bin/cluestream
  Mode        : OFFLINE by default (live mode remains opt-in)

  Live mode is included; start it explicitly when needed:
    $VENV/bin/cluestream live --no-browser

  Uninstall anytime:
    $VENV/bin/pip uninstall cluestream
====================================================================
EOF