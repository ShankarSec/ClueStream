#!/usr/bin/env bash
# CLUESTREAM — Live-mode installation script.
#
# Usage:  bash setup_live.sh [--fresh]
#
# Installs CLUESTREAM for live operation. The current live API uses the
# standard library and CLUESTREAM's built-in TOTP implementation; no extra
# third-party live-only dependencies are required.
#
# Live mode enables the authenticated REST API, batch event analysis,
# persistent SQLite storage, local user/RBAC/MFA controls, and dashboard.
# The HTTP collector, syslog listener and file watcher can be enabled in
# config_live.yaml / config_collect.yaml; see COLLECTION.md.
#
# Run with:  bash setup_live.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

FRESH=0
for arg in "$@"; do
  case "$arg" in
    --fresh) FRESH=1 ;;
    -h|--help) echo "Usage: bash setup_live.sh [--fresh]"; exit 0 ;;
    *) echo "setup_live.sh: unknown option: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    [ OK ] %s\n' "$*"; }
warn() { printf '    [WARN] %s\n' "$*" >&2; }
die()  { printf '\nsetup_live.sh: ERROR: %s\n' "$*" >&2; exit 1; }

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

step "4/6  Install CLUESTREAM"
# Install the same declared runtime dependencies used by the offline package.
$VPIP install "${PIP_OPTS[@]}" -e "." >/dev/null \
  || die "Dependency installation failed"

step "5/6  Verify live-mode install"
$VPY -c '
import cluestream
from cluestream.mode import OperationMode, detect_mode, is_live
m = detect_mode(None)
assert m == OperationMode.OFFLINE, f"Default mode should be offline, got {m}"
assert is_live(m) is False
print("    [ OK ] Default mode is offline (live is opt-in)")

# Verify the live API and dashboard modules are importable
from cluestream.api.server import start_api_server
from cluestream.web.server import SessionStore
print("    [ OK ] Live API and dashboard modules available")
' || die "Live mode verification failed"

step "6/6  Verify CLI"
"$VENV/bin/cluestream" version >/dev/null || die "cluestream version failed"
"$VENV/bin/cluestream" --help 2>&1 | grep -q "live" || die "CLI missing 'live' subcommand"
ok "CLI operational with live subcommand"

cat <<EOF

====================================================================
  CLUESTREAM LIVE INSTALLATION COMPLETE
====================================================================
  Environment : $VENV
  Python      : $($VPY --version 2>&1)
  CLI         : $VENV/bin/cluestream
  Mode        : OFFLINE by default; LIVE available via --mode live

  To start live mode:
    $VENV/bin/cluestream live --host 127.0.0.1 --port 8080

  To start offline mode (default):
    $VENV/bin/cluestream analyze <target>
    $VENV/bin/cluestream web

  Uninstall anytime:
    $VENV/bin/pip uninstall cluestream
====================================================================
EOF