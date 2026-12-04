#!/usr/bin/env bash
# CLUESTREAM — Command 1 of 2: prepare the local development environment.
#
# Usage:  bash setup.sh [--fresh]
#
#   --fresh   Delete and recreate .venv (asks for confirmation first).
#
# The script NEVER deletes an existing .venv unless you pass --fresh and then
# explicitly confirm. By default an existing environment is reused and upgraded.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

FRESH=0
for arg in "$@"; do
  case "$arg" in
    --fresh) FRESH=1 ;;
    -h|--help) echo "Usage: bash setup.sh [--fresh]"; exit 0 ;;
    *) echo "setup.sh: unknown option: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    [ OK ] %s\n' "$*"; }
warn() { printf '    [WARN] %s\n' "$*" >&2; }
die()  { printf '\nsetup.sh: ERROR: %s\n' "$*" >&2; exit 1; }

PYTHON_BIN="${PYTHON:-python3}"
VENV="$HERE/.venv"
# Be tolerant of slow package mirrors (environment overrides still win).
export PIP_DEFAULT_TIMEOUT="${PIP_DEFAULT_TIMEOUT:-60}"
export PIP_RETRIES="${PIP_RETRIES:-10}"
PIP_OPTS=(--timeout "${PIP_DEFAULT_TIMEOUT}" --retries "${PIP_RETRIES}")

step "1/9  Detect Python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "'$PYTHON_BIN' not found. Install Python 3.10+ and retry (or set PYTHON=/path/to/python3)."
PY_VER="$("$PYTHON_BIN" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || die "Python 3.10+ is required (found $PY_VER)."
ok "Python $PY_VER ($PYTHON_BIN)"

step "2/9  Check required system utilities"
for tool in python3; do
  command -v "$tool" >/dev/null 2>&1 || die "Required utility not found: $tool"
done
"$PYTHON_BIN" -c 'import venv, ensurepip, ssl' 2>/dev/null \
  || die "Python venv/ensurepip/ssl modules are missing. On Debian/Kali install: sudo apt install python3-venv python3-pip"
ok "python3, venv, ensurepip, ssl available"

step "3/9  Prepare local virtual environment (.venv)"
if [ -d "$VENV" ]; then
  if [ "$FRESH" -eq 1 ]; then
    warn "You requested --fresh: this will DELETE the existing environment at:"
    warn "  $VENV"
    printf '    Type YES to confirm deletion, anything else to abort: '
    read -r REPLY
    [ "$REPLY" = "YES" ] || die "Aborted by user; existing .venv was NOT touched."
    warn "Deleting .venv as explicitly confirmed..."
    rm -rf -- "$VENV"
    "$PYTHON_BIN" -m venv "$VENV" || die "Could not create .venv"
    ok "Created fresh .venv"
  else
    warn "An existing .venv was found. It will be REUSED and upgraded (nothing is deleted)."
    warn "(To rebuild from scratch, run: bash setup.sh --fresh)"
    [ -x "$VENV/bin/python" ] || die "Existing .venv looks broken (no $VENV/bin/python). Run: bash setup.sh --fresh"
    ok "Reusing existing .venv"
  fi
else
  "$PYTHON_BIN" -m venv "$VENV" || die "Could not create .venv. On Debian/Kali install: sudo apt install python3-venv"
  ok "Created .venv"
fi

VPY="$VENV/bin/python"
VPIP="$VENV/bin/python -m pip"

step "4/9  Upgrade pip, setuptools and wheel inside .venv"
$VPIP install "${PIP_OPTS[@]}" --upgrade pip setuptools wheel >/dev/null || die "pip upgrade failed"
ok "$($VPY -m pip --version | cut -d' ' -f1-2)"

step "5/9  Install runtime, development and test dependencies"
# Extras are declared in pyproject.toml:
#   dev    -> pytest, pyflakes (developer tooling)
#   test   -> pytest and pypdf
$VPIP install "${PIP_OPTS[@]}" -e ".[dev,test]" >/dev/null \
  || die "Dependency installation failed (check internet access / package index)."
ok "Editable install with dev + test groups (CLI-only)"

step "6/9  Run pip check"
CHECK_OUT="$($VPIP check 2>&1)" || die "pip check failed: $CHECK_OUT"
ok "All installed distributions have satisfied dependencies"

step "7/9  Verify imports"
$VPY - <<'PY' || die "A required import failed"
import importlib
mods = ["yaml", "fpdf", "fontTools", "docx", "pytest", "pypdf", "cluestream"]
for m in mods:
    importlib.import_module(m)
    print("    [ OK ] import", m)
PY

step "8/9  Verify CLI"
"$VENV/bin/cluestream" version >/dev/null || die "cluestream version failed"
"$VENV/bin/cluestream" --help >/dev/null || die "cluestream --help failed"
ok "cluestream version / --help"

step "9/9  Smoke test"
SMOKE="$(mktemp -d)"
trap 'rm -rf -- "$SMOKE"' EXIT
"$VENV/bin/cluestream" analyze samples/auth_sample.log --output json -o "$SMOKE" >/dev/null \
  || die "Analysis smoke test failed"
[ -n "$(find "$SMOKE" -type f -print -quit)" ] || die "Analysis produced no report"
ok "Analysis produced a report"

cat <<EOF

============================================================
 CLUESTREAM development environment is READY
============================================================
  Environment : $VENV
  Python      : $PY_VER
  CLI         : $VENV/bin/cluestream

  You do NOT need to activate the environment manually.
  Next step:  bash install-global.sh
============================================================
EOF
