#!/usr/bin/env bash
# CLUESTREAM — Command 2 of 2: install the global `cluestream` command with pipx.
#
# Usage:  bash install-global.sh
#
# This script never uses sudo pip and never installs into the system Python.
# It installs CLUESTREAM into an isolated pipx environment for the current user.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE"
# Be tolerant of slow package mirrors during pipx's isolated install.
export PIP_DEFAULT_TIMEOUT="${PIP_DEFAULT_TIMEOUT:-60}"
export PIP_RETRIES="${PIP_RETRIES:-10}"

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    [ OK ] %s\n' "$*"; }
warn() { printf '    [WARN] %s\n' "$*" >&2; }
die()  { printf '\ninstall-global.sh: ERROR: %s\n' "$*" >&2; exit 1; }

step "1/7  Detect pipx"
PIPX=""
if command -v pipx >/dev/null 2>&1; then
  PIPX="$(command -v pipx)"
elif python3 -m pipx --version >/dev/null 2>&1; then
  PIPX="python3 -m pipx"
fi
if [ -n "$PIPX" ]; then
  ok "pipx found ($PIPX)"
else
  step "1b/7  Bootstrap pipx safely (no sudo pip)"
  if command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
    warn "pipx is not installed. Installing the distro package with sudo apt-get..."
    sudo apt-get update -qq && sudo apt-get install -y -qq pipx || warn "apt install failed; trying user-level bootstrap"
  fi
  if ! command -v pipx >/dev/null 2>&1 && ! python3 -m pipx --version >/dev/null 2>&1; then
    warn "Falling back to a temporary venv to install pipx for this user..."
    TMPBOOT="$(mktemp -d)"
    python3 -m venv "$TMPBOOT/venv" || die "Cannot create bootstrap venv (install python3-venv)"
    "$TMPBOOT/venv/bin/pip" install --quiet --upgrade pip >/dev/null || die "bootstrap pip upgrade failed"
    "$TMPBOOT/venv/bin/pip" install --quiet pipx >/dev/null || die "bootstrap pipx install failed"
    PIPX="$TMPBOOT/venv/bin/pipx"
    ok "pipx bootstrapped in a temporary venv"
  else
    if command -v pipx >/dev/null 2>&1; then PIPX="$(command -v pipx)"; else PIPX="python3 -m pipx"; fi
    ok "pipx installed"
  fi
fi

step "2/7  Ensure ~/.local/bin is on PATH"
$PIPX ensurepath --force >/dev/null 2>&1 || warn "pipx ensurepath could not update your shell profile; see report."
PIPX_BIN_DIR="$HOME/.local/bin"
if $PIPX environment --value PIPX_BIN_DIR >/dev/null 2>&1; then
  PIPX_BIN_DIR="$($PIPX environment --value PIPX_BIN_DIR)"
fi
export PATH="$PIPX_BIN_DIR:$PATH"
ok "Using pipx binary directory: $PIPX_BIN_DIR"

step "3/7  Install / reinstall CLUESTREAM from this directory"
[ -f "$SRC/pyproject.toml" ] || die "pyproject.toml not found in $SRC — run the script from the extracted ZIP."
$PIPX install "$SRC" --force >/dev/null || die "pipx install failed"
ok "Isolated pipx installation complete"

step "4/7  Verify the installed executable"
BIN="$PIPX_BIN_DIR/cluestream"
[ -x "$BIN" ] || die "Expected executable not found: $BIN"
"$BIN" version >/dev/null || die "Installed cluestream version failed"
"$BIN" --help >/dev/null || die "Installed cluestream --help failed"
ok "$BIN version / --help"

step "5/7  Verify isolation from the development .venv"
VENV_PYTHON="$SRC/.venv/bin/python"
if [ -x "$VENV_PYTHON" ]; then
  "$VENV_PYTHON" -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)' || true
fi
# Confirm the pipx entry point does not point into the local .venv.
if readlink -f "$BIN" | grep -q "$SRC/.venv"; then
  die "Installed command still points at the local .venv (not isolated)"
fi
ok "Global command is independent of $SRC/.venv"

step "6/7  Verify from multiple working directories"
( cd "$HOME" && "$BIN" version >/dev/null ) || die "Failed from \$HOME"
ok "cd ~ && cluestream version"
( cd /tmp && "$BIN" --help >/dev/null ) || die "Failed from /tmp"
ok "cd /tmp && cluestream --help"
if [ -d "$HOME/Documents" ]; then
  ( cd "$HOME/Documents" && "$BIN" version >/dev/null ) || die "Failed from ~/Documents"
  ok "cd ~/Documents && cluestream version"
else
  warn "~/Documents does not exist; that check was skipped"
fi

step "7/7  Application smoke test from outside the project"
SMOKE="$(mktemp -d)"
trap 'rm -rf -- "$SMOKE"' EXIT
( cd /tmp && "$BIN" analyze "$SRC/samples/auth_sample.log" --output json -o "$SMOKE" >/dev/null ) \
  || die "Global CLI smoke analysis failed"
[ -n "$(find "$SMOKE" -type f -print -quit)" ] || die "Global CLI produced no report"
ok "Global CLI analyzed a sample from /tmp"

cat <<EOF

============================================================
 CLUESTREAM is installed GLOBALLY
============================================================
  Command : $BIN
  Try     : cluestream version
            cluestream --help
  If 'cluestream' is not found in a NEW terminal, run:
      $PIPX ensurepath
  and reopen the terminal (or: export PATH="$PIPX_BIN_DIR:\$PATH").

  Uninstall anytime with:  pipx uninstall cluestream
============================================================
EOF
