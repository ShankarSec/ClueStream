#!/usr/bin/env bash
# CLUESTREAM Linux installer (idempotent, CLI-only). Run as root: sudo packaging/install.sh [SOURCE]
# SOURCE = a wheel/sdist path or the source directory (default: the repository containing this script).
# Environment overrides (used by CI to test without touching the system):
#   CLUESTREAM_PREFIX=/opt/cluestream  CLUESTREAM_ETC=/etc/cluestream
#   NO_USER=1 (skip useradd)  PYTHON=python3
set -euo pipefail

PREFIX="${CLUESTREAM_PREFIX:-/opt/cluestream}"
ETC="${CLUESTREAM_ETC:-/etc/cluestream}"
PYTHON="${PYTHON:-python3}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="${1:-$(dirname "$HERE")}"

die() { echo "install.sh: $*" >&2; exit 1; }
[ "${CLUESTREAM_PREFIX:-}" ] || [ "$(id -u)" -eq 0 ] || die "run as root (sudo), or set CLUESTREAM_PREFIX/CLUESTREAM_ETC for a test install"
command -v "$PYTHON" >/dev/null || die "$PYTHON not found"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || die "Python 3.10+ required"

if [ -z "${NO_USER:-}" ] && ! id cluestream >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /var/lib/cluestream --shell /usr/sbin/nologin cluestream
  echo "created system user 'cluestream'"
fi

mkdir -p "$PREFIX" "$ETC"
"$PYTHON" -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
"$PREFIX/venv/bin/pip" install --quiet --upgrade "$SOURCE"
"$PREFIX/venv/bin/cluestream" version

[ -f "$ETC/config.yaml" ] || install -m 0644 "$HERE/../config.yaml" "$ETC/config.yaml"
echo "installed CLI at $PREFIX/venv/bin/cluestream (config: $ETC/config.yaml)"
