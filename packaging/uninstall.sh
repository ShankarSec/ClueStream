#!/usr/bin/env bash
# CLUESTREAM Linux uninstaller (CLI-only).   sudo packaging/uninstall.sh [--purge]
# Without --purge the configuration is kept (safe rollback / reinstall).
set -euo pipefail
PREFIX="${CLUESTREAM_PREFIX:-/opt/cluestream}"; ETC="${CLUESTREAM_ETC:-/etc/cluestream}"
# Never allow a destructive rm -rf against a filesystem root, an empty string
# or the user's home directory, even if an operator exports a bad override.
for d in "$PREFIX" "$ETC"; do
  case "$d" in
    ""|"/"|"$HOME"|"$HOME"/) echo "uninstall.sh: refusing unsafe path: $d" >&2; exit 2 ;;
  esac
done
rm -rf "$PREFIX"
echo "removed CLI installation at $PREFIX"
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$ETC" /var/lib/cluestream
  [ -z "${NO_USER:-}" ] && id cluestream >/dev/null 2>&1 && userdel cluestream || true
  echo "purged configuration and the service account"
else
  echo "kept $ETC and /var/lib/cluestream (use --purge to remove them)"
fi
