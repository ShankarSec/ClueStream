#!/usr/bin/env bash
# CLUESTREAM 1.0.0 Linux Launcher
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${SCRIPT_DIR}:${PYTHONPATH}"
exec python3 "${SCRIPT_DIR}/cluestream/entry.py" "$@"
