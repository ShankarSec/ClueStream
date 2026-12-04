"""
CLUESTREAM — Public Command-Line Entry Point
"""
from __future__ import annotations
import sys
from pathlib import Path

# Ensure package root is in sys.path when invoked directly as python entry.py
package_root = Path(__file__).resolve().parent.parent
if str(package_root) not in sys.path:
    sys.path.insert(0, str(package_root))

from cluestream.cli import main

if __name__ == "__main__":
    main()
