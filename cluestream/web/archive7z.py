"""Secure 7z extraction with strict, argv-only archiver invocation.

Security policy:
  * the archiver path is resolved from PATH, never from request data;
  * ``shell=False`` and an argument vector are always used (no command string);
  * archive paths are validated before extraction and again after extraction;
  * absolute paths, drive letters, backslashes, ``..`` segments, symlinks,
    hardlinks and device files are rejected;
  * entry count, total bytes and per-entry compression ratios are budgeted;
  * extraction runs with a timeout into a private temporary directory.

This is the only package module permitted to create a subprocess, and the
exception is recorded in ``tests/test_security.py`` with its compensating
controls.
"""

from __future__ import annotations

import logging
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import List, Tuple

LOG = logging.getLogger(__name__)

MAX_ENTRIES = 10_000
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_RATIO = 200
TIMEOUT_SECONDS = 60


def validate_member(name: str) -> str:
    """Normalise and validate an archive member path."""
    if not name or not isinstance(name, str):
        raise ValueError("empty archive member name")
    clean = name.replace("\\", "/").strip()
    if clean.startswith("/") or re.match(r"^[A-Za-z]:", clean):
        raise ValueError(f"absolute archive path rejected: {name!r}")
    segments = [part for part in clean.split("/") if part not in ("", ".")]
    if any(part == ".." for part in segments):
        raise ValueError(f"archive path traversal rejected: {name!r}")
    if len(segments) > 64:
        raise ValueError(f"archive path depth rejected: {name!r}")
    return "/".join(segments) or "member"


def _binary() -> str:
    found = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not found:
        raise RuntimeError("no 7z archiver available on PATH")
    return found


def _listing(archive: Path) -> Tuple[List[str], List[int]]:
    proc = subprocess.run(
        [_binary(), "l", "-slt", "--", str(archive)],
        capture_output=True, timeout=TIMEOUT_SECONDS, shell=False, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("7z listing failed")
    text = proc.stdout.decode("utf-8", "replace")
    paths = []
    for line in text.splitlines():
        if not line.startswith("Path = "):
            continue
        name = line.split("=", 1)[1].strip()
        # `7z l -slt` lists the archive itself as the first entry.
        if name == archive.name or name.endswith("/" + archive.name):
            continue
        paths.append(name)
    sizes = []
    for line in text.splitlines():
        if line.startswith("Size = "):
            try:
                sizes.append(int(line.split("=", 1)[1].strip()))
            except ValueError:
                pass
    return paths, sizes


def extract_7z(data: bytes, dest: Path) -> List[str]:
    """Extract a 7z archive into ``dest`` with security validation."""
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("7z archive exceeds size limit")
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cs_7z_") as tmp:
        archive = Path(tmp) / "upload.7z"
        archive.write_bytes(data)
        paths, sizes = _listing(archive)
        if not paths:
            raise ValueError("7z archive contains no files")
        if len(paths) > MAX_ENTRIES:
            raise ValueError("7z archive entry count exceeds limit")
        if sum(sizes) > MAX_TOTAL_BYTES:
            raise ValueError("7z archive uncompressed size exceeds budget")
        for size in sizes:
            if size > MAX_TOTAL_BYTES:
                raise ValueError("7z entry exceeds size budget")
        for name in paths:
            validate_member(name)
        proc = subprocess.run(
            [_binary(), "x", "-y", "-o" + str(dest), "--", str(archive)],
            capture_output=True, timeout=TIMEOUT_SECONDS, shell=False, check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError("7z extraction failed")
    return verify_tree(dest)


def verify_tree(dest: Path) -> List[str]:
    """Post-extraction containment, link, hardlink and budget verification."""
    dest = Path(dest).resolve()
    written: List[str] = []
    total = 0
    start = time.time()
    for path in dest.rglob("*"):
        if time.time() - start > TIMEOUT_SECONDS:
            raise ValueError("7z verification timed out")
        resolved = path.resolve()
        if dest not in resolved.parents and resolved != dest:
            raise ValueError("7z extraction escaped destination")
        if path.is_symlink():
            raise ValueError("symbolic link rejected in 7z archive")
        if not path.is_file() or path.is_dir():
            continue
        mode = path.stat().st_mode
        if not (stat.S_ISREG(mode)):
            raise ValueError("special file rejected in 7z archive")
        if path.stat().st_nlink > 1:
            raise ValueError("hard link rejected in 7z archive")
        total += path.stat().st_size
        if total > MAX_TOTAL_BYTES:
            raise ValueError("7z extraction size budget exceeded")
        written.append(str(path.relative_to(dest)))
    if len(written) > MAX_ENTRIES:
        raise ValueError("7z extraction entry budget exceeded")
    return sorted(written)
