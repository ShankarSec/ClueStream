"""Detect duplicate or nested input files before analysis.

Two supplied "independent" logs are sometimes the same session captured twice,
or one capture is an exact ordered prefix of a longer one.  Analysing both as
independent evidence overstates coverage.  This helper reports those
relationships from the evidence manifest without altering any input.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_PAIR_CHECKS = 100


def _is_ordered_prefix(smaller: str, larger: str) -> bool:
    """True when every line of ``smaller`` is the first lines of ``larger``."""
    try:
        with open(smaller, "rb") as a, open(larger, "rb") as b:
            first = a.readline()
            if not first or first != b.readline():
                return False
            while True:
                line = a.readline()
                if not line:
                    return True
                if line != b.readline():
                    return False
    except OSError:
        return False


def detect_input_relationships(files: List[str], manifest: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Return deterministic descriptions of duplicate/nested input pairs."""
    found: List[Dict[str, Any]] = []
    if len(files) < 2:
        return found

    names = {fp: Path(fp).name for fp in files}
    digests: Dict[str, str] = {}
    if manifest and manifest.get("files"):
        by_name = {entry.get("filename"): entry.get("sha256", "")
                   for entry in manifest["files"] if isinstance(entry, dict)}
        digests = {fp: by_name.get(names[fp], "") for fp in files}

    seen_hash: Dict[str, str] = {}
    for fp in files:
        digest = digests.get(fp)
        if not digest:
            continue
        if digest in seen_hash:
            found.append({
                "kind": "duplicate",
                "files": [names[seen_hash[digest]], names[fp]],
                "note": "identical SHA-256; treat as one evidence source",
            })
        else:
            seen_hash[digest] = fp

    candidates = sorted((fp for fp in files if fp in digests or not digests),
                        key=lambda fp: (Path(fp).stat().st_size if Path(fp).exists() else 0, names[fp]))
    checks = 0
    for i, small in enumerate(candidates):
        for large in candidates[i + 1:]:
            if checks >= MAX_PAIR_CHECKS:
                return found
            checks += 1
            try:
                small_path, large_path = Path(small), Path(large)
                if small_path.stat().st_size >= large_path.stat().st_size:
                    continue
            except OSError:
                continue
            if _is_ordered_prefix(small, large):
                found.append({
                    "kind": "ordered_prefix",
                    "files": [names[small], names[large]],
                    "note": "first file is an exact ordered prefix of the second; runs are related, not independent",
                })
    return found
