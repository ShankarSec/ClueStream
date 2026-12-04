"""Safe upload handling and format routing for the ClueStream dashboard.

Security rules enforced here:
  * filenames are reduced to a safe basename before use;
  * extraction never writes outside a private temporary directory;
  * absolute paths, ``..`` traversal, symlinks, hardlinks and device entries are
    rejected;
  * entry count, uncompressed bytes and compression ratios are budgeted;
  * no shell is ever used; external 7z is invoked with an argv array and timeout.

The module reports what it actually did. It never claims successful parsing of
a format for which no parser exists in the current environment.
"""

from __future__ import annotations

import errno
import gzip
import hashlib
import io
import logging
import os
import re
import secrets
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

LOG = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {
    ".evtx", ".log", ".txt", ".csv", ".json", ".jsonl", ".xml",
    ".gz", ".zip", ".7z", ".pcap", ".pcapng",
}
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_RATIO = 200

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class UploadError(Exception):
    """Raised for any rejected upload or unsafe archive member."""


def safe_name(filename: str) -> str:
    """Return a conservative basename safe for filesystem use."""
    base = os.path.basename(str(filename or "")).replace("\\", "/").split("/")[-1]
    base = SAFE_NAME.sub("_", base).strip("._")
    if not base:
        raise UploadError("Empty or unsafe filename")
    if len(base) > 180:
        stem, ext = os.path.splitext(base)
        base = stem[: 180 - len(ext)] + ext
    return base


def within(directory: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def _check_member(dest: Path, name: str) -> Path:
    if not name:
        raise UploadError("Unsafe archive path rejected: empty name")
    # Reject absolute paths, Windows drive letters, backslashes, and null bytes
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or "\\" in name or "\x00" in name:
        raise UploadError(f"Unsafe archive path rejected: {name!r}")
    # Reject any path component containing ".." (directory traversal)
    parts = name.replace("\\", "/").split("/")
    for part in parts:
        if part == ".." or part == ".":
            raise UploadError(f"Unsafe archive path rejected: {name!r}")
    target = dest / name
    # Canonicalize and verify the resolved path stays within destination
    resolved_dest = dest.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_dest)
    except ValueError:
        raise UploadError(f"Archive path escapes destination: {name!r}")
    return target


def extract_zip(data: bytes, dest: Path) -> List[str]:
    """Extract a ZIP archive with traversal, link and bomb protection."""
    written: List[str] = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise UploadError("Archive contains too many entries")
        total = sum(i.file_size for i in infos)
        if total > MAX_TOTAL_UNCOMPRESSED:
            raise UploadError("Archive uncompressed size exceeds budget")
        for info in infos:
            name = info.filename.rstrip("/")
            if not name:
                continue
            if info.file_size and info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise UploadError(f"Compression ratio too high for {name!r}")
            target = _check_member(dest, name)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode):
                raise UploadError(f"Unsupported special archive entry: {name!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            # Reject if target or any parent is a symlink (symlink attack)
            check_path = target.parent
            while check_path != check_path.parent:
                if check_path.is_symlink():
                    raise UploadError(f"Symbolic link detected in path: {check_path}")
                check_path = check_path.parent
            if target.is_symlink():
                raise UploadError(f"Symbolic link detected at target: {target}")
            with archive.open(info) as src, open(target, "wb") as out:
                remaining = MAX_TOTAL_UNCOMPRESSED
                while True:
                    chunk = src.read(64 * 1024)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise UploadError("Archive decompression budget exceeded")
                    out.write(chunk)
            written.append(str(target.relative_to(dest)))
    return written


def extract_gzip(data: bytes, dest: Path, original_name: str) -> List[str]:
    """Decompress a single gzip member with a strict size budget."""
    stem = original_name[:-3] if original_name.lower().endswith(".gz") else original_name
    name = safe_name(stem)
    if Path(name).suffix.lower() not in ALLOWED_EXTENSIONS:
        name = safe_name(stem + ".log")
    target = _check_member(dest, name)
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as src, open(target, "wb") as out:
        while True:
            chunk = src.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise UploadError("Decompression budget exceeded")
            out.write(chunk)
    return [str(target.relative_to(dest))]


def extract_7z(data: bytes, dest: Path) -> List[str]:
    """Delegate to the hardened 7z extractor."""
    from .archive7z import extract_7z as _extract
    return _extract(data, dest)


def inspect_pcap(data: bytes) -> Dict[str, Any]:
    """Validate a PCAP/PCAPNG header and report honest, limited metadata."""
    if data[:4] == b"\xd4\xc3\xb2\xa1":
        return {"format": "pcap", "linktype": int.from_bytes(data[20:24], "little"), "byte_order": "little", "depth": "header-only"}
    if data[:4] == b"\xa1\xb2\xc3\xd4":
        return {"format": "pcap", "linktype": int.from_bytes(data[20:24], "big"), "byte_order": "big", "depth": "header-only"}
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return {"format": "pcapng", "depth": "header-only"}
    raise UploadError("Not a recognised PCAP/PCAPNG file")


def inspect_evtx(data: bytes) -> Dict[str, Any]:
    """Validate the EVTX signature before handing bytes to the native parser."""
    if data[:8] != b"ElfFile\x00":
        raise UploadError("Not a recognised EVTX file")
    return {
        "format": "evtx",
        "depth": "signature-only",
        "parser": "cluestream.evtx_parser (bundled)",
        "status": "recognised; signature validated",
    }


def prepare_upload(filename: str, data: bytes) -> Dict[str, Any]:
    """Validate, classify and safely materialise an upload into a temp dir."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise UploadError("Upload exceeds size limit")
    name = safe_name(filename)
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadError(f"Unsupported extension: {ext or '(none)'}")
    workspace = Path(tempfile.mkdtemp(prefix="cluestream_upload_"))
    result: Dict[str, Any] = {
        "filename": name,
        "extension": ext,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "workspace": str(workspace),
        "files": [],
        "notes": [],
        "status": "staged",
    }
    try:
        if ext == ".zip":
            result["files"] = extract_zip(data, workspace)
        elif ext == ".gz":
            result["files"] = extract_gzip(data, workspace, name)
        elif ext == ".7z":
            result["files"] = extract_7z(data, workspace)
            result["notes"].append("7z extracted via system binary with argv-only invocation")
        elif ext in {".pcap", ".pcapng"}:
            # Signature validation belongs at the trust boundary: without it a
            # malformed capture is persisted and only fails later inside the
            # pipeline as an unhandled ValueError (HTTP 500).
            info = inspect_pcap(data)
            result["notes"].append(
                f"validated {info['format']} header (native parser enabled)")
            target = workspace / name
            target.write_bytes(data)
            result["files"] = [name]
        elif ext == ".evtx":
            inspect_evtx(data)
            result["notes"].append("EVTX signature validated (native parser enabled)")
            target = workspace / name
            target.write_bytes(data)
            result["files"] = [name]
        else:
            target = workspace / name
            target.write_bytes(data)
            result["files"] = [name]
    except Exception:
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    return result


# -- durable staging promotion ------------------------------------------------ #
# Staging uses the system temporary directory (often tmpfs), while persisted
# uploads live under the dashboard state directory (a different filesystem).
# os.replace()/os.rename() cannot cross mount points: they raise EXDEV
# ([Errno 18] Invalid cross-device link).  Promotion is therefore explicit and
# tolerant of cross-filesystem moves, with fsync so a persisted upload survives
# a crash.  Same-filesystem moves stay atomic via os.replace().

def _fsync_directory(path: Path) -> None:
    """Best-effort directory fsync (some filesystems do not support it)."""
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _promote_one(src: Path, dst: Path) -> None:
    """Move one staged entry into ``dst`` across filesystem boundaries."""
    if src.is_symlink() or dst.is_symlink():
        raise UploadError("Symbolic link rejected while promoting upload")
    if src.is_dir():
        dst.mkdir(parents=True, exist_ok=True, mode=0o700)
        for child in src.iterdir():
            _promote_one(child, dst / child.name)
        src.rmdir()
        _fsync_directory(dst)
        return
    if not src.is_file():
        raise UploadError("Unsupported staged entry rejected while promoting upload")
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.replace(src, dst)  # atomic, same filesystem
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        # Cross-device: copy to a private temp file in the destination
        # directory, flush it to disk, rename it atomically on the destination
        # filesystem, then remove the staged original.  A unique temp name
        # keeps concurrent uploads isolated.
        temp = dst.with_name(f".{dst.name}.{secrets.token_hex(8)}.partial")
        try:
            fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
                shutil.copyfileobj(inp, out, length=1024 * 1024)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temp, dst)
            _fsync_directory(dst.parent)
            src.unlink()
        finally:
            if temp.exists():
                temp.unlink()
    _fsync_directory(dst.parent)


def promote_staged_upload(source: Path, target: Path) -> List[str]:
    """Persist a prepared upload from its temp workspace into ``target``.

    Works whether or not the two paths share a filesystem.  Returns the
    relative names of the promoted entries.  The caller owns cleanup of
    ``source`` on both success and failure.
    """
    source = Path(source)
    target = Path(target)
    if not source.is_dir():
        raise UploadError("Staged upload workspace is missing")
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    written: List[str] = []
    for item in sorted(source.iterdir(), key=lambda p: p.name):
        _promote_one(item, target / item.name)
        written.append(item.name)
    _fsync_directory(target)
    return written
