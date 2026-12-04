"""Bounded, authenticated at-rest sealing for alert-linked raw evidence.

Standard library only. The construction is SHA-256 counter-mode + an
HMAC-SHA256 authentication tag. It protects stored evidence from casual
inspection and detects tampering, but it is **not** a substitute for an
audited AEAD cipher (AES-GCM/ChaCha20-Poly1305). Use a filesystem/volume
encryption layer for high-value deployments.

The key file is created with mode 0600 and is never logged or returned by
any API response.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Optional

__all__ = [
    "KEY_BYTES",
    "NONCE_BYTES",
    "TAG_BYTES",
    "load_or_create_key",
    "seal",
    "unseal",
]

KEY_BYTES = 32
NONCE_BYTES = 16
TAG_BYTES = 32


def load_or_create_key(path: str | os.PathLike[str]) -> bytes:
    """Load a vault key, creating a 0600 file with random bytes on first use."""
    p = Path(path).expanduser()
    if p.is_symlink():
        raise ValueError("vault key file must not be a symlink")
    if p.exists():
        if not p.is_file():
            raise ValueError("vault key path is not a regular file")
        os.chmod(p, 0o600)
        key = p.read_bytes()
        if len(key) != KEY_BYTES:
            raise ValueError(f"vault key must be exactly {KEY_BYTES} bytes")
        return key
    parent = p.parent if str(p.parent) not in ("", ".") else Path(".")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = secrets.token_bytes(KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
    except BaseException:
        p.unlink(missing_ok=True)
        raise
    os.chmod(p, 0o600)
    return key


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    stream = _keystream(key, nonce, len(data))
    return bytes(a ^ b for a, b in zip(data, stream))


def seal(plaintext: bytes, key: bytes, nonce: Optional[bytes] = None) -> bytes:
    """Return ``nonce || ciphertext || HMAC(nonce || ciphertext)``."""
    if len(key) != KEY_BYTES:
        raise ValueError(f"vault key must be exactly {KEY_BYTES} bytes")
    nonce = nonce or secrets.token_bytes(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"vault nonce must be exactly {NONCE_BYTES} bytes")
    ciphertext = _xor(plaintext, key, nonce)
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + ciphertext + tag


def unseal(blob: bytes, key: bytes) -> bytes:
    """Verify the tag and decrypt. Raises ``ValueError`` on tampering."""
    if len(key) != KEY_BYTES:
        raise ValueError(f"vault key must be exactly {KEY_BYTES} bytes")
    minimum = NONCE_BYTES + TAG_BYTES
    if len(blob) < minimum:
        raise ValueError("vault payload is truncated")
    nonce = blob[:NONCE_BYTES]
    ciphertext = blob[NONCE_BYTES:-TAG_BYTES]
    tag = blob[-TAG_BYTES:]
    expected = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("vault authentication failed — evidence may be altered")
    return _xor(ciphertext, key, nonce)
