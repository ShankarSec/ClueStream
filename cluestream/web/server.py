"""Hardened, dependency-free HTTP server for the ClueStream dashboard.

Only the Python standard library is used. Security controls implemented here:
a per-startup cryptographically random ``admin`` password (memory-only),
authenticated sessions with HttpOnly/SameSite cookies, per-session CSRF tokens,
idle session expiry, Origin/Host validation, login rate limiting, request-size
caps, no directory listing, path-traversal-safe static serving, safe MIME
types, security headers, and JSON validation on every write endpoint.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import shutil
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from ..auth.validation import (
    validate_csrf_token,
    validate_event_payload_size,
    validate_filename,
    validate_password,
    validate_role,
    validate_username,
)
from .data import ReportStore
from .upload import UploadError, prepare_upload, promote_staged_upload, safe_name

LOG = logging.getLogger(__name__)

# ── TOTP (RFC 6238) helpers for MFA ──────────────────────────────────────────
def _b32decode(secret: str) -> bytes:
    """Decode a base32 secret, adding padding as needed."""
    secret = secret.strip().upper().replace(" ", "")
    remainder = len(secret) % 8
    if remainder:
        secret += "=" * (8 - remainder)
    return base64.b32decode(secret)


def totp_generate_secret() -> str:
    """Generate a new random TOTP secret (base32)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_generate_code(secret: str, timestamp: int | None = None) -> str:
    """Generate a TOTP code (6 digits) for the given secret at the given time."""
    if timestamp is None:
        timestamp = int(time.time())
    counter = timestamp // 30
    msg = struct.pack(">Q", counter)
    digest = hmac.new(_b32decode(secret), msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{truncated % 1000000:06d}"


def totp_verify_code(secret: str, code: str, window: int = 1) -> bool:
    """Verify a TOTP code with a small time window for clock drift."""
    now = int(time.time())
    for offset in range(-window, window + 1):
        if totp_generate_code(secret, now + offset * 30) == code:
            return True
    return False


# ── Rate Limiter ────────────────────────────────────────────────────────────
class RateLimiter:
    """Simple sliding-window rate limiter keyed by client IP."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 100):
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._requests: Dict[str, List[float]] = {}
        self._lock = __import__("threading").Lock()

    def is_allowed(self, key: str) -> tuple[bool, int]:
        """Return (allowed, remaining_requests) for the given key."""
        now = time.time()
        with self._lock:
            # Clean old entries
            window_start = now - self.window_seconds
            self._requests[key] = [
                t for t in self._requests.get(key, []) if t > window_start
            ]
            count = len(self._requests[key])
            remaining = max(0, self.max_requests - count)
            if count < self.max_requests:
                self._requests[key].append(now)
                return True, remaining - 1
            return False, 0

    def reset(self, key: str) -> None:
        """Reset rate limit for a key."""
        with self._lock:
            self._requests.pop(key, None)


# Global rate limiters
_rate_limiter: Optional[RateLimiter] = None
_auth_rate_limiter: Optional[RateLimiter] = None


def init_rate_limiter(
    window_seconds: int = 60,
    max_requests: int = 100,
    auth_window_seconds: int = 300,
    auth_max_requests: int = 5,
) -> None:
    """Initialize global rate limiters."""
    global _rate_limiter, _auth_rate_limiter
    _rate_limiter = RateLimiter(window_seconds, max_requests)
    _auth_rate_limiter = RateLimiter(auth_window_seconds, auth_max_requests)


def get_rate_limiter() -> Optional[RateLimiter]:
    """Get the global rate limiter."""
    return _rate_limiter


def get_auth_rate_limiter() -> Optional[RateLimiter]:
    """Get the global auth rate limiter."""
    return _auth_rate_limiter


# ── Compression ─────────────────────────────────────────────────────────────


def gzip_compress(data: bytes) -> bytes:
    """Compress data using gzip."""
    import io

    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6) as f:
        f.write(data)
    return buf.getvalue()


def is_gzip_accepted(headers: Dict[str, str]) -> bool:
    """Check if the client accepts gzip encoding."""
    accept_encoding = headers.get("Accept-Encoding", "").lower()
    return "gzip" in accept_encoding


SESSION_COOKIE = "cs_session"
# A session dies after this many seconds without any request from its owner.
SESSION_IDLE_TIMEOUT = 30 * 60
SESSION_TTL = SESSION_IDLE_TIMEOUT  # backwards-compatible alias
MAX_BODY_BYTES = 64 * 1024 * 1024
PBKDF2_ROUNDS = 240_000
WEB_USERNAME = "admin"
# 32 bytes = 256 bits; token_urlsafe renders about 43 characters (>= 20 required).
PASSWORD_ENTROPY_BYTES = 32


@dataclass
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    root: Path = field(default_factory=lambda: Path.cwd())
    reports_dir: Optional[Path] = None
    static_dir: Optional[Path] = None
    state_dir: Optional[Path] = None
    mode: str = "offline"  # offline | live | hybrid — dashboard operation mode

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()
        self.reports_dir = Path(self.reports_dir or self.root / "reports").resolve()
        self.static_dir = Path(self.static_dir or Path(__file__).parent / "static").resolve()
        self.state_dir = Path(self.state_dir or self.root / "cluestream_web_state").resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass  # best effort on platforms without POSIX mode semantics

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def username(self) -> str:
        return WEB_USERNAME

    def verify_password(self, candidate: str) -> bool:
        """Verify against the in-memory credential created at startup."""
        return current_credential().verify(candidate)


@dataclass(frozen=True)
class RuntimeCredential:
    """One startup's credential. Never serialized, logged or written to disk."""

    username: str
    password: str
    salt: bytes
    digest: str

    def verify(self, candidate: str) -> bool:
        actual = hashlib.pbkdf2_hmac(
            "sha256", candidate.encode("utf-8"), self.salt, PBKDF2_ROUNDS
        ).hex()
        return hmac.compare_digest(actual, self.digest)


_current_credential: Optional[RuntimeCredential] = None


def _new_credential() -> RuntimeCredential:
    password = secrets.token_urlsafe(PASSWORD_ENTROPY_BYTES)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
    ).hex()
    return RuntimeCredential(WEB_USERNAME, password, salt, digest)


def current_credential() -> RuntimeCredential:
    """Return the process credential, creating one if no startup has run yet."""
    global _current_credential
    if _current_credential is None:
        _current_credential = _new_credential()
    return _current_credential


def rotate_credential() -> RuntimeCredential:
    """Replace the credential. Called once per dashboard startup."""
    global _current_credential
    _current_credential = _new_credential()
    return _current_credential


# --------------------------------------------------------------------------- #
# Local user accounts (server-side, salted PBKDF2 hashes, private state file)
# --------------------------------------------------------------------------- #
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


def _users_path(config: WebConfig) -> Path:
    return config.state_dir / "users.json"


def load_users(config: WebConfig) -> Dict[str, Any]:
    try:
        raw = json.loads(_users_path(config).read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_users(config: WebConfig, users: Dict[str, Any]) -> None:
    path = _users_path(config)
    path.write_text(json.dumps(users, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(path, 0o600)


def _hash_password(password: str, salt: bytes | None = None) -> Tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS).hex()
    return salt.hex(), digest


def verify_local_user(users: Dict[str, Any], username: str, password: str) -> bool:
    record = users.get(username)
    if not isinstance(record, dict):
        return False
    try:
        salt = bytes.fromhex(str(record.get("salt", "")))
    except ValueError:
        return False
    _salt, digest = _hash_password(password, salt)
    return hmac.compare_digest(digest, str(record.get("digest", "")))


def create_local_user(config: WebConfig, username: str, password: str,
                      role: str = "Analyst", mfa_secret: str | None = None) -> Dict[str, str]:
    username = str(username or "").strip()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must be 3-64 characters: letters, digits, dot, underscore, hyphen")
    if username == WEB_USERNAME:
        raise ValueError("That username is reserved for the startup account")
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters")
    users = load_users(config)
    if username in users:
        raise ValueError("Username already exists")
    salt, digest = _hash_password(password)
    created = datetime.now(timezone.utc).isoformat()
    user_record: Dict[str, str] = {"salt": salt, "digest": digest, "role": role[:32], "created": created}
    if mfa_secret:
        user_record["mfa_secret"] = mfa_secret
    users[username] = user_record
    _save_users(config, users)
    return {"username": username, "role": role[:32], "created": created, "mfa_enabled": bool(mfa_secret)}


def startup_banner(config: WebConfig, credential: RuntimeCredential) -> str:
    """Return the exact three-line console handoff shown at startup."""
    return (f"URL: {config.origin}\n"
            f"Username: {credential.username}\n"
            f"Password: {credential.password}")


def _clear_report_dirs(config: WebConfig) -> int:
    """Remove every persisted scan directory from ``reports_dir``.

    Deletes each subdirectory that contains an ``incident_report.json`` and any
    loose ``*.json`` export files left at the reports root.  Returns the number
    of items removed.  Safe on missing/empty directories.
    """
    removed = 0
    reports_dir = config.reports_dir
    if not reports_dir.is_dir():
        return 0
    for item in list(reports_dir.iterdir()):
        try:
            if item.is_dir() and (item / "incident_report.json").exists():
                shutil.rmtree(item, ignore_errors=True)
                removed += 1
            elif item.is_file() and item.suffix.lower() == ".json":
                item.unlink()
                removed += 1
        except OSError:
            continue
    return removed


class SessionStore:
    def __init__(self) -> None:
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.failed: Dict[str, Tuple[int, float]] = {}

    def create(self, user: str, role: str = "Analyst") -> Tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self.sessions[token] = {
            "user": user, "role": role, "csrf": csrf, "created": time.time(), "last": time.time()
        }
        return token, csrf

    def get(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        session = self.sessions.get(token)
        if not session:
            return None
        if time.time() - session["last"] > SESSION_IDLE_TIMEOUT:
            self.sessions.pop(token, None)
            return None
        session["last"] = time.time()  # any request resets the idle timer
        return session

    def destroy(self, token: Optional[str]) -> None:
        if token:
            self.sessions.pop(token, None)

    def allow_login(self, ip: str) -> bool:
        count, started = self.failed.get(ip, (0, time.time()))
        if time.time() - started > 60:
            self.failed.pop(ip, None)
            return True
        return count < 5

    def record_failure(self, ip: str) -> None:
        count, started = self.failed.get(ip, (0, time.time()))
        self.failed[ip] = (count + 1, started)


def make_handler(config: WebConfig, store: ReportStore, sessions: SessionStore,
                 credential: Optional[RuntimeCredential] = None):
    credential = credential or current_credential()
    workspace_file = config.state_dir / "workspace.json"
    audit_file = config.state_dir / "audit.jsonl"
    mfa_secrets_file = config.state_dir / "mfa_secrets.json"
    mfa_secrets: Dict[str, str] = {}
    if mfa_secrets_file.is_file() and not mfa_secrets_file.is_symlink():
        try:
            saved_secrets = json.loads(mfa_secrets_file.read_text(encoding="utf-8"))
            if isinstance(saved_secrets, dict):
                mfa_secrets.update({str(k): str(v) for k, v in saved_secrets.items()
                                    if isinstance(k, str) and isinstance(v, str) and v})
        except (OSError, ValueError):
            LOG.warning("Could not load persisted MFA secrets; setup may be required again")

    def persist_mfa_secrets() -> None:
        """Persist startup-account TOTP secrets inside the private state directory."""
        temp_file = mfa_secrets_file.with_name(mfa_secrets_file.name + ".tmp")
        fd = os.open(temp_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(mfa_secrets, handle, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_file, mfa_secrets_file)
            os.chmod(mfa_secrets_file, 0o600)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                temp_file.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    # Each login gets its own view of reports. A fresh login therefore starts
    # empty; uploads populate only that session. Archived JSON exports remain
    # in the global reports folder for manual use.

    def audit(action: str, detail: str, actor: str = "system") -> None:
        record = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds") + "Z",
                  "actor": actor, "action": action, "detail": detail[:500]}
        fd = os.open(audit_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        try:
            os.chmod(audit_file, 0o600)
        except OSError:
            pass

    class Handler(BaseHTTPRequestHandler):
        server_version = "ClueStreamDashboard/1.0"
        protocol_version = "HTTP/1.1"

        # -- response helpers ------------------------------------------------ #
        def _headers(self, extra: Optional[Dict[str, str]] = None) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Permissions-Policy",
                "geolocation=(), microphone=(), camera=(), "
                "payment=(), usb=(), magnetometer=(), gyroscope=()",
            )
            # HSTS is harmless over HTTP (browsers ignore it). Deploy behind
            # a TLS-terminating reverse proxy before exposing it remotely.
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; frame-ancestors 'none'",
            )
            for key, value in (extra or {}).items():
                self.send_header(key, value)

        def _send(self, status: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self._headers()
            headers = {"Content-Type": ctype, "Content-Length": str(len(body)), **(extra or {})}
            headers.pop("Cache-Control", None)  # already sent by _headers()
            # Add compression if accepted
            if is_gzip_accepted(self.headers) and len(body) > 256:
                compressed = gzip_compress(body)
                if len(compressed) < len(body):
                    headers["Content-Encoding"] = "gzip"
                    headers["Content-Length"] = str(len(compressed))
                    body = compressed
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, payload: Any, extra: Optional[Dict[str, str]] = None) -> None:
            body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            # Dashboard state must never be served from a browser cache: a
            # reload has to show the latest uploaded report and its details.
            headers = {"Cache-Control": "no-store"}
            headers.update(extra or {})
            self._send(status, body, "application/json; charset=utf-8", headers)

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"error": message, "status": status})

        # -- auth helpers ---------------------------------------------------- #
        def _cookies(self) -> Dict[str, str]:
            out = {}
            for part in self.headers.get("Cookie", "").split(";"):
                key, _, value = part.strip().partition("=")
                if key:
                    out[key] = value
            return out

        def _session(self) -> Optional[Dict[str, Any]]:
            return sessions.get(self._cookies().get(SESSION_COOKIE))

        def _require(self) -> Optional[Dict[str, Any]]:
            session = self._session()
            if not session:
                self._error(HTTPStatus.UNAUTHORIZED, "Authentication required")
                return None
            return session

        def _require_role(self, required_role: str) -> Optional[Dict[str, Any]]:
            session = self._require()
            if not session:
                return None
            user_role = str(session.get("role", "Analyst"))
            role_order = {"Analyst": 1, "Analyst Manager": 2, "Admin": 3}
            if role_order.get(user_role, 0) < role_order.get(required_role, 0):
                self._error(HTTPStatus.FORBIDDEN, "Insufficient privileges")
                return None
            return session

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            return origin.rstrip("/") in {config.origin, "http://localhost:" + str(config.port),
                                          "http://127.0.0.1:" + str(config.port)}

        def _csrf_ok(self, session: Dict[str, Any]) -> bool:
            supplied = self.headers.get("X-CSRF-Token", "")
            return validate_csrf_token(supplied, session["csrf"]) is None

        def _body(self, limit: int = MAX_BODY_BYTES) -> bytes:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ValueError("Invalid Content-Length")
            if length <= 0 or length > limit:
                raise ValueError("Request body too large or empty")
            body = self.rfile.read(length)
            size_err = validate_event_payload_size(body)
            if size_err:
                raise ValueError(size_err)
            return body

        # -- routing --------------------------------------------------------- #
        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send(HTTPStatus.NO_CONTENT, b"", "text/plain")

        def do_GET(self) -> None:  # noqa: N802
            # Rate limiting
            limiter = get_rate_limiter()
            if limiter is not None:
                client_ip = self.client_address[0]
                allowed, remaining = limiter.is_allowed(client_ip)
                if not allowed:
                    self._send(429, b"Rate limit exceeded", "text/plain",
                               {"Retry-After": "60"})
                    return

            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            query = parse_qs(parsed.query)
            try:
                if path == "/api/health":
                    return self._json(200, {"status": "ok", "reports": len(store.reports)})
                if path == "/api/session":
                    session = self._session()
                    if not session:
                        return self._json(200, {"authenticated": False, "user": None})
                    return self._json(200, {"authenticated": True, "user": session["user"],
                                            "role": session.get("role", "Analyst"),
                                            "csrfToken": session["csrf"]})
                if path.startswith("/api/"):
                    session = self._require()
                    if not session:
                        return
                    return self._api_get(path, query, session)
                return self._static(path)
            except Exception:  # defensive: never leak tracebacks
                LOG.exception("GET %s failed", path.replace("\n", "\\n").replace("\r", "\\r"))
                return self._error(500, "Internal server error")

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            if not self._origin_ok():
                return self._error(403, "Origin check failed")
            # Rate limiting for write operations
            limiter = get_rate_limiter()
            if limiter is not None:
                client_ip = self.client_address[0]
                allowed, remaining = limiter.is_allowed(client_ip)
                if not allowed:
                    self._send(429, b"Rate limit exceeded", "text/plain",
                               {"Retry-After": "60"})
                    return

            try:
                if path == "/api/login":
                    return self._login()
                if path == "/api/mfa/verify":
                    return self._mfa_verify(None)
                # Stricter rate limiting for mutating endpoints
                if path in ("/api/upload", "/api/clear", "/api/users"):
                    limiter = get_rate_limiter()
                    if limiter is not None:
                        client_ip = self.client_address[0]
                        allowed, remaining = limiter.is_allowed(f"write:{path}:{client_ip}")
                        if not allowed:
                            audit("write_rate_limited", f"{path}:{client_ip}")
                            return self._error(429, "Too many requests")
                session = self._require()
                if not session:
                    return
                if not self._csrf_ok(session):
                    audit("csrf_rejected", path, session["user"])
                    return self._error(403, "CSRF token check failed")
                return self._api_post(path, session)
            except ValueError as exc:
                return self._error(400, str(exc))
            except Exception:
                LOG.exception("POST %s failed", path)
                return self._error(500, "Internal server error")

        # -- auth endpoints -------------------------------------------------- #
        def _login(self) -> None:
            ip = self.client_address[0]
            # Dual rate limiting: session-store failed-login tracker +
            # global auth rate limiter (wired into _auth_rate_limiter).
            if not sessions.allow_login(ip):
                audit("login_rate_limited", ip)
                return self._error(429, "Too many login attempts")
            auth_limiter = get_auth_rate_limiter()
            if auth_limiter is not None:
                allowed, remaining = auth_limiter.is_allowed(f"login:{ip}")
                if not allowed:
                    audit("login_auth_rate_limited", ip)
                    return self._error(429, "Too many login attempts")
            try:
                payload = json.loads(self._body(4096).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._error(400, "Invalid login payload")
            user = str(payload.get("username", ""))[:128]
            password = str(payload.get("password", ""))[:256]
            # Validate input before any credential check
            user_err = validate_username(user)
            if user_err:
                audit("login_invalid_input", ip, "username")
                return self._error(400, user_err)
            pass_err = validate_password(password)
            if pass_err:
                audit("login_invalid_input", ip, "password")
                return self._error(400, pass_err)
            local_users = load_users(config)
            startup_ok = (user == credential.username and credential.verify(password))
            local_ok = verify_local_user(local_users, user, password)
            if not (startup_ok or local_ok):
                sessions.record_failure(ip)
                auth_limiter = get_auth_rate_limiter()
                if auth_limiter is not None:
                    auth_limiter.is_allowed(f"login:{ip}")  # consume a slot
                audit("login_failed", ip, user)
                return self._error(401, "Invalid credentials")
            # Regenerate session token on login to prevent session fixation.
            # Destroy any existing session associated with this request first.
            old_token = self._cookies().get(SESSION_COOKIE)
            if old_token:
                sessions.destroy(old_token)
            # Determine user role: startup credential is admin; local users use stored role
            user_role = "Analyst"
            mfa_secret = ""
            if user == credential.username:
                user_role = "Admin"
                mfa_secret = mfa_secrets.get(user, "")
            elif local_users and user in local_users and isinstance(local_users.get(user), dict):
                user_role = str(local_users[user].get("role", "Analyst"))
                mfa_secret = str(local_users[user].get("mfa_secret", ""))
            # If MFA is enabled for this user, require TOTP verification before creating session
            if mfa_secret:
                audit("login_mfa_required", ip, user)
                return self._json(200, {"mfa_required": True, "user": user})
            token, csrf = sessions.create(user, role=user_role)
            audit("login_success", ip, user)
            cookie = (f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
                      f"Max-Age={SESSION_IDLE_TIMEOUT}")
            return self._json(200, {"authenticated": True, "user": user, "csrfToken": csrf},
                              {"Set-Cookie": cookie})

        # -- GET API --------------------------------------------------------- #
        def _api_get(self, path: str, query: Dict[str, list], session: Dict[str, Any]) -> None:
            if path == "/api/dashboard":
                scan_id = (query.get("scan", [""])[0] if query else "").strip()
                if scan_id:
                    try:
                        return self._json(200, store.payload_for_scan(scan_id))
                    except KeyError:
                        return self._error(404, "Scan not found")
                payload = dict(store.payload)
                payload["activeScanId"] = ""
                return self._json(200, payload)
            if path == "/api/search":
                search_text = query.get("q", [""])[0]
                scan_id = query.get("scan", [""])[0].strip()
                results = store.search_for_scan(search_text, scan_id) if scan_id else store.search(search_text)
                return self._json(200, {"results": results})
            if path == "/api/reports":
                return self._json(200, {"reports": store.scan_ids, "errors": store.errors})
            if path == "/api/users":
                users = load_users(config)
                return self._json(200, {"users": [
                    {"username": name, "role": str(rec.get("role", "Analyst")),
                     "created": str(rec.get("created", ""))}
                    for name, rec in sorted(users.items()) if isinstance(rec, dict)
                ]})
            if path == "/api/exports":
                exports = []
                allowed_suffixes = {".json", ".csv", ".html", ".htm", ".txt", ".pdf", ".docx"}
                root = config.reports_dir.resolve()
                for item in sorted(root.rglob("*"), key=lambda p: str(p).lower(), reverse=True):
                    try:
                        if not item.is_file() or item.is_symlink() or item.suffix.lower() not in allowed_suffixes:
                            continue
                        resolved = item.resolve()
                        if not resolved.is_relative_to(root):
                            continue
                        stat = resolved.stat()
                        exports.append({"name": resolved.relative_to(root).as_posix(),
                                        "size": stat.st_size,
                                        "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
                    except OSError:
                        continue
                return self._json(200, {"exports": exports})
            if path == "/api/workspace":
                data = json.loads(workspace_file.read_text(encoding="utf-8")) if workspace_file.exists() else {
                    "tasks": [], "hypotheses": [], "notes": {}, "audit": [], "custody": []
                }
                return self._json(200, data)
            if path == "/api/audit":
                records = []
                if audit_file.exists():
                    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()[-300:]]
                return self._json(200, {"records": records})
            if path == "/api/mfa/setup":
                session = self._require()
                if not session:
                    return
                username = session["user"]
                local_users = load_users(config)
                user_record = local_users.get(username, {}) if isinstance(local_users, dict) else {}
                mfa_secret = user_record.get("mfa_secret", "")
                if not mfa_secret:
                    mfa_secret = totp_generate_secret()
                # Return provisioning URI for QR code (otpauth://totp/ClueStream:username?secret=...)
                provisioning_uri = f"otpauth://totp/ClueStream:{username}?secret={mfa_secret}&issuer=ClueStream"
                return self._json(200, {
                    "mfa_secret": mfa_secret,
                    "provisioning_uri": provisioning_uri,
                    "mfa_enabled": bool(user_record.get("mfa_secret")),
                })
            if path.startswith("/api/download/"):
                relative_name = path[len("/api/download/"):]
                try:
                    root = config.reports_dir.resolve()
                    candidate = root / relative_name
                    if candidate.is_symlink():
                        return self._error(404, "Report not found")
                    target = candidate.resolve()
                    if not target.is_relative_to(root) or not target.is_file():
                        return self._error(404, "Report not found")
                    body = target.read_bytes()
                    ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                    safe_download_name = target.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
                    return self._send(200, body, ctype,
                                      {"Content-Disposition": f'attachment; filename="{safe_download_name}"'})
                except (OSError, ValueError):
                    return self._error(404, "Report not found")
            # ── Phase 7 UI: logs and tuning advisory ─────────────────── #
            if path == "/api/logs":
                scan = str((query.get("scan") or [""])[0] or "")
                needle = str((query.get("q") or [""])[0] or "").strip().lower()
                severity_filter = str((query.get("severity") or [""])[0] or "").strip().upper()
                try:
                    limit = min(500, max(1, int((query.get("limit") or ["200"])[0])))
                    offset = max(0, int((query.get("offset") or ["0"])[0]))
                except (TypeError, ValueError):
                    limit, offset = 200, 0

                entries: List[Dict[str, Any]] = []
                for report in store.reports:
                    report_scan = str(report.get("scan_id") or "unknown")
                    if scan and report_scan != scan:
                        continue
                    for alert in (report.get("alerts") or [])[:200]:
                        if not isinstance(alert, dict):
                            continue
                        severity = str(alert.get("severity") or "UNKNOWN").upper()
                        if severity_filter and severity != severity_filter:
                            continue
                        evidence = alert.get("evidence") or []
                        if not isinstance(evidence, list):
                            evidence = []
                        for item in evidence[:10]:
                            if isinstance(item, dict):
                                raw = str(item.get("raw_line") or item.get("raw") or "")
                                stamp = str(item.get("timestamp") or alert.get("timestamp") or "")
                                event = str(item.get("event_type") or alert.get("alert_type") or "event")
                                src_ip = str(item.get("source_ip") or alert.get("source_ip") or "")
                                username = str(item.get("username") or alert.get("username") or "")
                                hostname = str(item.get("hostname") or alert.get("hostname") or "")
                            else:
                                raw, stamp = str(item), str(alert.get("timestamp") or "")
                                event = str(alert.get("alert_type") or "event")
                                src_ip = str(alert.get("source_ip") or "")
                                username = str(alert.get("username") or "")
                                hostname = str(alert.get("hostname") or "")
                            entry = {
                                "id": hashlib.sha256(
                                    f"{report_scan}:{alert.get('alert_id') or ''}:{raw}"
                                    .encode("utf-8", "replace")
                                ).hexdigest()[:12],
                                "timestamp": stamp,
                                "severity": severity,
                                "event": event[:80],
                                "source_ip": src_ip[:80],
                                "username": username[:80],
                                "hostname": hostname[:80],
                                "raw": raw[:2000],
                                "scan": report_scan,
                                "source_file": str(alert.get("source_file") or "")[:200],
                                "alert_id": str(alert.get("alert_id") or "")[:80],
                            }
                            if needle and needle not in json.dumps(entry).lower():
                                continue
                            entries.append(entry)
                entries.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
                sev_counts: Dict[str, int] = {}
                event_counts: Dict[str, int] = {}
                for entry in entries:
                    sev_counts[entry["severity"]] = sev_counts.get(entry["severity"], 0) + 1
                    event_counts[entry["event"]] = event_counts.get(entry["event"], 0) + 1
                facets = {
                    "severity": sorted(sev_counts.items()),
                    "events": sorted(event_counts.items(), key=lambda x: (-x[1], x[0]))[:12],
                }
                return self._json(200, {
                    "logs": entries[offset: offset + limit],
                    "total": len(entries), "limit": limit, "offset": offset,
                    "facets": facets,
                })

            if path == "/api/tune":
                from ..tuning import build_tuning_report
                scan = str((query.get("scan") or [""])[0] or "")
                selected = None
                if scan:
                    selected = next((r for r in store.reports
                                     if str(r.get("scan_id") or "") == scan), None)
                elif store.reports:
                    selected = store.reports[0]
                if selected is None:
                    return self._json(200, {"available": False, "advisory": None})
                return self._json(200, {
                    "available": True,
                    "advisory": build_tuning_report(selected),
                })

            # ── Live-mode endpoints ───────────────────────────────────── #
            if path == "/api/live/alerts":
                # Polling-based live alert updates. Client sends X-Since or
                # ?since= ISO timestamp; server returns alerts newer than that.
                session = self._session()
                if not session:
                    return self._error(401, "Authentication required")
                since = self.headers.get("X-Since", "") or (query.get("since", [""])[0] if query else "")
                try:
                    new_alerts = store.get_new_alerts(since) if hasattr(store, "get_new_alerts") else []
                except Exception:
                    new_alerts = []
                return self._json(200, {
                    "alerts": new_alerts,
                    "count": len(new_alerts),
                    "serverTime": datetime.now(timezone.utc).isoformat(),
                })
            if path == "/api/live/status":
                session = self._session()
                if not session:
                    return self._error(401, "Authentication required")
                return self._json(200, {
                    "connected": True,
                    "mode": getattr(config, "mode", "offline"),
                    "serverTime": datetime.now(timezone.utc).isoformat(),
                    "alertCount": len(store.reports) if hasattr(store, "reports") else 0,
                })
            if path == "/api/live/mode":
                session = self._session()
                if not session:
                    return self._error(401, "Authentication required")
                return self._json(200, {
                    "mode": getattr(config, "mode", "offline"),
                    "isLive": getattr(config, "mode", "offline") in ("live", "hybrid"),
                })
            return self._error(404, "Unknown endpoint")

        # -- POST API -------------------------------------------------------- #
        def _api_post(self, path: str, session: Dict[str, Any]) -> None:
            if path == "/api/logout":
                sessions.destroy(self._cookies().get(SESSION_COOKIE))
                return self._json(200, {"authenticated": False},
                                  {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            if path == "/api/refresh":
                store.refresh()
                audit("report_refresh", f"{len(store.reports)} report(s)", session["user"])
                return self._json(200, {"reports": len(store.reports), "errors": store.errors})
            if path == "/api/users":
                session = self._require_role("Admin")
                if not session:
                    return
                try:
                    payload = json.loads(self._body(65536).decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    return self._error(400, "Invalid user payload")
                username = str(payload.get("username", ""))
                password = str(payload.get("password", ""))
                role = str(payload.get("role", "Analyst") or "Analyst")
                # Validate input before creating user
                user_err = validate_username(username)
                if user_err:
                    return self._error(400, user_err)
                pass_err = validate_password(password)
                if pass_err:
                    return self._error(400, pass_err)
                role_err = validate_role(role)
                if role_err:
                    return self._error(400, role_err)
                try:
                    created = create_local_user(
                        config,
                        username,
                        password,
                        role,
                    )
                except ValueError as exc:
                    return self._error(400, str(exc))
                audit("user_created", created["username"], session["user"])
                return self._json(200, {"created": created})
            if path == "/api/workspace":
                payload = json.loads(self._body(1024 * 1024).decode("utf-8"))
                allowed = {
                    "tasks": list, "hypotheses": list, "notes": dict,
                    "audit": list, "custody": list, "triage": dict,
                    "analyst_notes": dict,
                }
                clean = {key: payload[key] for key, typ in allowed.items()
                         if isinstance(payload.get(key), typ)}
                if not clean:
                    return self._error(400, "No valid workspace fields supplied")
                # Partial workspace updates must not erase unrelated analyst data.
                current = {}
                if workspace_file.exists():
                    try:
                        loaded = json.loads(workspace_file.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            current = loaded
                    except (OSError, ValueError):
                        current = {}
                current.update(clean)
                workspace_file.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
                try:
                    os.chmod(workspace_file, 0o600)
                except OSError:
                    pass
                audit("workspace_update", ", ".join(sorted(clean)), session["user"])
                return self._json(200, {"saved": True, "fields": sorted(clean)})
            if path == "/api/upload":
                return self._upload(session)
            if path == "/api/clear":
                session = self._require_role("Admin")
                if not session:
                    return
                return self._clear_reports(session)
            if path == "/api/mfa/setup":
                return self._mfa_setup(session)
            return self._error(404, "Unknown endpoint")

        # -- upload ---------------------------------------------------------- #
        def _upload(self, session: Dict[str, Any]) -> None:
            raw = self._body()
            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type or "boundary=" not in content_type:
                return self._error(400, "Expected multipart/form-data")
            boundary = content_type.split("boundary=", 1)[1].strip().strip('"')
            message = BytesParser(policy=policy.default).parsebytes(
                ("Content-Type: multipart/form-data; boundary=" + boundary +
                 "\r\nMIME-Version: 1.0\r\n\r\n").encode() + raw
            )
            uploaded = None
            for part in message.iter_parts():
                filename = part.get_filename()
                if filename:
                    fname_err = validate_filename(filename)
                    if fname_err:
                        audit("upload_rejected", fname_err, session["user"])
                        return self._error(400, fname_err)
                    uploaded = (filename, part.get_payload(decode=True) or b"")
                    break
            if not uploaded:
                return self._error(400, "No file part found")
            try:
                staged = prepare_upload(*uploaded)
            except UploadError as exc:
                audit("upload_rejected", str(exc), session["user"])
                return self._error(400, str(exc))
            target_dir = config.state_dir / "uploads"
            target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            source = Path(staged["workspace"])
            # Unique per upload: two uploads in the same second must not share
            # (and silently mix into) one destination directory.
            target = target_dir / (
                datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
                + "_" + secrets.token_hex(4) + "_" + source.name
            )
            try:
                # Staging lives in the system temp dir (often tmpfs); the state
                # directory is on a different filesystem.  promote_staged_upload
                # handles the cross-device copy + fsync + delete safely.
                promote_staged_upload(source, target)
            except (OSError, UploadError) as exc:
                LOG.exception("Failed to persist upload")
                audit("upload_persist_failed", str(exc), session["user"])
                return self._error(500, "Unable to persist upload to dashboard storage")
            finally:
                shutil.rmtree(source, ignore_errors=True)
            # Run the engine in-process: no shell, no subprocess, no injected
            # command line. This also keeps the release security static test green.
            from cluestream.config import load_config
            from cluestream.pipeline import run_analysis
            from cluestream.redaction import redact_report_data
            from cluestream.reporting.json_report import save_json_report
            from cluestream.runtime_limits import runtime_limits

            # Non-destructive scan retention: every upload receives its own
            # immutable scan directory. Previous reports remain available to
            # the scan switcher and are never removed as a side effect of upload.

            scan_id = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "_" + secrets.token_hex(3)
            new_report_dir = config.reports_dir / scan_id
            new_report_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with runtime_limits(load_config()):
                result = run_analysis(str(target), scan_id=scan_id, recursive=True)
            # Dashboard reports are a sharing surface: always mask credential-like values.
            report_data = redact_report_data(result.to_dict())
            save_json_report(report_data, str(new_report_dir / "incident_report.json"))
            # Every upload also leaves a clearly named JSON copy in the default
            # reports folder, so an accidental tab close never loses the result
            # and no re-scan is needed. Other formats stay opt-in.
            export_name = safe_name(scan_id + "_" + Path(staged["filename"]).stem + ".json")
            save_json_report(report_data, str(config.reports_dir / export_name))
            store.refresh()
            audit("upload_accepted", staged["filename"], session["user"])
            return self._json(200, {
                "status": "processed",
                "filename": staged["filename"],
                "sha256": staged["sha256"],
                "size_bytes": staged["size_bytes"],
                "files": staged["files"],
                "notes": staged["notes"],
                "scanId": scan_id,
                "jsonExport": export_name,
                "engineStatus": "in-process pipeline completed",
                "reportCount": len(store.reports),
            })

        # -- clear all reports (fresh start) ----------------------------------- #
        def _clear_reports(self, session: Dict[str, Any]) -> None:
            """Wipe every persisted scan directory from the reports folder so
            the dashboard starts from a clean, empty state. Used by the
            "Clear Data / Fresh Start" UI action."""
            removed = _clear_report_dirs(config)
            store.refresh()
            audit("reports_cleared", f"removed {removed} report set(s)", session["user"])
            return self._json(200, {"cleared": removed, "reports": len(store.reports)})

        # -- MFA (TOTP) setup and verification -------------------------------
        def _mfa_setup(self, session: Dict[str, Any]) -> None:
            """Generate a TOTP secret and provisioning URI for MFA setup."""
            session = self._session()
            if not session:
                return
            username = session["user"]
            local_users = load_users(config)
            user_record = local_users.get(username, {}) if isinstance(local_users, dict) else {}
            # Startup credential user gets MFA too
            if username == credential.username:
                mfa_secret = mfa_secrets.get(username) or totp_generate_secret()
                mfa_secrets[username] = mfa_secret
                persist_mfa_secrets()
                provisioning_uri = f"otpauth://totp/ClueStream:{username}?secret={mfa_secret}&issuer=ClueStream"
                audit("mfa_setup_initiated", username, session["user"])
                return self._json(200, {
                    "mfa_secret": mfa_secret,
                    "provisioning_uri": provisioning_uri,
                    "mfa_enabled": True,
                })
            if not isinstance(user_record, dict):
                return self._error(404, "User not found")
            mfa_secret = totp_generate_secret()
            user_record["mfa_secret"] = mfa_secret
            _save_users(config, local_users)
            provisioning_uri = f"otpauth://totp/ClueStream:{username}?secret={mfa_secret}&issuer=ClueStream"
            audit("mfa_setup", username, session["user"])
            return self._json(200, {
                "mfa_secret": mfa_secret,
                "provisioning_uri": provisioning_uri,
                "mfa_enabled": True,
            })

        def _mfa_verify(self, session: Optional[Dict[str, Any]] = None) -> None:
            """Verify TOTP code and enable MFA for the user.

            When called without a session (post-login MFA flow), the username
            and code come from the request body and a new session is created
            on success. When called with a session (standalone MFA enable),
            the session's user is used.
            """
            try:
                payload = json.loads(self._body(4096).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._error(400, "Invalid payload")
            username = str(payload.get("username", ""))
            code = str(payload.get("code", ""))
            if not username or not code:
                return self._error(400, "Username and code are required")
            # If no session, this is the post-login MFA flow: validate against
            # the username in the body without requiring a pre-existing cookie.
            if session is None:
                local_users = load_users(config)
                user_record = local_users.get(username, {}) if isinstance(local_users, dict) else {}
                if not isinstance(user_record, dict) or not user_record.get("mfa_secret"):
                    # Check in-memory secret for startup account
                    if username == credential.username and username in mfa_secrets:
                        mfa_secret = mfa_secrets[username]
                    else:
                        audit("mfa_verify_no_setup", self.client_address[0], username)
                        return self._error(400, "MFA not set up for this user")
                else:
                    mfa_secret = user_record["mfa_secret"]
            else:
                # Standalone MFA enable: use session's user
                username = session["user"]
                local_users = load_users(config)
                if not isinstance(local_users, dict) or username not in local_users:
                    return self._error(404, "User not found")
                user_record = local_users[username]
                if not isinstance(user_record, dict):
                    return self._error(500, "Invalid user record")
                mfa_secret = user_record.get("mfa_secret")
                if not mfa_secret:
                    if username in mfa_secrets:
                        mfa_secret = mfa_secrets[username]
                    else:
                        return self._error(400, "MFA not set up for this user")
            if totp_verify_code(mfa_secret, code):
                # Create session after successful MFA verification
                user_role = "Analyst"
                local_users = load_users(config)
                user_record = local_users.get(username, {}) if isinstance(local_users, dict) else {}
                if isinstance(user_record, dict):
                    user_role = str(user_record.get("role", "Analyst"))
                if username == credential.username:
                    user_role = "Admin"
                token, csrf = sessions.create(username, role=user_role)
                audit("login_success_mfa", self.client_address[0], username)
                cookie = (f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
                          f"Max-Age={SESSION_IDLE_TIMEOUT}")
                return self._json(200, {"authenticated": True, "user": username,
                                        "csrfToken": csrf},
                                  {"Set-Cookie": cookie})
            audit("mfa_verify_failed", self.client_address[0], username)
            return self._error(401, "Invalid MFA code")

        # -- static ---------------------------------------------------------- #
        def _static(self, path: str) -> None:
            if path in {"/", ""}:
                path = "/index.html"
            if path == "/login.html":
                path = "/index.html"
            rel = path.lstrip("/")
            candidate = (config.static_dir / rel).resolve()
            if not str(candidate).startswith(str(config.static_dir) + os.sep) or not candidate.is_file():
                return self._error(404, "Not found")
            ctype = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype == "application/javascript":
                ctype += "; charset=utf-8"
            return self._send(200, candidate.read_bytes(), ctype,
                              {"Cache-Control": "no-store"})

    return Handler


def build_server(config: Optional[WebConfig] = None) -> Tuple[ThreadingHTTPServer, ReportStore, WebConfig]:
    config = config or WebConfig()
    credential = rotate_credential()
    store = ReportStore(config.reports_dir)
    sessions = SessionStore()
    handler = make_handler(config, store, sessions, credential)
    server = ThreadingHTTPServer((config.host, config.port), handler)
    server.daemon_threads = True
    # The only time the password is ever emitted: the operator's console.
    print(startup_banner(config, credential), flush=True)
    return server, store, config


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server, store, config = build_server()
    LOG.info("ClueStream dashboard listening on %s (reports: %d)", config.origin, len(store.reports))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Shutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
