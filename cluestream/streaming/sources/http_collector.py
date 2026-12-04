"""HTTP log collector for ClueStream streaming ingestion (Phase 4).

Provides an HTTP endpoint that accepts POSTed log events in JSON format.
Designed for agents, forwarders, and applications that push logs to
ClueStream over HTTP.

Mode-gated: only operates in LIVE or HYBRID mode. Authentication is
mandatory for real deployments; a per-collector Bearer token is read from
a private token file (created 0600 on first start). Bind to loopback and
terminate TLS at a trusted reverse proxy when forwarders are remote.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from ...auth.validation import validate_event_payload_size
from ...mode import OperationMode, is_live

LOG = logging.getLogger(__name__)

__all__ = [
    "HTTPLogCollector",
    "LogCollectorHandler",
    "load_or_create_token",
    "resolve_collector_token",
    "rotate_token",
    "token_info",
]


# ── Token handling ────────────────────────────────────────────────────────────

def load_or_create_token(path: str | os.PathLike[str]) -> str:
    """Read a collector token, creating a 0600 file on first use.

    The token never appears in logs or CLI output. Refuses symlinks and
    tightens permissions on an existing file before reading it.
    """
    p = Path(path).expanduser()
    if p.is_symlink():
        raise ValueError("collector token file must not be a symlink")
    if p.exists():
        if not p.is_file():
            raise ValueError("collector token path is not a regular file")
        os.chmod(p, 0o600)
        token = p.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError("collector token file is empty")
        return token
    parent = p.parent if str(p.parent) not in ("", ".") else Path(".")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    token = secrets.token_urlsafe(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
    except BaseException:
        p.unlink(missing_ok=True)
        raise
    os.chmod(p, 0o600)
    return token


def resolve_collector_token(http_cfg: Dict[str, Any]) -> Optional[str]:
    """Resolve the configured token file; ``None`` means unauthenticated.

    Direct library callers may pass a token explicitly instead. The config
    validator rejects an enabled collector without a token file, so this
    helper is only permissive for callers that bypass configuration.
    """
    token_file = str(http_cfg.get("token_file") or "").strip()
    return load_or_create_token(token_file) if token_file else None


def rotate_token(path: str | os.PathLike[str]) -> Path:
    """Atomically replace a collector token. Returns the path, never the token."""
    p = Path(path).expanduser()
    if p.is_symlink():
        raise ValueError("collector token file must not be a symlink")
    parent = p.parent if str(p.parent) not in ("", ".") else Path(".")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    new_token = secrets.token_urlsafe(32)
    fd, tmp_name = tempfile.mkstemp(prefix=".cluestream-token-", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new_token + "\n")
        os.replace(tmp_name, p)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.chmod(p, 0o600)
    return p


def token_info(path: str | os.PathLike[str]) -> Dict[str, Any]:
    """Return non-sensitive metadata about a token file."""
    p = Path(path).expanduser()
    if not p.exists():
        return {"path": str(p), "exists": False}
    stat = p.stat()
    return {
        "path": str(p),
        "exists": True,
        "symlink": p.is_symlink(),
        "mode": oct(stat.st_mode & 0o777),
        "bytes": stat.st_size,
    }


# ── HTTP handler ──────────────────────────────────────────────────────────────

class LogCollectorHandler(BaseHTTPRequestHandler):
    """HTTP request handler for log collection."""

    callback: Optional[Callable[[Dict[str, Any]], None]] = None
    auth_token: Optional[str] = None
    rate_limiter: Any = None

    server_version = "ClueStreamLogCollector/1.0"
    protocol_version = "HTTP/1.1"

    def _authorized(self) -> bool:
        """Constant-time check of Bearer token or X-Collector-Token header."""
        if not self.auth_token:
            return True
        supplied = self.headers.get("Authorization", "") or self.headers.get("authorization", "")
        if supplied.startswith("Bearer "):
            supplied = supplied[7:].strip()
        else:
            supplied = (self.headers.get("X-Collector-Token", "")
                        or self.headers.get("x-collector-token", "")).strip()
        return bool(supplied) and hmac.compare_digest(supplied, self.auth_token)

    def _rate_limited(self) -> bool:
        if self.rate_limiter is None:
            return False
        try:
            allowed, _remaining = self.rate_limiter.is_allowed(
                f"{self.client_address[0]}:logs"
            )
            return not allowed
        except Exception:  # pragma: no cover - defensive
            LOG.exception("Collector rate limiter failed")
            return True

    def do_POST(self) -> None:  # noqa: N802
        from urllib.parse import urlparse
        parsed = urlparse(self.path)
        if parsed.path != "/api/v1/logs":
            self._send_json(404, {"error": "Unknown endpoint"})
            return

        if not self._authorized():
            self._send_json(401, {"error": "Collector token required or invalid"})
            return
        if self._rate_limited():
            self._send_json(429, {"error": "Too many requests"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return

        if length <= 0 or length > 64 * 1024 * 1024:
            self._send_json(400, {"error": "Request body too large or empty"})
            return

        body = self.rfile.read(length)

        # Validate payload size
        size_err = validate_event_payload_size(body)
        if size_err:
            self._send_json(400, {"error": size_err})
            return

        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if self.callback:
            try:
                self.callback(data)
            except Exception:  # pragma: no cover - defensive
                LOG.exception("HTTP log collector callback error")
                self._send_json(500, {"error": "Callback error"})
                return

        self._send_json(200, {"status": "ok"})

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        LOG.info("%s - %s", self.address_string(), format % args)


class HTTPLogCollector:
    """HTTP endpoint for receiving log events.

    Listens on a host/port and accepts POST /api/v1/logs with JSON
    event bodies. Passes each received event to a callback.

    Supports both single events and arrays of events. ``token`` (or a
    token file) enables Bearer authentication; ``rate_limiter`` is an
    optional ``APIRateLimiter`` instance for per-source throttling.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 9000,
        callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        mode: OperationMode = OperationMode.OFFLINE,
        token: Optional[str] = None,
        token_file: Optional[str] = None,
        rate_limiter: Any = None,
    ):
        if not is_live(mode):
            raise ValueError(
                f"HTTPLogCollector requires LIVE or HYBRID mode, got {mode.value}"
            )
        if token_file:
            token = load_or_create_token(token_file)
        if not token:
            LOG.warning(
                "HTTP log collector has no token; bind only to a trusted interface"
            )
        self.host = host
        self.port = port
        self.callback = callback
        self.mode = mode
        self.token = token
        self.rate_limiter = rate_limiter
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._server: Optional[ThreadingHTTPServer] = None
        self.events_received = 0
        self.errors = 0

    def start(self) -> None:
        """Start the HTTP log collector server thread."""
        if self.running:
            return
        self.running = True
        self._stop_event.clear()
        LogCollectorHandler.callback = self._handle_event
        LogCollectorHandler.auth_token = self.token
        LogCollectorHandler.rate_limiter = self.rate_limiter
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        LOG.info("HTTPLogCollector started: http://%s:%d/api/v1/logs",
                 self.host, self.port)

    def stop(self) -> None:
        """Stop the HTTP log collector."""
        self.running = False
        self._stop_event.set()
        # The run loop uses handle_request() with a short timeout, not
        # serve_forever(); calling shutdown() here would block forever.
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        if self._server:
            try:
                self._server.server_close()
            except OSError:
                pass
        LOG.info(
            "HTTPLogCollector stopped: %d events, %d errors",
            self.events_received, self.errors,
        )

    def _run(self) -> None:
        """Main server loop."""
        try:
            self._server = ThreadingHTTPServer((self.host, self.port), LogCollectorHandler)
            self._server.timeout = 1.0
            while self.running and not self._stop_event.is_set():
                self._server.handle_request()
        except OSError as exc:
            LOG.error("HTTP log collector socket error: %s", exc)
            self.errors += 1
        finally:
            if self._server:
                try:
                    self._server.server_close()
                except OSError:
                    pass

    def _handle_event(self, data: Dict[str, Any]) -> None:
        """Internal callback invoked by the HTTP handler.

        Forwarders send either an array or a wrapper with ``events``/``logs``
        /``records``; unwrap both so each real event reaches the detector.
        """
        events: Any
        if isinstance(data, list):
            events = data
        elif isinstance(data, dict):
            events = [data]
            for key in ("events", "logs", "records"):
                value = data.get(key)
                if isinstance(value, list):
                    events = value
                    break
        else:
            events = [data]
        for ev in events:
            try:
                if self.callback:
                    self.callback(ev)
                self.events_received += 1
            except Exception:  # pragma: no cover - defensive
                LOG.exception("Event callback error")
                self.errors += 1

    def stats(self) -> dict:
        """Return collector statistics (never includes the token)."""
        return {
            "host": self.host,
            "port": self.port,
            "running": self.running,
            "authenticated": bool(self.token),
            "events_received": self.events_received,
            "errors": self.errors,
        }
