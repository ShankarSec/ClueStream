"""REST API server for ClueStream live mode.

Only starts when the operation mode is LIVE or HYBRID. Uses the Python
standard library only (consistent with the web dashboard). Provides
endpoints for analysis, alerts, IOCs, cases, and evidence.

Endpoints (all require authentication except /api/v1/health):
  POST   /api/v1/analyze     - Run detection on a batch of events
  POST   /api/v1/logs        - Ingest normalized/vendor log batches from forwarders
  GET    /api/v1/status      - Collector lifecycle and storage status
  GET    /api/v1/retention   - Active retention policy
  GET    /api/v1/raw-evidence - Sealed alert evidence metadata / decrypted record
  POST   /api/v1/maintenance/purge - Admin-only retention purge
  GET    /api/v1/alerts      - Retrieve stored alerts (paginated)
  GET    /api/v1/iocs        - Retrieve extracted IOCs
  POST   /api/v1/cases       - Create a new investigation case
  GET    /api/v1/cases       - List cases
  GET    /api/v1/cases/{id}  - Get a case by ID
  PATCH  /api/v1/cases/{id}  - Update a case
  POST   /api/v1/evidence    - Store evidence linked to a case
  GET    /api/v1/evidence    - List evidence
  GET    /api/v1/health      - Health check (no auth required)
"""
from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from ..config import load_config
from ..mode import OperationMode, detect_mode, is_live
from ..engine import create_engine
from .models import ErrorResponse
from .routes import ROUTES, Route
from .storage import InMemoryStorage
from .middleware.auth import extract_bearer_token, validate_session
from .middleware.cors import add_cors_headers, is_origin_allowed
from .middleware.rate_limit import (
    APIRateLimiter,
    get_api_rate_limiter,
    init_api_rate_limiter,
    is_rate_limited,
)
from .handlers.analysis import handle_analyze
from .handlers.ingest import handle_ingest
from .handlers.status import handle_status
from .handlers._persist import configure_from_config
from .handlers.raw_evidence import (
    handle_get_raw_evidence,
    handle_list_raw_evidence,
    handle_purge,
    handle_retention,
)
from .handlers.alerts import handle_alerts
from .handlers.iocs import handle_iocs
from .handlers.cases import (
    handle_create_case,
    handle_get_case,
    handle_list_cases,
    handle_update_case,
)
from .handlers.evidence import handle_store_evidence, handle_list_evidence

LOG = logging.getLogger(__name__)

__all__ = [
    "APIHandler",
    "start_api_server",
    "APIConfig",
]


class APIConfig:
    """Configuration for the API server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        mode: OperationMode = OperationMode.OFFLINE,
        cors_origins: Optional[List[str]] = None,
        rate_limit_requests: int = 100,
        rate_limit_window: int = 60,
    ):
        self.host = host
        self.port = port
        self.mode = mode
        self.cors_origins = cors_origins or []
        self.rate_limit_requests = rate_limit_requests
        self.rate_limit_window = rate_limit_window


class APIHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the ClueStream REST API."""

    server_version = "ClueStreamAPI/1.0"
    protocol_version = "HTTP/1.1"

    # Injected by the server factory
    storage: Any = None
    engine: Any = None
    sessions: Any = None
    config: APIConfig = None  # type: ignore[assignment]
    rate_limiter: Optional[APIRateLimiter] = None
    stream_manager: Any = None

    # ── Response helpers ──────────────────────────────────────────────

    def _send_json(
        self,
        status: int,
        payload: Any,
        origin: Optional[str] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers: Dict[str, str] = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body)),
            "Cache-Control": "no-store",
        }
        if origin:
            add_cors_headers(headers, origin=origin, allowed_origins=self.config.cors_origins)
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_error(self, status: int, message: str, origin: Optional[str] = None) -> None:
        self._send_json(status, ErrorResponse(message, status).to_dict(), origin=origin)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length <= 0:
            return b""
        if length > 64 * 1024 * 1024:
            raise ValueError("Request body too large")
        return self.rfile.read(length)

    def _parse_query(self) -> Dict[str, List[str]]:
        parsed = urlparse(self.path)
        return parse_qs(parsed.query)

    def _get_origin(self) -> Optional[str]:
        return self.headers.get("Origin") or self.headers.get("origin")

    # ── Routing ───────────────────────────────────────────────────────

    def _find_route(self, method: str, path: str) -> Optional[Tuple[Route, Dict[str, str]]]:
        for route in ROUTES:
            params = route.match(method, path)
            if params is not None:
                return route, params
        return None

    # ── HTTP methods ──────────────────────────────────────────────────

    def do_OPTIONS(self) -> None:  # noqa: N802
        origin = self._get_origin()
        # CORS preflight: respond regardless of auth
        headers: Dict[str, str] = {
            "Content-Length": "0",
            "Cache-Control": "no-store",
        }
        if origin and is_origin_allowed(origin, self.config.cors_origins):
            add_cors_headers(headers, origin=origin, allowed_origins=self.config.cors_origins)
        self.send_response(204)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        origin = self._get_origin()
        parsed = urlparse(self.path)
        path = parsed.path

        # Health check - no auth required
        if path == "/api/v1/health":
            stats = self.storage.stats() if self.storage else {}
            self._send_json(200, {"status": "ok", "mode": self.config.mode.value, **stats}, origin=origin)
            return

        # Rate limiting
        client_ip = self.client_address[0]
        allowed, remaining = is_rate_limited(client_ip, path, self.rate_limiter)
        if not allowed:
            self._send_error(429, "Too many requests", origin=origin)
            return

        # CORS check
        if origin and not is_origin_allowed(origin, self.config.cors_origins):
            self._send_error(403, "Origin not allowed", origin=origin)
            return

        match = self._find_route("GET", path)
        if match is None:
            self._send_error(404, "Unknown endpoint", origin=origin)
            return

        route, params = match

        # Mode check
        if route.requires_mode == "live" and not is_live(self.config.mode):
            self._send_error(403, "Endpoint not available in offline mode", origin=origin)
            return

        # Auth check
        if route.requires_auth:
            token = extract_bearer_token(self.headers)
            session = validate_session(token, self.sessions)
            if not session:
                self._send_error(401, "Authentication required", origin=origin)
                return
            self._api_session = session

        # Dispatch
        try:
            if route.handler is handle_status:
                result, status = handle_status(self.stream_manager, self.storage)
            elif route.handler is handle_retention:
                result, status = handle_retention(self.storage)
            elif route.handler is handle_list_raw_evidence:
                result, status = handle_list_raw_evidence(self._parse_query(), self.storage)
            elif route.handler is handle_get_raw_evidence:
                result, status = handle_get_raw_evidence(params["evidence_id"], self.storage)
            elif route.handler is handle_alerts:
                result, status = handle_alerts(self._parse_query(), self.storage)
            elif route.handler is handle_iocs:
                result, status = handle_iocs(self._parse_query(), self.storage)
            elif route.handler is handle_get_case:
                result, status = handle_get_case(params["case_id"], self.storage)
            elif route.handler is handle_list_cases:
                result, status = handle_list_cases(self._parse_query(), self.storage)
            elif route.handler is handle_list_evidence:
                result, status = handle_list_evidence(self._parse_query(), self.storage)
            else:
                result, status = ErrorResponse("Handler not implemented", 501).to_dict(), 501
            self._send_json(status, result, origin=origin)
        except Exception:  # pragma: no cover - defensive
            LOG.exception("GET %s failed", path)
            self._send_error(500, "Internal server error", origin=origin)

    def do_POST(self) -> None:  # noqa: N802
        origin = self._get_origin()
        parsed = urlparse(self.path)
        path = parsed.path

        # Rate limiting
        client_ip = self.client_address[0]
        allowed, remaining = is_rate_limited(client_ip, path, self.rate_limiter)
        if not allowed:
            self._send_error(429, "Too many requests", origin=origin)
            return

        # CORS check
        if origin and not is_origin_allowed(origin, self.config.cors_origins):
            self._send_error(403, "Origin not allowed", origin=origin)
            return

        match = self._find_route("POST", path)
        if match is None:
            self._send_error(404, "Unknown endpoint", origin=origin)
            return

        route, params = match

        # Mode check
        if route.requires_mode == "live" and not is_live(self.config.mode):
            self._send_error(403, "Endpoint not available in offline mode", origin=origin)
            return

        # Auth check
        if route.requires_auth:
            token = extract_bearer_token(self.headers)
            session = validate_session(token, self.sessions)
            if not session:
                self._send_error(401, "Authentication required", origin=origin)
                return
            self._api_session = session

        # Read body
        try:
            body_bytes = self._read_body()
        except ValueError as exc:
            self._send_error(400, str(exc), origin=origin)
            return

        # Some Admin endpoints (retention purge) intentionally take no body.
        if not body_bytes and route.handler is not handle_purge:
            self._send_error(400, "Request body is empty", origin=origin)
            return

        if body_bytes:
            try:
                body = json.loads(body_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_error(400, "Invalid JSON body", origin=origin)
                return
        else:
            body = {}

        # Dispatch
        try:
            if route.handler is handle_analyze:
                result, status = handle_analyze(body, self.engine, self.storage)
            elif route.handler is handle_ingest:
                result, status = handle_ingest(body, self.engine, self.storage)
            elif route.handler is handle_purge:
                session = getattr(self, "_api_session", None) or {}
                if str(session.get("role") or "") != "Admin":
                    result, status = ErrorResponse("Admin role required", 403).to_dict(), 403
                else:
                    result, status = handle_purge(self.storage)
            elif route.handler is handle_create_case:
                result, status = handle_create_case(body, self.storage)
            elif route.handler is handle_store_evidence:
                result, status = handle_store_evidence(body, self.storage)
            else:
                result, status = ErrorResponse("Handler not implemented", 501).to_dict(), 501
            self._send_json(status, result, origin=origin)
        except Exception:  # pragma: no cover - defensive
            LOG.exception("POST %s failed", path)
            self._send_error(500, "Internal server error", origin=origin)

    def do_PATCH(self) -> None:  # noqa: N802
        origin = self._get_origin()
        parsed = urlparse(self.path)
        path = parsed.path

        # Rate limiting
        client_ip = self.client_address[0]
        allowed, remaining = is_rate_limited(client_ip, path, self.rate_limiter)
        if not allowed:
            self._send_error(429, "Too many requests", origin=origin)
            return

        # CORS check
        if origin and not is_origin_allowed(origin, self.config.cors_origins):
            self._send_error(403, "Origin not allowed", origin=origin)
            return

        match = self._find_route("PATCH", path)
        if match is None:
            self._send_error(404, "Unknown endpoint", origin=origin)
            return

        route, params = match

        # Mode check
        if route.requires_mode == "live" and not is_live(self.config.mode):
            self._send_error(403, "Endpoint not available in offline mode", origin=origin)
            return

        # Auth check
        if route.requires_auth:
            token = extract_bearer_token(self.headers)
            session = validate_session(token, self.sessions)
            if not session:
                self._send_error(401, "Authentication required", origin=origin)
                return
            self._api_session = session

        # Read body
        try:
            body_bytes = self._read_body()
        except ValueError as exc:
            self._send_error(400, str(exc), origin=origin)
            return

        try:
            body = json.loads(body_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_error(400, "Invalid JSON body", origin=origin)
            return

        # Dispatch
        try:
            if route.handler is handle_update_case:
                result, status = handle_update_case(params["case_id"], body, self.storage)
            else:
                result, status = ErrorResponse("Handler not implemented", 501).to_dict(), 501
            self._send_json(status, result, origin=origin)
        except Exception:  # pragma: no cover - defensive
            LOG.exception("PATCH %s failed", path)
            self._send_error(500, "Internal server error", origin=origin)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        LOG.info("%s - %s", self.address_string(), format % args)


def create_storage(mode_cfg: Dict[str, Any]) -> Any:
    """Create the configured storage backend once, shared by API and collector."""
    backend_name = str(mode_cfg.get("live_storage_backend", "sqlite")).lower()
    if backend_name == "sqlite":
        from ..storage.sqlite_backend import SQLiteBackend
        storage = SQLiteBackend(str(mode_cfg.get("live_storage_path", "./cluestream_live.db")))
        storage.initialize()
        return storage
    return InMemoryStorage()


def start_api_server(
    host: Optional[str] = None,
    port: Optional[int] = None,
    mode: Optional[OperationMode] = None,
    sessions: Any = None,
    cors_origins: Optional[List[str]] = None,
    rate_limit_requests: int = 100,
    rate_limit_window: int = 60,
    storage: Any = None,
    stream_manager: Any = None,
) -> Optional[ThreadingHTTPServer]:
    """Start the REST API server.

    Only starts in LIVE or HYBRID mode. Returns the server instance, or
    None if the mode is OFFLINE (server not started).

    The server runs in the calling thread (serve_forever). Callers that
    want a background server should run this in a thread.
    """
    resolved_mode = detect_mode(mode.value if mode else None)

    if not is_live(resolved_mode):
        LOG.info("API server skipped: operation mode is %s (not live/hybrid)",
                 resolved_mode.value)
        return None

    cfg = load_config()
    configure_from_config(cfg)
    mode_cfg = cfg.get("mode", {})
    host = host if host is not None else str(mode_cfg.get("live_bind_host", "127.0.0.1"))
    port = int(port if port is not None else mode_cfg.get("live_bind_port", 8080))
    cors_origins = cors_origins or list(mode_cfg.get("live_cors_origins", []))

    api_config = APIConfig(
        host=host,
        port=port,
        mode=resolved_mode,
        cors_origins=cors_origins,
        rate_limit_requests=int(mode_cfg.get("live_rate_limit_requests", rate_limit_requests)),
        rate_limit_window=int(mode_cfg.get("live_rate_limit_window", rate_limit_window)),
    )

    # Initialize rate limiter
    init_api_rate_limiter(
        window_seconds=api_config.rate_limit_window,
        max_requests=api_config.rate_limit_requests,
    )

    # Create persistent SQLite storage when configured; fall back to InMemoryStorage.
    # The CLI may supply one shared instance so the HTTP collector can persist too.
    if storage is None:
        storage = create_storage(mode_cfg)

    # Create engine (live mode gets streaming detector)
    engine = create_engine(resolved_mode)

    # Inject dependencies into the handler class
    APIHandler.storage = storage
    APIHandler.engine = engine
    APIHandler.sessions = sessions
    APIHandler.config = api_config
    APIHandler.rate_limiter = get_api_rate_limiter()
    APIHandler.stream_manager = stream_manager

    server = ThreadingHTTPServer((host, port), APIHandler)
    server.daemon_threads = True

    LOG.info(
        "ClueStream API server listening on %s:%d (mode=%s)",
        host, port, resolved_mode.value,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("API server shutting down")
    finally:
        server.server_close()

    return server


def start_api_server_background(
    host: Optional[str] = None,
    port: Optional[int] = None,
    mode: Optional[OperationMode] = None,
    sessions: Any = None,
    cors_origins: Optional[List[str]] = None,
    rate_limit_requests: int = 100,
    rate_limit_window: int = 60,
    storage: Any = None,
    stream_manager: Any = None,
) -> Tuple[Optional[threading.Thread], Optional[ThreadingHTTPServer]]:
    """Start the API server in a background daemon thread.

    Returns (thread, server) or (None, None) if not in live mode.
    """
    resolved_mode = detect_mode(mode.value if mode else None)
    if not is_live(resolved_mode):
        return None, None

    server_ref: List[Optional[ThreadingHTTPServer]] = [None]

    def _run():
        server_ref[0] = start_api_server(
            host=host,
            port=port,
            mode=resolved_mode,
            sessions=sessions,
            cors_origins=cors_origins,
            rate_limit_requests=rate_limit_requests,
            rate_limit_window=rate_limit_window,
            storage=storage,
            stream_manager=stream_manager,
        )

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return thread, server_ref[0]
