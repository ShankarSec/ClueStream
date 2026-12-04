"""Route definitions for the ClueStream REST API.

Maps HTTP method + path patterns to handler functions. Routes support
path parameters enclosed in curly braces (e.g. /api/v1/cases/{case_id}).
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from .handlers.analysis import handle_analyze
from .handlers.ingest import handle_ingest
from .handlers.status import handle_status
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

__all__ = [
    "Route",
    "ROUTES",
]


class Route:
    """A single API route definition."""

    def __init__(
        self,
        method: str,
        path: str,
        handler: Callable,
        requires_auth: bool = True,
        requires_mode: str = "live",
    ):
        self.method = method.upper()
        self.path = path
        self.handler = handler
        self.requires_auth = requires_auth
        self.requires_mode = requires_mode
        # Compile path pattern with parameter support
        self._pattern = self._compile_pattern(path)

    @staticmethod
    def _compile_pattern(path: str) -> re.Pattern:
        """Convert a path like /api/v1/cases/{case_id} to a regex."""
        pattern = "^"
        segments = [s for s in path.split("/") if s]  # drop empty segments from leading/trailing slashes
        for segment in segments:
            if segment.startswith("{") and segment.endswith("}"):
                name = segment[1:-1]
                pattern += r"/(?P<" + name + r">[^/]+)"
            else:
                pattern += "/" + re.escape(segment)
        pattern += "$"
        return re.compile(pattern)

    def match(self, method: str, path: str) -> Optional[Dict[str, str]]:
        """Return path params if method and path match, else None."""
        if self.method != method.upper():
            return None
        m = self._pattern.match(path)
        if not m:
            return None
        return m.groupdict()


# All API routes. The server checks requires_auth and requires_mode
# before dispatching.
ROUTES: List[Route] = [
    # Analysis
    Route("POST", "/api/v1/analyze", handle_analyze,
          requires_auth=True, requires_mode="live"),
    Route("POST", "/api/v1/logs", handle_ingest,
          requires_auth=True, requires_mode="live"),
    # Status and Phase 5 retention vault
    Route("GET", "/api/v1/status", handle_status,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/retention", handle_retention,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/raw-evidence", handle_list_raw_evidence,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/raw-evidence/{evidence_id}", handle_get_raw_evidence,
          requires_auth=True, requires_mode="live"),
    Route("POST", "/api/v1/maintenance/purge", handle_purge,
          requires_auth=True, requires_mode="live"),
    # Alerts
    Route("GET", "/api/v1/alerts", handle_alerts,
          requires_auth=True, requires_mode="live"),
    # IOCs
    Route("GET", "/api/v1/iocs", handle_iocs,
          requires_auth=True, requires_mode="live"),
    # Cases
    Route("POST", "/api/v1/cases", handle_create_case,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/cases", handle_list_cases,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/cases/{case_id}", handle_get_case,
          requires_auth=True, requires_mode="live"),
    Route("PATCH", "/api/v1/cases/{case_id}", handle_update_case,
          requires_auth=True, requires_mode="live"),
    # Evidence
    Route("POST", "/api/v1/evidence", handle_store_evidence,
          requires_auth=True, requires_mode="live"),
    Route("GET", "/api/v1/evidence", handle_list_evidence,
          requires_auth=True, requires_mode="live"),
]
