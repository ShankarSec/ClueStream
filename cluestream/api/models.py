"""API request/response models for ClueStream live mode.

All models are plain dataclasses/dicts so the API layer has no external
dependencies beyond the Python standard library. These models are shared
between handlers and the server for serializing/deserializing JSON.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Request models ───────────────────────────────────────────────────────────

@dataclass
class AnalyzeRequest:
    """POST /api/v1/analyze request body."""
    events: List[Dict[str, Any]] = field(default_factory=list)
    detection: Optional[Dict[str, Any]] = None
    mode: str = "live"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AnalyzeRequest":
        return cls(
            events=data.get("events", []) or [],
            detection=data.get("detection"),
            mode=str(data.get("mode", "live")),
        )


@dataclass
class CaseCreateRequest:
    """POST /api/v1/cases request body."""
    title: str = ""
    description: str = ""
    severity: str = "MEDIUM"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CaseCreateRequest":
        return cls(
            title=str(data.get("title", "")),
            description=str(data.get("description", "")),
            severity=str(data.get("severity", "MEDIUM")),
        )


@dataclass
class CaseUpdateRequest:
    """PATCH /api/v1/cases/{id} request body."""
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CaseUpdateRequest":
        return cls(
            title=data.get("title"),
            description=data.get("description"),
            status=data.get("status"),
            severity=data.get("severity"),
        )


# ── Response models ──────────────────────────────────────────────────────────

@dataclass
class AnalyzeResponse:
    """POST /api/v1/analyze response body."""
    alerts: List[Dict[str, Any]] = field(default_factory=list)
    count: int = 0
    status: str = "success"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AlertResponse:
    """GET /api/v1/alerts response body."""
    alerts: List[Dict[str, Any]] = field(default_factory=list)
    count: int = 0
    offset: int = 0
    limit: int = 100

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IOCResponse:
    """GET /api/v1/iocs response body."""
    iocs: List[Dict[str, Any]] = field(default_factory=list)
    count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CaseResponse:
    """Case CRUD response body."""
    id: str
    title: str
    description: str
    status: str
    severity: str
    created_at: str
    updated_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ErrorResponse:
    """Standard error response body."""
    error: str
    status: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


__all__ = [
    "AnalyzeRequest",
    "AnalyzeResponse",
    "CaseCreateRequest",
    "CaseUpdateRequest",
    "AlertResponse",
    "IOCResponse",
    "CaseResponse",
    "ErrorResponse",
    "_now_iso",
]
