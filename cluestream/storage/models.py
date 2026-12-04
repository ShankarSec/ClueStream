"""Data models for ClueStream storage layer (Phase 5).

Plain dataclasses representing persisted entities. Used for type safety
and serialization/deserialization between storage backends and API handlers.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Optional
from datetime import datetime, timezone


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class StoredAlert:
    """A persisted detection alert."""
    id: str
    alert_type: str
    name: str
    severity: str
    confidence: int
    description: str
    timestamp: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    mitre_attack: Optional[str] = None
    raw_data: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "StoredAlert":
        return cls(
            id=str(row["id"]),
            alert_type=str(row.get("alert_type", "UNKNOWN")),
            name=str(row.get("name", "Untitled Alert")),
            severity=str(row.get("severity", "MEDIUM")),
            confidence=int(row.get("confidence", 0)),
            description=str(row.get("description", "")),
            timestamp=str(row.get("timestamp", "")),
            source_ip=row.get("source_ip"),
            username=row.get("username"),
            mitre_attack=row.get("mitre_attack"),
            raw_data=json_loads(row.get("raw_data", "{}")),
            created_at=str(row.get("created_at", "")),
        )


@dataclass
class StoredIOC:
    """A persisted indicator of compromise."""
    id: str
    type: str
    value: str
    severity: str
    confidence: int
    source: Optional[str] = None
    created_at: str = field(default_factory=_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "StoredIOC":
        return cls(
            id=str(row["id"]),
            type=str(row.get("type", "unknown")),
            value=str(row.get("value", "")),
            severity=str(row.get("severity", "MEDIUM")),
            confidence=int(row.get("confidence", 0)),
            source=row.get("source"),
            created_at=str(row.get("created_at", "")),
        )


@dataclass
class StoredCase:
    """A persisted investigation case."""
    id: str
    title: str
    description: str
    status: str
    severity: str
    created_at: str
    updated_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "StoredCase":
        return cls(
            id=str(row["id"]),
            title=str(row.get("title", "")),
            description=str(row.get("description", "")),
            status=str(row.get("status", "open")),
            severity=str(row.get("severity", "MEDIUM")),
            created_at=str(row.get("created_at", "")),
            updated_at=str(row.get("updated_at", "")),
        )


@dataclass
class StoredEvidence:
    """A persisted evidence record linked to a case."""
    id: str
    case_id: str
    filename: str
    sha256: str
    description: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "StoredEvidence":
        return cls(
            id=str(row["id"]),
            case_id=str(row.get("case_id", "")),
            filename=str(row.get("filename", "")),
            sha256=str(row.get("sha256", "")),
            description=str(row.get("description", "")),
            created_at=str(row.get("created_at", "")),
        )


def json_loads(value: str) -> Dict[str, Any]:
    """Safely parse a JSON string, returning {} on failure."""
    import json
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return {}


__all__ = [
    "StoredAlert",
    "StoredIOC",
    "StoredCase",
    "StoredEvidence",
    "json_loads",
    "_now_iso",
]
