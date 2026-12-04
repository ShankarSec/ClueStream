"""Asset registry for CLUESTREAM.

Tracks assets (hosts, users, IPs) across investigation runs, providing a
persistent view of entities observed in the environment. This enables
analysts to see historical context for assets appearing in new investigations.

Assets are stored in a JSON file and loaded/saved between analysis runs.
Each asset record tracks:
  - First/last seen timestamps
  - Observation count
  - Associated incidents/alerts
  - Source files where observed
  - Risk indicators (if any)
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class AssetRecord:
    """A single tracked asset."""
    asset_id: str
    asset_type: str  # "host", "user", "ip", "process"
    value: str       # The actual value (hostname, username, IP, etc.)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    observation_count: int = 0
    source_files: List[str] = field(default_factory=list)
    associated_incidents: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "AssetRecord":
        return cls(**d)


class AssetRegistry:
    """Persistent asset registry for tracking entities across investigations."""

    def __init__(self, storage_path: Optional[str] = None):
        self.storage_path = Path(storage_path) if storage_path else None
        self._assets: Dict[str, AssetRecord] = {}
        self._loaded = False

    def _load(self) -> None:
        """Load assets from storage file."""
        if self._loaded:
            return
        if self.storage_path and self.storage_path.exists():
            try:
                data = json.loads(self.storage_path.read_text(encoding="utf-8"))
                for aid, rec in data.items():
                    self._assets[aid] = AssetRecord.from_dict(rec)
            except (json.JSONDecodeError, OSError):
                self._assets = {}
        self._loaded = True

    def _save(self) -> None:
        """Save assets to storage file."""
        if not self.storage_path:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = {aid: rec.to_dict() for aid, rec in self._assets.items()}
        self.storage_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(str(self.storage_path), 0o600)

    def _asset_id(self, asset_type: str, value: str) -> str:
        """Generate a deterministic asset ID."""
        import hashlib
        raw = f"{asset_type}:{value.lower()}"
        return f"{asset_type}-{hashlib.sha256(raw.encode()).hexdigest()[:16]}"

    def register(
        self,
        asset_type: str,
        value: str,
        source_file: Optional[str] = None,
        incident_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AssetRecord:
        """Register or update an asset observation."""
        self._load()
        asset_id = self._asset_id(asset_type, value)
        now = timestamp or datetime.now(timezone.utc).isoformat()

        if asset_id in self._assets:
            rec = self._assets[asset_id]
            rec.observation_count += 1
            rec.last_seen = now
            if source_file and source_file not in rec.source_files:
                rec.source_files.append(source_file)
            if incident_id and incident_id not in rec.associated_incidents:
                rec.associated_incidents.append(incident_id)
            if metadata:
                rec.metadata.update(metadata)
        else:
            rec = AssetRecord(
                asset_id=asset_id,
                asset_type=asset_type,
                value=value,
                first_seen=now,
                last_seen=now,
                observation_count=1,
                source_files=[source_file] if source_file else [],
                associated_incidents=[incident_id] if incident_id else [],
                metadata=metadata or {},
            )
            self._assets[asset_id] = rec

        self._save()
        return rec

    def get(self, asset_id: str) -> Optional[AssetRecord]:
        """Get an asset by ID."""
        self._load()
        return self._assets.get(asset_id)

    def get_by_value(self, asset_type: str, value: str) -> Optional[AssetRecord]:
        """Get an asset by type and value."""
        self._load()
        asset_id = self._asset_id(asset_type, value.lower())
        return self._assets.get(asset_id)

    def list_assets(self, asset_type: Optional[str] = None) -> List[AssetRecord]:
        """List all assets, optionally filtered by type."""
        self._load()
        if asset_type:
            return [r for r in self._assets.values() if r.asset_type == asset_type]
        return list(self._assets.values())

    def search(self, query: str) -> List[AssetRecord]:
        """Search assets by value (case-insensitive substring match)."""
        self._load()
        q = query.lower()
        return [r for r in self._assets.values() if q in r.value.lower()]

    def update_risk_score(self, asset_id: str, score: float) -> None:
        """Update the risk score for an asset."""
        self._load()
        if asset_id in self._assets:
            self._assets[asset_id].risk_score = score
            self._save()

    def add_tag(self, asset_id: str, tag: str) -> None:
        """Add a tag to an asset."""
        self._load()
        if asset_id in self._assets:
            rec = self._assets[asset_id]
            if tag not in rec.tags:
                rec.tags.append(tag)
                self._save()

    def remove_tag(self, asset_id: str, tag: str) -> None:
        """Remove a tag from an asset."""
        self._load()
        if asset_id in self._assets:
            rec = self._assets[asset_id]
            if tag in rec.tags:
                rec.tags.remove(tag)
                self._save()

    def summary(self) -> Dict[str, Any]:
        """Get summary statistics."""
        self._load()
        by_type: Dict[str, int] = {}
        for rec in self._assets.values():
            by_type[rec.asset_type] = by_type.get(rec.asset_type, 0) + 1
        return {
            "total_assets": len(self._assets),
            "by_type": by_type,
            "high_risk": sum(1 for r in self._assets.values() if r.risk_score >= 65),
            "storage_path": str(self.storage_path) if self.storage_path else None,
        }