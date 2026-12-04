"""Shared persistence helpers for live analysis and ingest handlers.

The live database deliberately stores only *results* (alerts, alert-linked
IOCs, cases, evidence) - raw events are analysed and discarded. These
helpers are the single place where that policy is enforced.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ...ioc import extract_iocs
from ...storage.evidence_vault import load_or_create_key

__all__ = [
    "RetentionPolicy",
    "configure_retention",
    "configure_from_config",
    "current_retention",
    "persist_alerts",
    "persist_alert_iocs",
    "persist_alert_entities",
    "persist_results",
    "MAX_STORED_IOCS",
]

MAX_STORED_IOCS = 500


@dataclass(frozen=True)
class RetentionPolicy:
    """Optional expiring vault for alert-linked raw evidence.

    ``alert_evidence_hours = 0`` means the strict "results only" policy:
    raw events are never written to disk.
    """

    alert_evidence_hours: int = 0
    max_events_per_alert: int = 25
    vault_key: Optional[bytes] = None

    @property
    def enabled(self) -> bool:
        return self.alert_evidence_hours > 0 and self.vault_key is not None


_POLICY = RetentionPolicy()


def configure_retention(policy: RetentionPolicy) -> None:
    """Set the process-wide retention policy (single-process API/collector)."""
    global _POLICY
    _POLICY = policy


def current_retention() -> RetentionPolicy:
    """Return the active retention policy."""
    return _POLICY


def configure_from_config(cfg: Dict[str, Any]) -> RetentionPolicy:
    """Build and install the retention policy from a loaded config dict."""
    ret = ((cfg or {}).get("storage") or {}).get("retention") or {}
    try:
        hours = max(0, int(ret.get("alert_evidence_hours", 0) or 0))
        max_events = max(1, int(ret.get("max_events_per_alert", 25) or 25))
    except (TypeError, ValueError):
        hours, max_events = 0, 25
    key_file = str(ret.get("vault_key_file") or "").strip()
    key = load_or_create_key(key_file) if hours > 0 and key_file else None
    policy = RetentionPolicy(hours, max_events, key)
    configure_retention(policy)
    return policy


def persist_alerts(alerts: List[Dict[str, Any]], storage: Any) -> List[str]:
    """Store each alert once, plus optional expiring raw evidence."""
    ids: List[str] = []
    if storage is None:
        return ids
    policy = current_retention()
    for alert in alerts or []:
        try:
            alert_id = storage.store_alert(alert)
        except Exception:  # pragma: no cover - defensive
            # One malformed alert must not discard the rest of the batch.
            continue
        ids.append(alert_id)
        if policy.enabled:
            try:
                events = alert.get("evidence_events") or []
                payload = {
                    "alert_type": alert.get("alert_type"),
                    "alert_id": alert_id,
                    "name": alert.get("name"),
                    "events": events[: policy.max_events_per_alert],
                }
                storage.store_raw_evidence(
                    alert_id, payload, policy.alert_evidence_hours, policy.vault_key
                )
            except Exception:  # pragma: no cover - defensive
                # Vault failure never loses the alert itself.
                continue
    return ids


def persist_alert_iocs(
    events: List[Any],
    alerts: List[Dict[str, Any]],
    storage: Any,
    limit: int = MAX_STORED_IOCS,
) -> int:
    """Store only IOCs that are linked to at least one alert.

    This is the "malicious only" rule: passive observations extracted from
    normal traffic are never written to the live database.
    """
    if storage is None or not events:
        return 0
    try:
        extracted = extract_iocs(events, alerts or [])
    except Exception:  # pragma: no cover - defensive
        return 0
    stored = 0
    for detail in (extracted.get("ioc_details") or {}).values():
        if not detail.get("alert_linked"):
            continue
        value = str(detail.get("value") or "").strip()
        if not value:
            continue
        try:
            storage.store_ioc({
                "type": detail.get("type") or "unknown",
                "value": value,
                "severity": "MEDIUM",
                "confidence": 0,
                "source": detail.get("subtype") or "analysis",
            })
        except Exception:  # pragma: no cover - defensive
            continue
        stored += 1
        if stored >= max(1, int(limit)):
            break
    return stored


def persist_alert_entities(
    alerts: List[Dict[str, Any]],
    storage: Any,
    limit: int = MAX_STORED_IOCS,
) -> int:
    """Store IOC entities taken directly from alerts (streaming path).

    Raw events are unavailable at streaming alert time, so alert fields are
    the only source. Every stored value is therefore alert-derived.
    """
    if storage is None:
        return 0
    seen: set = set()
    stored = 0
    for alert in alerts or []:
        for key, ioc_type in (("source_ip", "ip"), ("dest_ip", "ip"),
                              ("username", "username"), ("hostname", "hostname")):
            value = str(alert.get(key) or "").strip()
            if not value or value in seen:
                continue
            seen.add(value)
            try:
                storage.store_ioc({
                    "type": ioc_type,
                    "value": value,
                    "severity": str(alert.get("severity") or "MEDIUM"),
                    "confidence": int(alert.get("confidence") or 0),
                    "source": "alert:" + str(alert.get("alert_type") or "UNKNOWN"),
                })
            except Exception:  # pragma: no cover - defensive
                continue
            stored += 1
            if stored >= max(1, int(limit)):
                return stored
    return stored


def persist_results(
    events: List[Any],
    alerts: List[Dict[str, Any]],
    storage: Any,
) -> Dict[str, int]:
    """Persist a batch of results. Returns counts for the response."""
    alert_ids = persist_alerts(alerts, storage)
    ioc_count = persist_alert_iocs(events, alerts, storage)
    return {"alerts_stored": len(alert_ids), "iocs_stored": ioc_count}
