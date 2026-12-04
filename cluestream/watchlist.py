"""IOC watchlist support.

Watchlists allow analysts to define indicators of interest (IPs, domains,
hashes, etc.) that are flagged when observed in ingested logs. This provides
an early-warning capability for known-bad or known-interesting indicators
without requiring full threat-intel feed integration.

Watchlist entries are loaded from config.yaml under the ``watchlist`` key::

    watchlist:
      ip_addresses:
        - "198.51.100.23"
        - "203.0.113.44"
      domains:
        - "evil-domain.example.com"
      sha256_hashes:
        - "a3f5c7d2e1b4f6a8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set



# Mapping from IOC category to watchlist config key
WATCHLIST_KEYS = {
    "ip_addresses": "ip_addresses",
    "domains": "domains",
    "urls": "urls",
    "emails": "emails",
    "md5_hashes": "md5_hashes",
    "sha1_hashes": "sha1_hashes",
    "sha256_hashes": "sha256_hashes",
    "windows_paths": "windows_paths",
    "registry_keys": "registry_keys",
    "hostnames": "hostnames",
    "processes": "processes",
    "usernames": "usernames",
    "filenames": "filenames",
}


class Watchlist:
    """In-memory watchlist of indicators to flag when observed."""

    def __init__(self, watchlist_cfg: Optional[Dict[str, Any]] = None):
        self._watchlist: Dict[str, Set[str]] = {key: set() for key in WATCHLIST_KEYS}
        self._enabled = bool(watchlist_cfg)
        if watchlist_cfg:
            for key, values in watchlist_cfg.items():
                if key in WATCHLIST_KEYS and isinstance(values, list):
                    for v in values:
                        self._watchlist[key].add(str(v).strip().lower())

    def is_enabled(self) -> bool:
        return self._enabled and any(len(v) > 0 for v in self._watchlist.values())

    def contains(self, ioc_type: str, value: str) -> bool:
        """Return True if ``value`` is on the watchlist for ``ioc_type``."""
        if not self._enabled:
            return False
        bucket = self._watchlist.get(ioc_type)
        if bucket is None:
            return False
        return str(value).strip().lower() in bucket

    def count(self) -> int:
        return sum(len(v) for v in self._watchlist.values())

    def summary(self) -> Dict[str, int]:
        return {k: len(v) for k, v in self._watchlist.items() if len(v) > 0}


def build_watchlist(config: Optional[Dict[str, Any]] = None) -> Watchlist:
    """Build a Watchlist from config."""
    cfg = config or {}
    wl_cfg = cfg.get("watchlist", {})
    return Watchlist(wl_cfg)


def apply_watchlist(
    iocs: Dict[str, Any],
    watchlist: Watchlist,
) -> Dict[str, Any]:
    """Augment IOC results with watchlist match information.

    Adds a ``watchlist`` key to each IOC detail record indicating whether
    the indicator is on the watchlist, and adds a ``watchlist_hits`` summary
    to the top-level result.
    """
    if not watchlist.is_enabled():
        return iocs

    ioc_details = iocs.get("ioc_details", {})
    watchlist_hits: List[Dict[str, Any]] = []

    for key, detail in ioc_details.items():
        if not isinstance(detail, dict):
            continue
        value = detail.get("value", "")
        # Use subtype (bucket name like "ip_addresses") for watchlist lookup,
        # since watchlist keys match ingestion bucket names, not IOC type codes.
        ioc_type = detail.get("subtype", "") or detail.get("type", "")
        if watchlist.contains(ioc_type, value):
            detail["watchlist_match"] = True
            watchlist_hits.append({
                "value": value,
                "type": detail.get("type", ""),
                "subtype": detail.get("subtype", ""),
                "occurrences": detail.get("occurrences", 0),
                "first_seen": detail.get("first_seen"),
            })
        else:
            detail["watchlist_match"] = False

    iocs["watchlist_hits"] = watchlist_hits
    iocs["watchlist_hit_count"] = len(watchlist_hits)
    iocs["watchlist_summary"] = watchlist.summary()

    return iocs
