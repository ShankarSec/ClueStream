"""
Phase 3 — bounded caches for correlation/attack-chain helpers.

All keys are deterministic, immutable tuples of canonical string values (or None).
No mutable alert dict/list is ever used as a cache key. Caches are bounded with
``lru_cache`` and cleared at the start of every analysis run.
"""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, FrozenSet, Optional, Tuple

MAX_CACHE_SIZE = 65536


def _kv(value: Any) -> Optional[str]:
    """Immutable, deterministic cache component. Falsy values map to None."""
    if not value:
        return None
    return str(value)


def timestamp_key(alert: dict) -> tuple:
    return (_kv(alert.get("first_seen")), _kv(alert.get("last_seen")), _kv(alert.get("timestamp")))


@lru_cache(maxsize=MAX_CACHE_SIZE)
def _parsed_timestamps(first: Optional[str], last: Optional[str], stamp: Optional[str]) -> tuple:
    out = []
    for value in (first, last, stamp):
        if not value:
            continue
        try:
            s = str(value)
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            out.append(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))
        except (ValueError, TypeError):
            continue
    return tuple(out)


def parsed_timestamps(alert: dict) -> tuple:
    """Same normalization as the original ``correlation._all_timestamps``."""
    return _parsed_timestamps(*timestamp_key(alert))


def entity_key(alert: dict) -> tuple:
    targeted = tuple(sorted(_kv(x) or "" for x in (alert.get("targeted_accounts") or [])))
    affected = tuple(sorted(_kv(x) or "" for x in (alert.get("affected_hosts") or [])))
    return (_kv(alert.get("source_ip")), _kv(alert.get("dest_ip")),
            _kv(alert.get("username")), _kv(alert.get("successful_username")),
            targeted, _kv(alert.get("hostname")), affected)


@lru_cache(maxsize=MAX_CACHE_SIZE)
def entity_set(key: tuple) -> Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]:
    """Canonical IPs/users/hosts from an immutable key, using the original canonicalizers."""
    from .correlation import _canonical_host, _canonical_ip, _canonical_user

    src, dst, user, successful, targeted, host, affected = key
    ips, users, hosts = set(), set(), set()
    for value in (src, dst):
        canonical = _canonical_ip(value)
        if canonical:
            ips.add(canonical)
    for value in (user, successful, *targeted):
        canonical = _canonical_user(value)
        if canonical:
            users.add(canonical)
    for value in (host, *affected):
        canonical = _canonical_host(value)
        if canonical:
            hosts.add(canonical)
    return frozenset(ips), frozenset(users), frozenset(hosts)


def clear() -> None:
    _parsed_timestamps.cache_clear()
    entity_set.cache_clear()
