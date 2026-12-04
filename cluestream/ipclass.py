"""
Unified, offline IP address classification (v4.0.0).

Both :mod:`cluestream.ioc` and :mod:`cluestream.source_intel` previously kept their
own special-network tables. This module is now the single source of truth.

Classification is purely structural (RFC 6890 / RFC 1918 / RFC 5737 / RFC 6598 /
RFC 6890 benchmarking / RFC 4193). It NEVER implies maliciousness: a documentation
or CGNAT address in a log is a scope observation, not a reputation verdict.
"""
from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any, Dict

_DOC_NETS = tuple(ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",   # IPv4 (RFC 5737)
))
_CGNAT_NETS = (ip_network("100.64.0.0/10"),)                # RFC 6598
_BENCHMARK_NETS = tuple(ip_network(n) for n in (
    "198.18.0.0/15",                                          # RFC 2544 / RFC 6890
))
_RFC1918_NETS = tuple(ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))
_IPV6_DOC_NETS = (ip_network("2001:db8::/32"),)             # RFC 3849
_IPV6_ULA_NETS = (ip_network("fc00::/7"),)                  # RFC 4193

# Canonical lowercase scopes used by both modules.
SCOPES = (
    "invalid", "unspecified", "loopback", "link_local", "multicast",
    "ipv4_mapped", "private", "ipv6_unique_local", "cgnat", "benchmark",
    "documentation", "reserved", "public", "unknown",
)


def _addr(value: Any):
    try:
        return ip_address(str(value).strip())
    except (ValueError, TypeError):
        return None


def classify_ip_scope(value: Any) -> str:
    """Return one canonical lowercase scope for an IPv4/IPv6 address."""
    addr = _addr(value)
    if addr is None:
        return "invalid"
    if addr.version == 6 and addr.ipv4_mapped is not None:
        # An IPv4-mapped address can denote a globally routable IPv4 host
        # (e.g. ::ffff:8.8.8.8). Classify the embedded address's scope instead
        # of lumping it into an opaque/reserved bucket. Special-purpose
        # embedded addresses keep the dedicated "ipv4_mapped" scope.
        embedded_scope = classify_ip_scope(addr.ipv4_mapped)
        return "public" if embedded_scope == "public" else "ipv4_mapped"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.version == 4:
        if any(addr in net for net in _DOC_NETS):
            return "documentation"
        if any(addr in net for net in _CGNAT_NETS):
            return "cgnat"
        if any(addr in net for net in _BENCHMARK_NETS):
            return "benchmark"
        if any(addr in net for net in _RFC1918_NETS):
            return "private"
    else:
        if any(addr in net for net in _IPV6_DOC_NETS):
            return "documentation"
        if any(addr in net for net in _IPV6_ULA_NETS):
            return "ipv6_unique_local"
    if addr.is_reserved:
        return "reserved"
    if addr.is_global:
        return "public"
    return "unknown"


def is_external_scope(scope: str) -> bool:
    """Scopes counted as 'external' for IOC scoring. Documentation ranges are included.
    This is a scope decision only and never a maliciousness judgment."""
    return scope in ("public", "documentation")


def classify_ip(value: Any) -> Dict[str, Any]:
    """Return a structured, provenance-safe classification record."""
    addr = _addr(value)
    scope = classify_ip_scope(value)
    return {
        "ip": str(addr) if addr is not None else str(value),
        "valid": addr is not None,
        "version": addr.version if addr is not None else None,
        "scope": scope,
        "is_global": (scope == "public") if addr is not None else None,
        "external": is_external_scope(scope),
        "malicious": "not_assessed",
        "notes": [
            "Structural scope from local address properties only; "
            "no reputation inferred and no network lookup performed."
        ],
    }


def legacy_ioc_label(scope: str) -> str:
    """Map a canonical scope to the historical IOC title-case label (backward compatibility)."""
    labels = {
        "invalid": "Invalid", "unspecified": "Reserved", "loopback": "Loopback",
        "link_local": "Link-Local", "multicast": "Multicast", "ipv4_mapped": "Reserved",
        "private": "Private", "ipv6_unique_local": "Private", "cgnat": "CGNAT",
        "benchmark": "Benchmark", "documentation": "Documentation",
        "reserved": "Reserved", "public": "Public", "unknown": "Reserved",
    }
    return labels.get(scope, "Reserved")
