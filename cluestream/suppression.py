"""Config-driven allowlists: known scanners, service accounts, internal ranges.

``config.yaml``::

    suppression:
      source_ips: ["10.20.0.0/16", "192.0.2.50"]     # alerts whose source IP is inside are suppressed
      usernames: ["svc_backup", "nessus"]            # case-insensitive
      hostnames: ["scanner-01"]
      alert_types: ["WHOAMI_EXECUTION"]              # drop this alert type everywhere (use sparingly)
      rules:                                         # all conditions inside one rule must match
        - alert_type: PORT_SCAN
          source_ips: ["198.51.100.7"]
          reason: "Quarterly authorised vulnerability scan"
      allow_critical: false                          # CRITICAL alerts are never suppressed unless this is true

Suppressed alerts are removed from the results but listed - with the reason - in the report and in
``detection_metrics.suppression`` so nothing disappears silently.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_LISTED = 100


def _nets(values: Iterable[Any]) -> List[Any]:
    out = []
    for v in values or []:
        try:
            out.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return out


def _in(ip: Optional[str], nets: List[Any]) -> bool:
    if not ip or not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return any(addr in n for n in nets if n.version == addr.version)


def validate(cfg: Dict[str, Any]) -> None:
    from .config import ConfigError
    sup = cfg.get("suppression", {})
    if not isinstance(sup, dict):
        raise ConfigError("suppression must be a mapping")
    for key in ("source_ips", "usernames", "hostnames", "alert_types"):
        v = sup.get(key, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ConfigError(f"suppression.{key} must be a list of strings")
    for key in ("source_ips",):
        for x in sup.get(key, []):
            try:
                ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise ConfigError(f"suppression.{key}: {x!r} is not an IP address or CIDR range")
    rules = sup.get("rules", [])
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise ConfigError("suppression.rules must be a list of mappings")
    for i, r in enumerate(rules):
        if not (r.get("alert_type") or r.get("source_ips") or r.get("usernames") or r.get("hostnames")):
            raise ConfigError(f"suppression.rules[{i}] needs at least one condition")
        for x in r.get("source_ips", []) or []:
            try:
                ipaddress.ip_network(str(x), strict=False)
            except ValueError:
                raise ConfigError(f"suppression.rules[{i}].source_ips: {x!r} is not an IP address or CIDR range")
    if not isinstance(sup.get("allow_critical", False), bool):
        raise ConfigError("suppression.allow_critical must be true or false")


def apply_suppression(alerts: List[Dict], cfg: Optional[Dict[str, Any]]) -> Tuple[List[Dict], Dict[str, Any]]:
    sup = (cfg or {}).get("suppression") or {}
    active = any(sup.get(k) for k in ("source_ips", "usernames", "hostnames", "alert_types", "rules"))
    info: Dict[str, Any] = {"active": bool(active), "suppressed_count": 0, "items": []}
    if not active:
        return alerts, info
    g_nets = _nets(sup.get("source_ips"))
    g_users = {str(u).lower() for u in sup.get("usernames", [])}
    g_hosts = {str(h).lower() for h in sup.get("hostnames", [])}
    g_types = {str(t) for t in sup.get("alert_types", [])}
    rules = [(r, _nets(r.get("source_ips")), {str(u).lower() for u in r.get("usernames", []) or []},
              {str(h).lower() for h in r.get("hostnames", []) or []}) for r in sup.get("rules", [])]
    allow_critical = bool(sup.get("allow_critical", False))
    kept: List[Dict] = []
    for a in alerts:
        reason = None
        if a.get("severity") != "CRITICAL" or allow_critical:
            ip, user, host = a.get("source_ip"), str(a.get("username") or "").lower(), str(a.get("hostname") or "").lower()
            if _in(ip, g_nets):
                reason = f"source IP {ip} is allowlisted"
            elif user and user in g_users:
                reason = f"account {a.get('username')} is allowlisted"
            elif host and host in g_hosts:
                reason = f"host {a.get('hostname')} is allowlisted"
            elif a.get("alert_type") in g_types:
                reason = f"alert type {a.get('alert_type')} is allowlisted"
            else:
                for r, nets, users, hosts in rules:
                    if r.get("alert_type") and r["alert_type"] != a.get("alert_type"):
                        continue
                    if nets and not _in(ip, nets):
                        continue
                    if users and user not in users:
                        continue
                    if hosts and host not in hosts:
                        continue
                    reason = str(r.get("reason") or "matched a suppression rule")
                    break
        if reason:
            info["suppressed_count"] += 1
            if len(info["items"]) < MAX_LISTED:
                info["items"].append({"alert_id": a.get("alert_id"), "alert_type": a.get("alert_type"), "severity": a.get("severity"),
                                      "source_ip": a.get("source_ip"), "username": a.get("username"), "hostname": a.get("hostname"),
                                      "reason": reason})
        else:
            kept.append(a)
    return kept, info
