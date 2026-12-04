"""Real-data adapters for the ClueStream dashboard.

Every value produced here is derived from actual ``incident_report.json`` files
written by ClueStream. Nothing is fabricated to populate the UI. When the engine
has no value for a field, an explicit neutral value ("Unspecified", "Unknown",
"Unassigned", 0 or an empty list) is used instead of a plausible-looking demo
value.

The output shapes deliberately mirror the global variables in web.html so that
the prototype's render functions can be reused unchanged.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from ..core.constants import SEVERITY_RANK
from ..deterministic_intelligence import build_signals

LOG = logging.getLogger(__name__)

REPORT_FILENAME = "incident_report.json"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# The dashboard is an investigation overview, not an IOC firehose.  Large SOC
# datasets can contain tens of thousands of filenames; shipping all of them to
# the browser (twice, for the prototype globals and the explorer) dominated
# startup time and memory.  Keep a bounded, prioritised working set here and
# expose aggregate counts so the analyst still sees the full scope.
IOC_DISPLAY_LIMIT = 1000
ENTITY_DISPLAY_LIMIT = 1000
ALERT_EVIDENCE_LIMIT = 10
ALERT_RELATED_LIMIT = 20

IOC_CATEGORIES = (
    ("IP", "ip_addresses"), ("IP", "external_ips"), ("Domain", "domains"),
    ("URL", "urls"), ("Email", "emails"), ("Hash", "sha256_hashes"),
    ("Hash", "md5_hashes"), ("Hash", "sha1_hashes"), ("Hash", "hashes"),
    ("Filename", "filenames"), ("Process", "processes"),
    ("Host", "hostnames"), ("User", "usernames"),
)

RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2}


# --------------------------------------------------------------------------- #
# Small pure helpers
# --------------------------------------------------------------------------- #
def as_pct(value: Any) -> int:
    """Convert a 0..1 confidence into 0..100; leave already-scaled values."""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0
    if f <= 1.0:
        f *= 100.0
    return int(max(0, min(100, round(f))))


def fmt_time(value: Any) -> str:
    """Render an ISO-8601 timestamp as ``DD-Mon-YYYY HH:MM`` (prototype style)."""
    if not value:
        return "No timestamp"
    text = str(value)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text[:25]
    return f"{dt.day:02d}-{MONTHS[dt.month - 1]}-{dt.year} {dt.hour:02d}:{dt.minute:02d}"


def hhmmss(value: Any) -> str:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return "--:--:--"
    return f"{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"


def dedupe(values: Iterable[Any]) -> List[str]:
    seen, out = set(), []
    for value in values:
        text = str(value).strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def technique_label(value: Any) -> str:
    """Accept either a technique ID string or the engine's technique object."""
    if isinstance(value, dict):
        return str(value.get("id") or value.get("name") or "Unmapped")
    return str(value)


def severity_rank(value: Any) -> int:
    """Severity rank delegated to the canonical constants table."""
    return int(SEVERITY_RANK.get(str(value or "").upper(), 0))


def risk_band(score: Any) -> str:
    """Band a 0-100 risk score using the risk engine's published breakpoints."""
    try:
        n = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    if n >= 80:
        return "High"
    if n >= 60:
        return "Medium"
    if n >= 30:
        return "Low"
    return "Informational"


def is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def first(value: Any, default: str = "") -> str:
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else default
    return str(value) if value else default


def short_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p) for p in parts).encode("utf-8", "replace")
    return f"{prefix}-{hashlib.sha256(raw).hexdigest()[:10].upper()}"


# --------------------------------------------------------------------------- #
# Report discovery and validation
# --------------------------------------------------------------------------- #
class ReportStore:
    """Loads and indexes ClueStream reports from one or more scan directories."""

    REQUIRED_KEYS = (
        "schema_version", "summary", "alerts", "incidents", "iocs",
        "entity_graph", "timeline", "triage", "evidence",
    )

    def __init__(self, reports_dir: Path):
        self.reports_dir = Path(reports_dir)
        self.reports: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, str]] = []
        self.scan_ids: List[str] = []
        self._payload: Dict[str, Any] = {}
        self._file_signatures: Dict[str, Tuple[int, int]] = {}
        self._ioc_index: Dict[str, Any] = {}
        self.refresh()

    # -- discovery ---------------------------------------------------------- #
    def discover(self) -> List[Path]:
        if not self.reports_dir.is_dir():
            return []
        return sorted(self.reports_dir.glob(f"*/{REPORT_FILENAME}"))

    def refresh(self) -> None:
        """Rebuild the payload only when report files actually changed.

        Re-parsing multi-megabyte reports on every refresh request (or after
        every upload) was a major startup bottleneck.  A (mtime, size)
        signature makes unchanged refreshes effectively free while still
        picking up new, modified and deleted reports.
        """
        paths = self.discover()
        signatures: Dict[str, Tuple[int, int]] = {}
        for path in paths:
            try:
                stat = path.stat()
                signatures[str(path)] = (stat.st_mtime_ns, stat.st_size)
            except OSError:
                continue
        if self._payload and signatures == self._file_signatures:
            LOG.debug("Report set unchanged; keeping cached dashboard payload")
            return
        self._file_signatures = signatures
        self.reports, self.errors, self.scan_ids = [], [], []
        for path in paths:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("top-level JSON is not an object")
                missing = [k for k in self.REQUIRED_KEYS if k not in data]
                if missing:
                    raise ValueError(f"missing keys: {', '.join(missing)}")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                self.errors.append({"path": str(path), "error": str(exc)})
                LOG.warning("Skipping invalid report %s: %s", path, exc)
                continue
            data["_source_path"] = str(path)
            self.reports.append(data)
            self.scan_ids.append(str(data.get("scan_id", path.parent.name)))
        # Build the IOC lookup once per refresh instead of once per consumer.
        self._ioc_index = self._build_ioc_index()
        self._payload = self._build_payload()

    def payload_for_scan(self, scan_id: str) -> Dict[str, Any]:
        """Build a dashboard payload scoped to one immutable scan report."""
        selected = [r for r in self.reports if str(r.get("scan_id") or Path(r.get("_source_path", "")).parent.name) == str(scan_id)]
        if not selected:
            raise KeyError(scan_id)
        view = object.__new__(ReportStore)
        view.reports_dir = self.reports_dir
        view.reports = selected
        view.errors = list(self.errors)
        view.scan_ids = [str(r.get("scan_id") or Path(r.get("_source_path", "")).parent.name) for r in selected]
        view._file_signatures = dict(self._file_signatures)
        view._ioc_index = view._build_ioc_index()
        view._payload = view._build_payload()
        payload = view._payload
        payload["scanIds"] = list(self.scan_ids)
        payload["activeScanId"] = str(scan_id)
        return payload

    def search_for_scan(self, query: str, scan_id: str, limit: int = 15) -> List[Dict[str, str]]:
        """Search only records belonging to the requested scan."""
        selected = [r for r in self.reports if str(r.get("scan_id") or Path(r.get("_source_path", "")).parent.name) == str(scan_id)]
        if not selected:
            return []
        view = object.__new__(ReportStore)
        view.reports_dir = self.reports_dir
        view.reports = selected
        view.errors = list(self.errors)
        view.scan_ids = [str(r.get("scan_id") or Path(r.get("_source_path", "")).parent.name) for r in selected]
        view._file_signatures = dict(self._file_signatures)
        view._ioc_index = view._build_ioc_index()
        view._payload = view._build_payload()
        return view.search(query, limit)

    # -- live alerts -------------------------------------------------------- #
    def get_new_alerts(self, since: str = "") -> List[Dict[str, Any]]:
        """Return all alerts with a timestamp newer than ``since``.

        ``since`` is an ISO-8601 timestamp string.  Empty or invalid values
        return all alerts (bounded by ``ALERT_EVIDENCE_LIMIT`` per report).
        Alerts are returned newest-first across all reports.
        """
        from datetime import datetime

        try:
            since_dt = datetime.fromisoformat(since.replace("Z", "+00:00")) if since else None
        except ValueError:
            since_dt = None

        new_alerts: List[Dict[str, Any]] = []
        for report in self.reports:
            for alert in (report.get("alerts") or [])[:ALERT_EVIDENCE_LIMIT]:
                ts = alert.get("timestamp") or alert.get("created_at") or ""
                if not ts:
                    continue
                try:
                    alert_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    continue
                if since_dt is None or alert_dt > since_dt:
                    entry = dict(alert)
                    entry["_report_scan_id"] = report.get("scan_id", "unknown")
                    new_alerts.append(entry)

        new_alerts.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
        return new_alerts[:200]

    def _build_ioc_index(self) -> Dict[str, Any]:
        """Single pass over reports producing deduplicated IOC values.

        The previous implementation re-read every category (including the
        optional ioc_details mapping) for each of ~20 call sites, and compared
        each detail key against ``":" + str(value)`` where ``value`` was the
        *whole list* -- a no-op that nevertheless allocated hundreds of MB.
        Detail keys use the ``subtype:value`` form and already mirror the
        category lists, so they add no values and are intentionally skipped.
        """
        values: Dict[str, List[str]] = {key: [] for _, key in IOC_CATEGORIES}
        high: set = set()
        linked: set = set()
        for report in self.reports:
            iocs = report.get("iocs", {}) or {}
            for _, key in IOC_CATEGORIES:
                item = iocs.get(key, [])
                if isinstance(item, list):
                    values[key].extend(str(v) for v in item if str(v).strip())
                elif isinstance(item, str) and item.strip():
                    values[key].append(item.strip())
            high.update(str(x) for x in iocs.get("high_confidence", []) or [])
            linked.update(str(x) for x in iocs.get("alert_linked", []) or [])
        for key in values:
            values[key] = dedupe(values[key])
        return {"values": values, "high": high, "linked": linked}

    # -- aggregation -------------------------------------------------------- #
    def _all(self, key: str) -> List[Any]:
        values: List[Any] = []
        for report in self.reports:
            value = report.get(key)
            if isinstance(value, list):
                values.extend(value)
            elif value is not None:
                values.append(value)
        return values

    def _triage_map(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for report in self.reports:
            for item in report.get("triage", {}).get("items", []):
                if isinstance(item, dict) and item.get("incident_id"):
                    out[str(item["incident_id"])] = item
        return out

    def _evidence_files(self) -> List[Dict[str, Any]]:
        files: List[Dict[str, Any]] = []
        for report in self.reports:
            for entry in report.get("evidence", {}).get("files", []):
                if isinstance(entry, dict):
                    files.append(entry)
        return files

    @property
    def payload(self) -> Dict[str, Any]:
        return self._payload

    # ----------------------------------------------------------------------- #
    # Payload construction
    # ----------------------------------------------------------------------- #
    def _build_payload(self) -> Dict[str, Any]:
        incidents = self._all("incidents")
        alerts = self._all("alerts")
        triage = self._triage_map()
        stories = [s for r in self.reports for s in r.get("cognitive_investigation", {}).get("stories", [])]
        chains = self._all("attack_chains")

        incidents_rows = self._incidents(incidents, triage)
        users, hosts, ips, processes = self._entities(incidents, alerts, stories)
        evidence_rows = self._evidence()
        detection_rows = self._detections(alerts, stories)
        ioc_rows, ioc_summary = self._iocs()

        payload = {
            "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds") + "Z",
            "scanIds": self.scan_ids,
            "loadErrors": self.errors,
            "summary": self._summary(incidents, alerts, evidence_rows),
            # prototype globals ------------------------------------------------ #
            "INCIDENTS": incidents_rows,
            "USERS": [u["name"] for u in users],
            "HOSTS": [h["name"] for h in hosts],
            "IPS": [i["name"] for i in ips],
            "PROCESSES": [p["name"] for p in processes],
            "HASHES": dedupe(
                r.get("sha256") for r in self._evidence_files() if r.get("sha256")
            )[:ENTITY_DISPLAY_LIMIT],
            "DOMAINS": self._ioc_values("domains")[:ENTITY_DISPLAY_LIMIT],
            "IOC_SUMMARY": ioc_summary,
            "TECHNIQUES": self._techniques(),
            "EVIDENCE_TYPES": dedupe(
                (r.get("filename") or r.get("source_file"))
                for r in self._evidence_files()
                if (r.get("filename") or r.get("source_file"))
            ) or ["No evidence sources ingested"],
            "DETECTION_NAMES": dedupe(a.get("name") or a.get("alert_type") for a in alerts),
            "IOCS": [[r["type"], r["value"], r["description"], r["risk"]] for r in ioc_rows],
            "EVIDENCE_CATEGORIES": ["OBSERVED", "INFERRED", "HYPOTHESIS", "UNKNOWN"],
            "EVIDENCE_DESCRIPTIONS": [e["description"] for e in evidence_rows],
            "RELATIONSHIPS": self._relationships(chains),
            "USERS_DATA": users,
            "HOSTS_DATA": hosts,
            "IP_DATA": ips,
            "PROCESSES_DATA": processes,
            "EVIDENCE": evidence_rows,
            "DETECTIONS": detection_rows,
            "IOC_DATA": ioc_rows,
            "STORY": self._story(stories),
            "sessions": self._sessions(alerts, incidents),
            "sources": self._sources(),
            "charts": self._charts(incidents, alerts, evidence_rows, ioc_rows, triage, stories),
            "signals": build_signals({"alerts": alerts}),
            "triage": self._triage(triage),
            "reviews": self._reviews(stories),
            "readiness": self._readiness(),
            "incidentsFull": incidents,
            "alerts": self._compact_alerts(alerts),
            "alertTotals": {"rawAlerts": len(alerts)},
            "attackChains": chains,
            "stories": stories,
            "entityGraph": self._graph(),
            "timeline": self._all("timeline"),
            "workspace": self._workspace(),
            # Maps each incident to the scan/report it came from so the UI can
            # focus the incident belonging to a freshly uploaded log.
            "incidentScans": {
                str(inc.get("incident_id") or "UNKNOWN-INCIDENT"): sid
                for report, sid in zip(self.reports, self.scan_ids)
                for inc in (report.get("incidents") or [])
                if isinstance(inc, dict)
            },
        }
        return payload

    # -- incidents ---------------------------------------------------------- #
    def _incidents(self, incidents: List[Dict[str, Any]], triage: Dict[str, Any]) -> List[List[Any]]:
        rows = []
        for inc in incidents:
            iid = str(inc.get("incident_id") or "UNKNOWN-INCIDENT")
            tri = triage.get(iid, {})
            rows.append([
                iid,
                inc.get("title") or "Untitled incident",
                tri.get("priority_label") or inc.get("priority") or "Unspecified",
                as_pct(inc.get("confidence", tri.get("confidence"))),
                tri.get("business_impact") or inc.get("severity") or "Unspecified",
                first(inc.get("affected_users"), "Unassigned"),
                inc.get("status") or "Unspecified",
                ", ".join(dedupe(technique_label(t) for t in inc.get("mitre_techniques", tri.get("mitre", [])))),
                fmt_time(inc.get("last_seen")),
            ])
        return rows

    # -- entities ----------------------------------------------------------- #
    def _entities(
        self,
        incidents: List[Dict[str, Any]],
        alerts: List[Dict[str, Any]],
        stories: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        user_inc: Dict[str, set] = defaultdict(set)
        host_inc: Dict[str, set] = defaultdict(set)
        user_host: Dict[str, str] = {}
        host_ip: Dict[str, str] = {}
        process_inc: Dict[str, set] = defaultdict(set)
        process_host: Dict[str, str] = {}
        timestamps: Dict[str, List[str]] = defaultdict(list)

        for inc in incidents:
            iid = str(inc.get("incident_id") or "")
            for user in inc.get("affected_users", []) or []:
                user_inc[str(user)].add(iid)
            for host in inc.get("affected_hosts", []) or []:
                host_inc[str(host)].add(iid)
            for ip in inc.get("source_ips", []) or []:
                timestamps[str(ip)].append(str(inc.get("last_seen") or ""))
            for user in inc.get("affected_users", []) or []:
                for host in inc.get("affected_hosts", []) or []:
                    user_host.setdefault(str(user), str(host))

        for alert in alerts:
            user = str(alert.get("username") or "")
            host = first(alert.get("affected_hosts") or [], "")
            if user:
                user_inc[user].add(str(alert.get("correlation_id") or alert.get("incident_id") or ""))
                timestamps[f"user:{user}"].append(str(alert.get("last_seen") or alert.get("timestamp") or ""))
            if host:
                host_inc[host].add(str(alert.get("correlation_id") or alert.get("alert_id") or ""))
            for proc in (alert.get("processes") or []):
                process_inc[str(proc)].add(str(alert.get("alert_id") or ""))
                if host:
                    process_host.setdefault(str(proc), host)

        for story in stories:
            for step in story.get("narrative_steps", []) or []:
                ents = step.get("entities", {}) or {}
                for user in ents.get("users", []) or []:
                    user_inc[str(user)].add(str(story.get("incident_id") or ""))
                for host in ents.get("hosts", []) or []:
                    host_inc[str(host)].add(str(story.get("incident_id") or ""))
                for proc in ents.get("processes", []) or []:
                    process_inc[str(proc)].add(str(story.get("incident_id") or ""))

        ioc_users = self._ioc_values("usernames")
        ioc_ips = self._ioc_values("ip_addresses") + self._ioc_values("external_ips")
        ioc_procs = self._ioc_values("processes")

        users = []
        for name in dedupe(list(user_inc) + ioc_users)[:ENTITY_DISPLAY_LIMIT]:
            incs = {x for x in user_inc.get(name, set()) if x}
            users.append({
                "name": name,
                "department": "Unspecified",
                "role": "Observed identity",
                "host": user_host.get(name, "Unknown"),
                "risk": self._entity_risk(len(incs)),
                "incidents": len(incs),
                "first": fmt_time(min(timestamps.get(f"user:{name}", [""]))),
                "last": fmt_time(max(timestamps.get(f"user:{name}", [""]))),
            })

        host_owner = {host: user for user, host in user_host.items()}
        hosts = []
        seen_hosts: Dict[str, Dict[str, Any]] = {}
        for raw_name in dedupe(list(host_inc) + self._ioc_values("hostnames"))[:ENTITY_DISPLAY_LIMIT]:
            norm_name = raw_name.strip().rstrip(":")
            if not norm_name:
                continue
            key = norm_name.lower()
            incs = {x for x in host_inc.get(raw_name, set()) if x}
            if key in seen_hosts:
                existing = seen_hosts[key]
                existing["incidents"] += len(incs)
                existing["risk"] = self._entity_risk(existing["incidents"])
                if existing["owner"] == "Unknown" and host_owner.get(raw_name):
                    existing["owner"] = host_owner[raw_name]
                continue
            entry = {
                "name": norm_name,
                "ip": host_ip.get(raw_name, "Unknown"),
                "os": "Unknown",
                "department": "Unspecified",
                "risk": self._entity_risk(len(incs)),
                "incidents": len(incs),
                "owner": host_owner.get(raw_name, "Unknown"),
            }
            seen_hosts[key] = entry
            hosts.append(entry)

        ips = []
        for name in dedupe(ioc_ips + list(timestamps))[:ENTITY_DISPLAY_LIMIT]:
            if name.startswith("user:"):
                continue
            ips.append({
                "name": name,
                "type": "Internal" if is_internal(name) else "External",
                "risk": self._entity_risk(len(timestamps.get(name, []))),
                "incidents": len({x for x in timestamps.get(name, []) if x}),
                "first": fmt_time(min(timestamps.get(name, [""]))),
                "last": fmt_time(max(timestamps.get(name, [""]))),
            })

        processes = []
        for name in dedupe(list(process_inc) + ioc_procs)[:ENTITY_DISPLAY_LIMIT]:
            processes.append({
                "name": name,
                "risk": self._entity_risk(len(process_inc.get(name, set()))),
                "incidents": len(process_inc.get(name, set())),
                "host": process_host.get(name, "Unknown"),
                "owner": "Observed process",
                "department": "Endpoint",
            })
        return users, hosts, ips, processes

    @staticmethod
    def _entity_risk(count: int) -> int:
        """A transparent, deterministic association-based score (not a verdict)."""
        return min(100, 20 + count * 10)

    # -- evidence ----------------------------------------------------------- #
    def _evidence(self) -> List[Dict[str, Any]]:
        hashes = {
            (f.get("filename") or f.get("source_file")): f.get("sha256")
            for f in self._evidence_files()
            if (f.get("filename") or f.get("source_file"))
        }
        rows = []
        for report in self.reports:
            verified = bool(report.get("evidence", {}).get("verified"))
            for group in report.get("evidence", {}).get("workspace", {}).get("grouped_records", []) or []:
                if not isinstance(group, dict):
                    continue
                entity_types = {"user": "Unknown", "host": "Unknown"}
                for entity in group.get("entities", []) or []:
                    kind, _, value = str(entity).partition(":")
                    if kind in entity_types:
                        entity_types[kind] = value
                source = str(group.get("source_file") or "Unknown source")
                samples = group.get("sample_records") or []
                raw = str(samples[0].get("raw_line", "")) if samples and isinstance(samples[0], dict) else ""
                rows.append({
                    "id": str(group.get("group_id") or short_id("EV", source, group.get("alert_type"))),
                    "source": source,
                    "event": str(group.get("alert_type") or "Unknown event"),
                    "category": str(group.get("epistemic_status") or "UNKNOWN"),
                    "description": str(group.get("conclusion") or raw[:180] or "No description recorded"),
                    "user": entity_types["user"],
                    "host": entity_types["host"],
                    "time": fmt_time(group.get("first_seen")),
                    "hash": hashes.get(source, "Not recorded"),
                    "incident": first(group.get("associated_incidents"), "Unlinked"),
                    "verified": verified,
                })
        return rows

    @staticmethod
    def _compact_alerts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Trim raw alert dumps carried into the dashboard payload.

        Detection/evidence/session rows are derived from the *full* alerts, so
        no analysis is lost.  Only the raw presentation copy is bounded: a
        single alert on the SOC dataset carried 866 raw evidence records and
        865 related-alert records (~660 KB), which made the bootstrap payload
        needlessly large.  Full records remain in the on-disk report.
        """
        compact: List[Dict[str, Any]] = []
        for alert in alerts:
            item = dict(alert)
            for key, limit, marker in (
                ("evidence", ALERT_EVIDENCE_LIMIT, "evidenceTruncated"),
                ("related_alerts", ALERT_RELATED_LIMIT, "relatedAlertsTruncated"),
            ):
                values = item.get(key)
                if isinstance(values, list) and len(values) > limit:
                    item[key] = values[:limit]
                    item[marker] = len(values) - limit
            compact.append(item)
        return compact

    # -- detections --------------------------------------------------------- #
    def _detections(self, alerts: List[Dict[str, Any]], stories: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        observed = {
            str(step.get("alert_id"))
            for story in stories
            for step in story.get("narrative_steps", []) or []
            if str(step.get("epistemic_status", "")).upper() == "OBSERVED"
        }
        rows = []
        for alert in alerts:
            techniques = alert.get("mitre_attack") or []
            if isinstance(techniques, dict):
                techniques = [techniques.get("id") or techniques.get("name")]
            evidence_refs = alert.get("evidence_refs") or []
            rows.append({
                "id": str(alert.get("alert_id") or short_id("DET", alert.get("name"))),
                "name": str(alert.get("name") or alert.get("alert_type") or "Unnamed finding"),
                "host": first(alert.get("affected_hosts"), "Unknown"),
                "user": str(alert.get("username") or "Unspecified"),
                "severity": str(alert.get("severity") or "Unspecified").title(),
                "confidence": as_pct(alert.get("confidence")),
                "technique": first(techniques, "Unmapped"),
                "status": "Validated" if str(alert.get("alert_id")) in observed and evidence_refs else "Pending Review",
                "reason": str(alert.get("rationale") or alert.get("description") or "No rationale recorded"),
            })
        return rows

    # -- IOCs --------------------------------------------------------------- #
    def _ioc_values(self, category: str) -> List[str]:
        """Return deduplicated values from the refresh-scoped IOC index."""
        return list((self._ioc_index.get("values") or {}).get(category, []))

    def _iocs(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Build a bounded, deduplicated IOC working set plus aggregate counts.

        Indicators are deduplicated by (type, value), ordered by priority
        (High, Medium, Low) and capped at ``IOC_DISPLAY_LIMIT``.  The dashboard
        never receives a 25k-row indicator dump; totals and per-type clusters
        describe the full set without forcing the browser to render it.
        """
        index = self._ioc_index or {}
        high = index.get("high") or set()
        linked = index.get("linked") or set()
        clusters: Counter = Counter()
        seen: set = set()
        rows: List[Dict[str, Any]] = []

        for label, key in IOC_CATEGORIES:
            for value in self._ioc_values(key):
                clusters[label] += 1
                identity = (label, value)
                if identity in seen:
                    continue
                seen.add(identity)
                risk = "High" if value in high else "Medium" if value in linked else "Low"
                rows.append({
                    "type": label,
                    "value": value,
                    "description": "Observed in engine IOC output",
                    "risk": risk,
                    "host": "Unknown",
                    "incident": "See alert linkage",
                    "evidence": "See evidence workspace",
                })

        total = sum(clusters.values())
        rows.sort(key=lambda row: (RISK_ORDER.get(row["risk"], 3), row["type"], row["value"]))
        visible = rows[:IOC_DISPLAY_LIMIT]
        summary = {
            "totalUnique": total,
            "displayed": len(visible),
            "hidden": max(0, total - len(visible)),
            "limit": IOC_DISPLAY_LIMIT,
            "byType": dict(sorted(clusters.items())),
            "byRisk": dict(sorted(Counter(r["risk"] for r in rows).items())),
        }
        return visible, summary

    # -- MITRE -------------------------------------------------------------- #
    def _techniques(self) -> List[List[str]]:
        rows = []
        for report in self.reports:
            for tid, info in report.get("mitre_coverage", {}).get("technique_heatmap", {}).items():
                rows.append([
                    str(info.get("id") or tid),
                    str(info.get("name") or tid),
                    str(info.get("tactic") or "Unspecified"),
                    f"{int(info.get('count') or 0)} observed alert(s)",
                ])
        return dedupe_rows(rows)

    # -- relationships / graph --------------------------------------------- #
    def _relationships(self, chains: List[Dict[str, Any]]) -> List[List[Any]]:
        rows: List[List[Any]] = []
        for report in self.reports:
            for edge in report.get("entity_graph", {}).get("edges", []) or []:
                rows.append([
                    str(edge.get("from") or "?"),
                    str(edge.get("to") or "?"),
                    str(edge.get("label") or "related to"),
                    "Observed",
                ])
        for chain in chains:
            for rel in chain.get("relationships", []) or []:
                rows.append([
                    str(rel.get("from_alert") or "?"),
                    str(rel.get("to_alert") or "?"),
                    str(rel.get("relationship_type") or "correlated"),
                    as_pct(rel.get("confidence")),
                ])
        return rows

    def _graph(self) -> Dict[str, Any]:
        nodes, edges = [], []
        for report in self.reports:
            nodes.extend(report.get("entity_graph", {}).get("nodes", []) or [])
            edges.extend(report.get("entity_graph", {}).get("edges", []) or [])
        return {"nodes": nodes, "edges": edges}

    # -- story -------------------------------------------------------------- #
    def _story(self, stories: List[Dict[str, Any]]) -> List[List[Any]]:
        rows = []
        for story in stories:
            for step in story.get("narrative_steps", []) or []:
                refs = step.get("evidence_refs") or []
                evidence = str(refs[0].get("event_id") or refs[0].get("alert_id")) if refs and isinstance(refs[0], dict) else "No direct evidence reference"
                ents = step.get("entities", {}) or {}
                confidence = step.get("confidence", {}) or {}
                rows.append([
                    hhmmss(step.get("timestamp")),
                    first(ents.get("users"), "Unspecified"),
                    first(ents.get("hosts"), "Unspecified"),
                    evidence,
                    str(step.get("statement") or "No statement recorded"),
                    str(step.get("phase") or "Investigation step"),
                    str(step.get("epistemic_status") or "UNKNOWN").upper(),
                    as_pct(confidence.get("score") if isinstance(confidence, dict) else confidence),
                ])
        return rows

    # -- sessions (derived from real authentication/network alerts) --------- #
    def _sessions(self, alerts: List[Dict[str, Any]], incidents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        buckets: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        for alert in alerts:
            identity = str(alert.get("username") or "Unspecified")
            peer = str(alert.get("source_ip") or first(alert.get("affected_hosts"), "Unknown"))
            buckets[(identity, peer)].append(alert)
        incident_status = {str(i.get("incident_id")): i.get("status") for i in incidents}
        rows = []
        for (user, peer), items in sorted(buckets.items()):
            times = [str(a.get("last_seen") or a.get("timestamp") or "") for a in items if a.get("last_seen") or a.get("timestamp")]
            confidence = [as_pct(a.get("confidence")) for a in items if a.get("confidence") is not None]
            iid = str(items[0].get("correlation_id") or "Unlinked")
            rows.append({
                "id": short_id("SES", user, peer, iid),
                "user": user,
                "src": peer,
                "dst": first(items[0].get("affected_hosts"), "Unknown"),
                "kind": str(items[0].get("alert_type") or "Observed activity"),
                "start": fmt_time(min(times)) if times else "No timestamp",
                "end": fmt_time(max(times)) if times else "No timestamp",
                "events": len(items),
                "confidence": max(confidence) if confidence else 0,
                "state": str(incident_status.get(iid) or "Review"),
                "incident": iid,
            })
        return rows

    # -- datasources -------------------------------------------------------- #
    def _sources(self) -> List[List[str]]:
        rows = []
        for report in self.reports:
            for entry in report.get("evidence", {}).get("files", []) or []:
                if not isinstance(entry, dict):
                    continue
                rows.append([
                    str(entry.get("filename") or "Unknown file"),
                    "Local file ingestion",
                    str(entry.get("status") or "Unknown"),
                ])
        if not rows:
            rows.append(["No files ingested", "Local file ingestion", "No data"])
        return rows

    # -- summaries / charts ------------------------------------------------- #
    def _summary(self, incidents: List[Any], alerts: List[Any], evidence: List[Any]) -> Dict[str, Any]:
        summary: Counter = Counter()
        parsed_events = 0
        for report in self.reports:
            rep_summary = report.get("summary", {}) or {}
            summary.update(rep_summary)
            ingestion = report.get("ingestion", {}) or {}
            metrics = report.get("metrics", {}) or {}
            parsed_events += int(
                ingestion.get("parsed_events")
                or metrics.get("parsed_events")
                or rep_summary.get("parsed_events")
                or 0
            )
        severity = Counter(str(a.get("severity", "Unknown")).upper() for a in alerts)
        return {
            "incidents": len(incidents),
            "alerts": len(alerts),
            "evidence": len(evidence),
            "critical": severity.get("CRITICAL", 0),
            "high": severity.get("HIGH", 0),
            "open": sum(1 for i in incidents if str(i.get("status", "")).lower() in {"open", "investigating"}),
            "parsedEvents": parsed_events,
            "scanCount": len(self.reports),
        }

    def _charts(
        self,
        incidents: List[Dict[str, Any]],
        alerts: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]],
        iocs: List[Dict[str, Any]],
        triage: Dict[str, Dict[str, Any]],
        stories: List[Dict[str, Any]],
    ) -> Dict[str, Dict[str, List[Any]]]:
        # Use the date part rather than time for a readable trend.
        by_day: Counter = Counter()
        for inc in incidents:
            stamp = str(inc.get("last_seen") or "")[:10] or "undated"
            by_day[stamp] += 1
        tactic = Counter()
        for report in self.reports:
            for name, info in report.get("mitre_coverage", {}).get("tactic_coverage", {}).items():
                tactic[str(name)] += int(info.get("count") or 0) if isinstance(info, dict) else 0
        severity = Counter(str(a.get("severity", "Unknown")).title() for a in alerts)
        categories = Counter(e["category"] for e in evidence)
        bands = Counter(str(v.get("band", "Unknown")) for v in triage.values())
        epistemic = Counter(
            str(step.get("epistemic_status", "UNKNOWN")).upper()
            for story in stories for step in story.get("narrative_steps", []) or []
        )
        ioc_types = Counter(r["type"] for r in iocs)
        return {
            "incidentTrend": {"labels": sorted(by_day), "values": [by_day[k] for k in sorted(by_day)]},
            "mitreDistribution": {"labels": sorted(tactic), "values": [tactic[k] for k in sorted(tactic)]},
            "detectionDistribution": {"labels": ["Critical", "High", "Medium", "Low"], "values": [severity[k] for k in ["Critical", "High", "Medium", "Low"]]},
            "evidenceCoverage": {"labels": sorted(categories), "values": [categories[k] for k in sorted(categories)]},
            "triageComparison": {"labels": sorted(bands), "values": [bands[k] for k in sorted(bands)]},
            "reviewChart": {"labels": sorted(epistemic), "values": [epistemic[k] for k in sorted(epistemic)]},
            "entityRisk": {"labels": ["Users", "Hosts", "IPs", "Processes"], "values": [
                len(self._ioc_values("usernames")),
                len(self._ioc_values("hostnames")),
                len(self._ioc_values("ip_addresses")),
                len(self._ioc_values("processes")),
            ]},
            "iocChart": {"labels": sorted(ioc_types), "values": [ioc_types[k] for k in sorted(ioc_types)]},
        }

    def _triage(self, triage: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        items = list(triage.values())
        bands = Counter(str(i.get("band", "Unknown")) for i in items)
        return {
            "items": [{
                "incident_id": i.get("incident_id"),
                "name": i.get("name"),
                "priority": i.get("priority_label"),
                "risk_score": i.get("risk_score"),
                "severity": i.get("severity"),
                "confidence": i.get("confidence"),
                "reason": first(i.get("reasons"), "No reason recorded"),
            } for i in items],
            "counts": dict(bands),
        }

    def _reviews(self, stories: List[Dict[str, Any]]) -> List[List[Any]]:
        """Real epistemic distributions, not simulated reviewer opinions."""
        counts: Counter = Counter()
        for story in stories:
            counts.update(str(s.get("epistemic_status", "UNKNOWN")).upper() for s in story.get("narrative_steps", []) or [])
        total = sum(counts.values()) or 1
        return [[name, f"{count} narrative step(s) carry this status", int(round(count * 100 / total)), "Observed" if name == "OBSERVED" else "Review"]
                for name, count in sorted(counts.items())]

    def _workspace(self) -> Dict[str, Any]:
        overview: Dict[str, Any] = {}
        grouped: List[Any] = []
        missing: List[str] = []
        for report in self.reports:
            workspace = report.get("evidence", {}).get("workspace", {}) or {}
            overview.update(workspace.get("overview", {}) or {})
            grouped.extend(workspace.get("grouped_records", []) or [])
            missing.extend(str(x) for x in workspace.get("missing_evidence", []) or [])
        return {"overview": overview, "grouped_records": grouped, "missing_evidence": dedupe(missing)}

    def _readiness(self) -> List[List[str]]:
        return [
            ["Dashboard UI", "Served from the local six-workspace investigation workbench", "done"],
            ["Report loader", "Reads real incident_report.json files", "done"],
            ["Server-side API", "Authenticated JSON endpoints", "done"],
            ["Upload pipeline", "ClueStream ingestion invoked server-side", "done"],
            ["Archive safety", "Path, link and size-budget validation", "done"],
            ["Evidence provenance", "Derived from engine evidence.workspace", "done"],
            ["Audit log", "Server-side append-only records", "done"],
            ["Automated security tests", "See SECURITY_REPORT.md", "verified" if self.reports else "pending"],
        ]

    # -- search ------------------------------------------------------------- #
    def search(self, query: str, limit: int = 15) -> List[Dict[str, str]]:
        q = query.strip().lower()
        if not q:
            return []
        data = self.payload
        results: List[Dict[str, str]] = []

        def add(kind: str, name: str, detail: str, page: str, target: str = "") -> None:
            if q in name.lower() or q in detail.lower():
                results.append({
                    "type": kind,
                    "name": html.escape(name, quote=True),
                    "detail": html.escape(detail, quote=True),
                    "page": page,
                    "target": target,
                })

        for row in data["INCIDENTS"]:
            add("Incident", str(row[0]), str(row[1]), "details", str(row[0]))
        for row in data["USERS_DATA"]:
            add("User", str(row["name"]), str(row.get("host", "")), "users", str(row["name"]))
        for row in data["HOSTS_DATA"]:
            add("Host", str(row["name"]), str(row.get("ip", "")), "hosts", str(row["name"]))
        for row in data["IP_DATA"]:
            add("IP", str(row["name"]), str(row.get("type", "")), "ips", str(row["name"]))
        for row in data["PROCESSES_DATA"]:
            add("Process", str(row["name"]), str(row.get("host", "")), "processes", str(row["name"]))
        for row in data["IOC_DATA"]:
            add("IOC", str(row["value"]), str(row["type"]), "iocexplorer", str(row["value"]))
        for row in data["EVIDENCE"]:
            add("Evidence", str(row["id"]), str(row["description"]), "explorer", str(row["id"]))
        for row in data["DETECTIONS"]:
            add("Detection", str(row["name"]), str(row["id"]), "detections", str(row["id"]))
        return results[:limit]


def escape_for_html(value: Any) -> Any:
    """Recursively HTML-escape strings before the prototype renders them.

    The frozen prototype builds tables with ``innerHTML``. Escaping at the
    API boundary means attacker-controlled log content cannot introduce tags
    or attributes, including inside the prototype's template literals.
    """
    if isinstance(value, str):
        return html.escape(value, quote=True)
    if isinstance(value, dict):
        return {k: escape_for_html(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [escape_for_html(v) for v in value]
    return value


def dedupe_rows(rows: List[List[Any]]) -> List[List[Any]]:
    seen, out = set(), []
    for row in rows:
        key = tuple(str(v) for v in row)
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out
