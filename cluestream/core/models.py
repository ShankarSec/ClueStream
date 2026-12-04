"""
CLUESTREAM — Central Schema and Model Definitions
All shared data structures live here to prevent duplication.
"""
from __future__ import annotations
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .constants import VERSION


# ─── Utility ─────────────────────────────────────────────────────────────────

def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _gen_id(prefix: str, *parts) -> str:
    """Deterministic ID from input parts, truncated for readability."""
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:12].upper()
    return f"{prefix}-{h}"


# ─── Evidence Reference ──────────────────────────────────────────────────────

@dataclass
class EvidenceRef:
    """Immutable pointer to a single raw log line."""
    event_id:    str
    evidence_id: str
    source_file: str
    line_number: int
    timestamp:   Optional[str]
    raw_line:    str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id":    self.event_id,
            "evidence_id": self.evidence_id,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "timestamp":   self.timestamp,
            "raw_line":    self.raw_line,
        }


# ─── Parsed Event ────────────────────────────────────────────────────────────

@dataclass
class ParsedEvent:
    """Normalized event record produced by the ingestion pipeline."""
    event_id:     str
    source_file:  str
    line_number:  int
    raw:          str
    event_type:   str         = "unknown"
    timestamp:    Optional[datetime] = None
    username:     Optional[str]      = None
    source_ip:    Optional[str]      = None
    dest_ip:      Optional[str]      = None
    hostname:     Optional[str]      = None
    port:         Optional[int]      = None
    service:      Optional[str]      = None
    # Flexible extra fields
    extra:        Dict[str, Any]     = field(default_factory=dict)
    # Normalized (ECS/OCSF-inspired) view of the event - see cluestream/normalize.py
    norm:         Dict[str, Any]     = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "event_id":    self.event_id,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "raw":          self.raw,
            "event_type":  self.event_type,
            "timestamp":   self.timestamp.isoformat() if self.timestamp else None,
            "username":    self.username,
            "source_ip":   self.source_ip,
            "dest_ip":     self.dest_ip,
            "hostname":    self.hostname,
            "port":        self.port,
            "service":     self.service,
        }
        # Include extra dict as both nested and flattened for full backward compatibility
        d["extra"] = dict(self.extra)
        d["norm"] = dict(self.norm)
        for k, v in self.extra.items():
            if k not in d:
                d[k] = v
        return d


# ─── Detection Alert ─────────────────────────────────────────────────────────

@dataclass
class Alert:
    """Single detection hit, fully evidence-traced."""
    alert_id:       str
    alert_type:     str
    name:           str
    severity:       str
    confidence:     float
    source_ip:      Optional[str]      = None
    dest_ip:        Optional[str]      = None
    username:       Optional[str]      = None
    hostname:       Optional[str]      = None
    timestamp:      Optional[str]      = None
    first_seen:     Optional[str]      = None
    last_seen:      Optional[str]      = None
    description:    str                = ""
    rationale:      str                = ""
    recommendation: str                = ""
    mitre_attack:   Dict[str, Any]     = field(default_factory=dict)
    evidence:       List[Dict]         = field(default_factory=list)
    tags:           List[str]          = field(default_factory=list)
    # Correlation
    correlation_id: Optional[str]      = None
    incident_id:    Optional[str]      = None
    # Raw dict passthrough for legacy compat
    _raw:           Dict[str, Any]     = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "alert_id":       self.alert_id,
            "alert_type":     self.alert_type,
            "name":           self.name,
            "severity":       self.severity,
            "confidence":     self.confidence,
            "source_ip":      self.source_ip,
            "dest_ip":        self.dest_ip,
            "username":       self.username,
            "hostname":       self.hostname,
            "timestamp":      self.timestamp,
            "first_seen":     self.first_seen,
            "last_seen":      self.last_seen,
            "description":    self.description,
            "rationale":      self.rationale,
            "recommendation": self.recommendation,
            "mitre_attack":   self.mitre_attack,
            "evidence":       self.evidence,
            "tags":           self.tags,
            "correlation_id": self.correlation_id,
            "incident_id":    self.incident_id,
        }
        d.update(self._raw)
        return d


# ─── Incident ────────────────────────────────────────────────────────────────

@dataclass
class Incident:
    """Correlated group of alerts forming an investigation case."""
    incident_id:    str
    title:          str
    priority:       str               # P1–P4
    severity:       str
    status:         str               = "Open"
    first_seen:     Optional[str]     = None
    last_seen:      Optional[str]     = None
    duration_secs:  Optional[float]   = None
    alert_count:    int               = 0
    alerts:         List[Dict]        = field(default_factory=list)
    affected_hosts: List[str]         = field(default_factory=list)
    affected_users: List[str]         = field(default_factory=list)
    source_ips:     List[str]         = field(default_factory=list)
    mitre_techniques: List[Dict]      = field(default_factory=list)
    attack_stage:   str               = "Unknown"
    description:    str               = ""
    recommendations: List[str]        = field(default_factory=list)
    confidence:     float             = 0.0
    evidence_count: int               = 0
    attack_chain_id: Optional[str]    = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id":      self.incident_id,
            "title":            self.title,
            "priority":         self.priority,
            "severity":         self.severity,
            "status":           self.status,
            "first_seen":       self.first_seen,
            "last_seen":        self.last_seen,
            "duration_secs":    self.duration_secs,
            "alert_count":      self.alert_count,
            "alerts":           self.alerts,
            "affected_hosts":   self.affected_hosts,
            "affected_users":   self.affected_users,
            "source_ips":       self.source_ips,
            "mitre_techniques": self.mitre_techniques,
            "attack_stage":     self.attack_stage,
            "description":      self.description,
            "recommendations":  self.recommendations,
            "confidence":       self.confidence,
            "evidence_count":   self.evidence_count,
            "attack_chain_id":  self.attack_chain_id,
        }


# ─── Attack Chain Stage ──────────────────────────────────────────────────────

@dataclass
class AttackChainStage:
    stage_name:  str
    status:      str               # Observed / Suspected / Unknown
    confidence:  float
    evidence:    List[Dict]        = field(default_factory=list)
    techniques:  List[Dict]        = field(default_factory=list)
    alerts:      List[str]         = field(default_factory=list)   # alert_ids
    description: str               = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_name":  self.stage_name,
            "status":      self.status,
            "confidence":  self.confidence,
            "evidence":    self.evidence,
            "techniques":  self.techniques,
            "alerts":      self.alerts,
            "description": self.description,
        }


@dataclass
class AttackChain:
    chain_id:    str
    incident_id: Optional[str]
    stages:      List[AttackChainStage] = field(default_factory=list)
    summary:     str                    = ""
    confidence:  float                  = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id":    self.chain_id,
            "incident_id": self.incident_id,
            "stages":      [s.to_dict() for s in self.stages],
            "summary":     self.summary,
            "confidence":  self.confidence,
        }


# ─── IOC Record ──────────────────────────────────────────────────────────────

@dataclass
class IOCRecord:
    value:          str
    ioc_type:       str               # ip, domain, url, hash, email, ...
    subtype:        Optional[str]     = None   # md5, sha256, ...
    confidence:     str               = "Low"  # High / Medium / Low
    occurrences:    int               = 1
    alert_linked:   bool              = False
    ip_category:    Optional[str]     = None   # Public / Private / ...
    first_seen:     Optional[str]     = None
    last_seen:      Optional[str]     = None
    source_files:   List[str]         = field(default_factory=list)
    relationships:  List[Dict]        = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "value":         self.value,
            "ioc_type":      self.ioc_type,
            "subtype":       self.subtype,
            "confidence":    self.confidence,
            "occurrences":   self.occurrences,
            "alert_linked":  self.alert_linked,
            "ip_category":   self.ip_category,
            "first_seen":    self.first_seen,
            "last_seen":     self.last_seen,
            "source_files":  self.source_files,
            "relationships": self.relationships,
        }


# ─── Analysis Result ─────────────────────────────────────────────────────────

@dataclass
class AnalysisResult:
    """
    Single canonical object produced by one complete analysis run.
    Every report format is derived from this object — never from ad-hoc
    intermediate structures.
    """
    scan_id:          str
    started_at:       str
    completed_at:     Optional[str]       = None
    input_source:     str                 = ""
    mode:             str                 = "Offline Analysis"

    # Ingestion stats
    files_discovered: int                 = 0
    files_processed:  int                 = 0
    files_skipped:    int                 = 0
    files_failed:     int                 = 0
    total_events:     int                 = 0
    parsed_events:    int                 = 0
    malformed_events: int                 = 0
    parse_failures:   int                 = 0
    ingestion_quality: float              = 0.0
    ingestion_detail: Dict[str, Any]      = field(default_factory=dict)

    # Pipeline outputs
    alerts:           List[Dict]          = field(default_factory=list)
    incidents:        List[Dict]          = field(default_factory=list)
    attack_chains:    List[Dict]          = field(default_factory=list)
    iocs:             Dict[str, Any]      = field(default_factory=dict)
    mitre_coverage:   Dict[str, Any]      = field(default_factory=dict)
    risk_score:       Dict[str, Any]      = field(default_factory=dict)
    entity_graph:     Dict[str, Any]      = field(default_factory=dict)
    timeline:         List[Dict]          = field(default_factory=list)
    triage:           Dict[str, Any]      = field(default_factory=dict)
    analytics:        Dict[str, Any]      = field(default_factory=dict)
    investigation_context: Dict[str, Any] = field(default_factory=dict)
    investigation_relationships: Dict[str, Any] = field(default_factory=dict)
    risk_intelligence:        Dict[str, Any] = field(default_factory=dict)
    asset_intelligence:       Dict[str, Any] = field(default_factory=dict)
    attack_story:             Dict[str, Any] = field(default_factory=dict)
    cognitive_investigation:  Dict[str, Any] = field(default_factory=dict)

    # Counts (derived)
    alert_count:      int                 = 0
    incident_count:   int                 = 0
    ioc_count:        int                 = 0
    mitre_technique_count: int            = 0
    overall_risk:     str                 = "LOW"
    # AUD-RISK-01: distinguishes "no suspicious activity in analysed data" from
    # "no data could be analysed".  One of: SUCCESSFUL ANALYSIS, PARTIAL ANALYSIS,
    # NOT ASSESSABLE, UNSUPPORTED INPUT, ANALYSIS INTERRUPTED.
    analysis_status:  str                 = "SUCCESSFUL ANALYSIS"

    # Quality metrics
    execution_time_secs: float            = 0.0
    detection_metrics: Dict[str, Any]     = field(default_factory=dict)

    # Report-writing issues (non-fatal): one entry per format that could not be
    # written to disk. Kept on the result so CLI exit codes and summaries can
    # reflect partial report output without resorting to setattr.
    report_errors: List[str]              = field(default_factory=list)

    # Evidence integrity (Stage 2): SHA-256 of each input file plus provenance.
    evidence:         Dict[str, Any]      = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "schema_version":        "2.0",
            "product":               "CLUESTREAM",
            "product_version":       VERSION,
            "creator":               "Shankar M.",
            "scan_id":               self.scan_id,
            "started_at":            self.started_at,
            "completed_at":          self.completed_at,
            "input_source":          self.input_source,
            "mode":                  self.mode,
            "ingestion": {
                "files_discovered":  self.files_discovered,
                "files_processed":   self.files_processed,
                "files_skipped":     self.files_skipped,
                "files_failed":      self.files_failed,
                "total_events":      self.total_events,
                "parsed_events":     self.parsed_events,
                "malformed_events":  self.malformed_events,
                "parse_failures":    self.parse_failures,
                "ingestion_quality": round(self.ingestion_quality, 2),
                "detail":            self.ingestion_detail,
            },
            "summary": {
                "alert_count":           self.alert_count,
                "incident_count":        self.incident_count,
                "ioc_count":             self.ioc_count,
                "mitre_technique_count": self.mitre_technique_count,
                "overall_risk":          self.overall_risk,
                "analysis_status":       self.analysis_status,
                "execution_time_secs":   round(self.execution_time_secs, 2),
            },
            # AUD-METRIC-01: one canonical, list-derived metric block. All
            # exports can read these values; they are never recomputed with a
            # different rule in a writer. Counters above are kept for compat.
            "metrics": {
                "parsed_events":   int(self.parsed_events),
                "malformed_events": int(self.malformed_events),
                "alerts":          len(self.alerts or []),
                "incidents":       len(self.incidents or []),
                "attack_chains":   len(self.attack_chains or []),
                "observed_stages": sum(int(c.get("observed_stages", 0))
                                       for c in (self.attack_chains or []) if isinstance(c, dict)),
                "iocs":            len((self.iocs or {}).get("ioc_details") or {}),
                "entities":        len(((self.entity_graph or {}).get("nodes")) or []),
                "mitre_techniques": len((self.mitre_coverage or {}).get("technique_heatmap") or {}),
                "source_files":    len(((self.evidence or {}).get("files")) or []),
                "evidence_refs":   len({str(e.get("evidence_id") or e.get("event_id") or "")
                                        for a in (self.alerts or []) for e in (a.get("evidence") or [])
                                        if isinstance(e, dict)} - {""}),
            },
            "risk_score":        self.risk_score,
            "alerts":            self.alerts,
            "incidents":         self.incidents,
            "attack_chains":     self.attack_chains,
            "iocs":              self.iocs,
            "mitre_coverage":    self.mitre_coverage,
            "entity_graph":      self.entity_graph,
            "timeline":          self.timeline,
            "triage":            self.triage,
            "analytics":         self.analytics,
            "detection_metrics": self.detection_metrics,
            "evidence":          self.evidence,
        }
        if self.investigation_context:
            data["investigation_context"] = self.investigation_context
        if self.investigation_relationships:
            data["investigation_relationships"] = self.investigation_relationships
        if self.risk_intelligence:
            data["risk_intelligence"] = self.risk_intelligence
        if self.asset_intelligence:
            data["asset_intelligence"] = self.asset_intelligence
        if self.attack_story:
            data["attack_story"] = self.attack_story
        if self.cognitive_investigation:
            data["cognitive_investigation"] = self.cognitive_investigation
        return data
