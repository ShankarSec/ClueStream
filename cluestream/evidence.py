"""Evidence integrity helpers for CLUESTREAM.

Records SHA-256 hashes of original input files at ingestion time and lets an
investigator re-verify them later. This is an integrity mechanism, NOT a complete
forensic chain of custody: it does not bind signatures, witnesses or storage media.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


def hash_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Streaming SHA-256 so large evidence files never need to fit in memory."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_evidence(manifest: Dict[str, Any], search_dirs: Iterable[str] = ()) -> Dict[str, Any]:
    """Re-hash recorded evidence and compare with the manifest.

    ``search_dirs`` are directories in which to look for files by their recorded
    basename. Returns a structured report; never raises on a missing file.
    """
    dirs = [Path(d) for d in search_dirs if d]
    rows: List[Dict[str, Any]] = []
    for item in manifest.get("files", []):
        name = item.get("filename", "")
        expected = item.get("sha256", "")
        # Only basenames are ever recorded by hash_file/manifest generation.
        # Reject traversal attempts (e.g. "../../etc/passwd") and absolute paths
        # so an untrusted manifest cannot escape the supplied search dirs.
        if not name or Path(name).name != name or name in (".", ".."):
            rows.append({"filename": name, "expected_sha256": expected,
                         "actual_sha256": "", "status": "invalid_filename"})
            continue
        found: Optional[Path] = None
        for d in dirs:
            candidate = d / name
            if candidate.is_file():
                found = candidate
                break
        if not expected:
            state = "no_hash"
            actual = ""
        elif found is None:
            state = "missing"
            actual = ""
        else:
            try:
                actual = hash_file(str(found))
                state = "verified" if actual == expected else "mismatch"
            except OSError:
                actual, state = "", "unreadable"
        rows.append({
            "filename": name, "expected_sha256": expected,
            "actual_sha256": actual, "status": state,
        })
    ok = bool(rows) and all(r["status"] == "verified" for r in rows)
    return {"algorithm": "sha256", "verified": ok,
            "checked": len(rows), "results": rows}


def build_evidence_workspace(
    alerts: List[Dict[str, Any]],
    *,
    incidents: Optional[List[Dict[str, Any]]] = None,
    attack_chains: Optional[List[Dict[str, Any]]] = None,
    evidence_manifest: Optional[Dict[str, Any]] = None,
    cognitive_investigation: Optional[Dict[str, Any]] = None,
    ingestion_detail: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a grouped, traceable investigation evidence workspace.

    Preserves the distinction between a recorded SHA-256 hash and a verified
    forensic chain of custody.
    """
    from collections import defaultdict

    alert_to_inc: Dict[str, str] = {}
    for inc in incidents or []:
        iid = str(inc.get("incident_id") or "")
        for aid in (inc.get("alerts") or inc.get("alert_ids") or []):
            alert_to_inc[str(aid)] = iid

    alert_to_stages: Dict[str, List[str]] = defaultdict(list)
    for ch in attack_chains or []:
        for st in ch.get("stages") or []:
            if st.get("status") in ("Observed", "Suspected"):
                sname = str(st.get("stage_name") or "")
                for aid in st.get("alerts") or []:
                    if sname and sname not in alert_to_stages[str(aid)]:
                        alert_to_stages[str(aid)].append(sname)

    groups: Dict[tuple, Dict[str, Any]] = {}
    total_raw_records = 0

    for a in alerts or []:
        aid = str(a.get("alert_id") or "")
        atype = str(a.get("alert_type") or "UNKNOWN")
        conclusion = str(a.get("name") or atype)
        sev = str(a.get("severity") or "LOW").upper()
        evs = [e for e in (a.get("evidence") or []) if isinstance(e, dict)]
        if not evs:
            key = ("", atype, conclusion)
            if key not in groups:
                groups[key] = {
                    "group_id": f"EVG-{len(groups) + 1:03d}",
                    "source_file": "Not recorded",
                    "alert_type": atype,
                    "conclusion": conclusion,
                    "severity": sev,
                    "epistemic_status": "INFERRED",
                    "record_count": 0,
                    "associated_alerts": set(),
                    "associated_incidents": set(),
                    "associated_stages": set(),
                    "entities": set(),
                    "sample_records": [],
                    "first_seen": None,
                    "last_seen": None,
                }
            g = groups[key]
            g["associated_alerts"].add(aid)
            if aid in alert_to_inc:
                g["associated_incidents"].add(alert_to_inc[aid])
            g["associated_stages"].update(alert_to_stages.get(aid, []))
            continue

        for ev in evs:
            total_raw_records += 1
            src = Path(str(ev.get("source_file") or "")).name or "Unknown source"
            key = (src, atype, conclusion)
            if key not in groups:
                groups[key] = {
                    "group_id": f"EVG-{len(groups) + 1:03d}",
                    "source_file": src,
                    "alert_type": atype,
                    "conclusion": conclusion,
                    "severity": sev,
                    "epistemic_status": "OBSERVED",
                    "record_count": 0,
                    "associated_alerts": set(),
                    "associated_incidents": set(),
                    "associated_stages": set(),
                    "entities": set(),
                    "sample_records": [],
                    "first_seen": None,
                    "last_seen": None,
                }
            g = groups[key]
            g["record_count"] += 1
            g["associated_alerts"].add(aid)
            if aid in alert_to_inc:
                g["associated_incidents"].add(alert_to_inc[aid])
            g["associated_stages"].update(alert_to_stages.get(aid, []))
            for ent_k in ("source_ip", "username", "hostname"):
                val = a.get(ent_k)
                if val and str(val) not in ("None", "unknown", ""):
                    g["entities"].add(f"{ent_k}:{val}")
            ts = ev.get("timestamp") or a.get("timestamp") or a.get("first_seen")
            if ts:
                ts_s = str(ts)
                if not g["first_seen"] or ts_s < g["first_seen"]:
                    g["first_seen"] = ts_s
                if not g["last_seen"] or ts_s > g["last_seen"]:
                    g["last_seen"] = ts_s
            if len(g["sample_records"]) < 10:
                g["sample_records"].append({
                    "event_id": str(ev.get("event_id") or ""),
                    "line_number": ev.get("line_number") or ev.get("source_record_number"),
                    "timestamp": ts,
                    "raw_line": str(ev.get("raw_line") or ev.get("raw") or "")[:500],
                })

    grouped_list = []
    for g in sorted(groups.values(), key=lambda x: (-x["record_count"], x["source_file"], x["alert_type"])):
        grouped_list.append({
            "group_id": g["group_id"],
            "source_file": g["source_file"],
            "alert_type": g["alert_type"],
            "conclusion": g["conclusion"],
            "severity": g["severity"],
            "epistemic_status": g["epistemic_status"],
            "record_count": g["record_count"],
            "associated_alerts": sorted(g["associated_alerts"]),
            "associated_incidents": sorted(g["associated_incidents"]),
            "associated_stages": sorted(g["associated_stages"]),
            "entities": sorted(g["entities"])[:15],
            "first_seen": g["first_seen"],
            "last_seen": g["last_seen"],
            "sample_records": g["sample_records"],
        })

    gaps = []
    for st in (cognitive_investigation or {}).get("stories") or []:
        for gap in st.get("investigation_gaps") or []:
            if gap not in gaps:
                gaps.append(gap)
    per_file = (ingestion_detail or {}).get("per_file") or []
    unrec = sum(int(f.get("unrecognized", 0) or 0) for f in per_file)
    if unrec:
        gaps.append(f"{unrec} unrecognized log line(s) were skipped during ingestion.")

    manifest = evidence_manifest or {}
    return {
        "overview": {
            "total_source_files": len(manifest.get("files") or []),
            "total_evidence_records": total_raw_records,
            "grouped_record_count": len(grouped_list),
            "verified": bool(manifest.get("verified", False)),
            "chain_of_custody_note": (
                "SHA-256 hashes verify byte-level file integrity at ingestion. "
                "They do not establish a formal legal chain of custody or source authenticity."
            ),
        },
        "grouped_records": grouped_list,
        "missing_evidence": gaps,
    }
