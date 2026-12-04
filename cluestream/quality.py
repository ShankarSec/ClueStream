"""Detection-quality self-assessment from the bundled labelled corpus.

Every sample in ``samples/test_logs/security-log-samples`` has a benign/malicious
label.  This module runs the real analysis pipeline over those samples and
derives file-level precision/recall plus per-alert-type signal counts.  Results
are labelled DERIVED: they describe this corpus, not production efficacy.

The corpus also lists expected rules from an external reference rule set
(``LTR-...``).  Those rule IDs are not bundled with ClueStream, so they are
reported for traceability but are not used as ground truth for scoring.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

from .config import load_config
from .pipeline import run_analysis

DEFAULT_CORPUS = Path(__file__).resolve().parent.parent / "samples" / "test_logs" / "security-log-samples"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def _matches(expected: str, triggered_titles: List[str]) -> bool:
    want = _slug(expected)
    if not want:
        return False
    for title in triggered_titles:
        got = _slug(title)
        if got and (got in want or want.endswith(got)):
            return True
    return False


def _scores(tp: int, fp: int, fn: int) -> Dict[str, Any]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4)}


def build_quality_report(corpus: str | Path | None = None, *, max_files: int = 200) -> Dict[str, Any]:
    """Run analysis over labelled samples and return derived quality metrics."""
    root = Path(corpus or DEFAULT_CORPUS).resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"corpus manifest not found: {manifest_path}")
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError("corpus manifest must be a JSON list")

    cfg = load_config()
    totals = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    files: List[Dict[str, Any]] = []
    signals: Dict[str, Dict[str, int]] = {}
    assessed = 0

    for entry in entries[:max_files]:
        if not isinstance(entry, dict):
            continue
        rel = str(entry.get("path") or "")
        label = str(entry.get("label") or "").lower()
        if label not in ("benign", "malicious"):
            continue
        path = (root / rel).resolve()
        if root not in path.parents or not path.is_file():
            continue
        try:
            result = run_analysis(str(path), config=cfg)
        except Exception as exc:  # one bad sample must not abort the corpus run
            files.append({"path": rel, "label": label, "status": "NOT ASSESSED",
                          "detail": str(exc)[:200]})
            continue
        assessed += 1
        alert_types = [str(a.get("alert_type") or "") for a in (result.alerts or [])]
        signal_types = [t for t in alert_types if t and t != "ATTACK_CHAIN"]
        detected = bool(signal_types)
        outcome = ("tp" if label == "malicious" and detected else
                   "fp" if label == "benign" and detected else
                   "fn" if label == "malicious" else "tn")
        totals[outcome] += 1

        sigma = (result.detection_metrics or {}).get("sigma") or {}
        titles = [str(r.get("title") or "") for r in sigma.get("top_rules", []) if isinstance(r, dict)]
        expected = [str(x) for x in (entry.get("sigma_rules") or [])]
        for alert_type in dict.fromkeys(signal_types):
            slot = signals.setdefault(alert_type, {"malicious_hits": 0, "benign_hits": 0})
            slot["malicious_hits" if label == "malicious" else "benign_hits"] += 1

        files.append({
            "path": rel,
            "label": label,
            "status": "ASSESSED",
            "outcome": outcome.upper(),
            "detected": detected,
            "alert_count": len(alert_types),
            "signal_types": sorted(set(signal_types)),
            "reference_rules": expected,
            "reference_rules_matched": sorted(r for r in expected if _matches(r, titles)),
        })

    return {
        "epistemic_status": "DERIVED",
        "note": ("Measured on the bundled labelled corpus only; not a production detection-efficacy claim. "
                 "Corpus reference rule IDs (LTR-...) are external and are not scored."),
        "corpus": str(root),
        "entries_in_manifest": len(entries),
        "files_assessed": assessed,
        "totals": totals,
        "overall": _scores(totals["tp"], totals["fp"], totals["fn"]),
        "tn": totals["tn"],
        "alert_type_signals": dict(sorted(signals.items())),
        "files": files,
    }


def format_quality(result: Dict[str, Any]) -> str:
    o = result["overall"]
    lines = [
        "CLUESTREAM DETECTION-QUALITY SELF-ASSESSMENT", "=" * 62,
        f"Corpus: {result['corpus']}",
        f"Files assessed: {result['files_assessed']} / {result['entries_in_manifest']}",
        "",
        "File-level outcome (label vs any non-chain alert):",
        f"  TP={o['tp']}  FP={o['fp']}  TN={result['tn']}  FN={o['fn']}",
        f"  precision={o['precision']:.3f}  recall={o['recall']:.3f}  F1={o['f1']:.3f}",
        "",
        f"{'Alert type':<48}{'Malicious hits':>16}{'Benign hits':>13}",
    ]
    for name, counts in sorted(result["alert_type_signals"].items(),
                               key=lambda kv: (-kv[1]["malicious_hits"], kv[0])):
        lines.append(f"{name[:47]:<48}{counts['malicious_hits']:>16}{counts['benign_hits']:>13}")
    lines += ["", result["note"]]
    return "\n".join(lines)
