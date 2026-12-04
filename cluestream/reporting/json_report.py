"""JSON report writer."""
from __future__ import annotations

import json
from typing import Dict

from ._common import _open_write
from .narrative import build_narrative, check_profile, save_narrative_profile
from .report_data import prepare_report_data


def save_json_report(
    result_dict: Dict,
    output_file: str,
    profile: str = "full",
) -> None:
    """Write canonical JSON report from AnalysisResult.to_dict().

    Enhanced investigations additionally carry a deterministic, additive
    ``report`` section prepared from existing intelligence.  Legacy output is
    unchanged because no such section is emitted when no enhanced data exists.
    ``profile="narrative"`` writes the bounded analyst-first narrative view.
    """
    check_profile(profile)
    if profile == "narrative":
        save_narrative_profile(build_narrative(result_dict), output_file, "json")
        return
    payload = result_dict
    prepared = prepare_report_data(result_dict)
    if prepared["has_enhanced"]:
        payload = {**result_dict, "report": prepared}
    with _open_write(output_file) as f:
        json.dump(payload, f, indent=2, default=str)
