"""Engine invocation shared by the REST API handlers.

``create_engine()`` returns a mapping, while tests and third-party callers
often pass an object exposing ``run_detection``. Both shapes are supported so
the live API actually works with the engine it is given.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

__all__ = ["run_detection"]


def run_detection(
    engine: Any,
    events: List[Any],
    detection: Optional[Dict[str, Any]] = None,
    window_minutes: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Run the configured detection engine on a batch of events."""
    if isinstance(engine, dict):
        func = engine.get("run_detection")
    else:
        func = getattr(engine, "run_detection", None)
    if func is None or not callable(func):
        raise RuntimeError("Detection engine has no run_detection function")

    kwargs: Dict[str, Any] = {}
    if detection:
        kwargs["detection"] = detection
    if window_minutes is not None:
        kwargs["window_minutes"] = window_minutes
    try:
        return func(events, **kwargs) or []
    except TypeError:
        # Minimal/custom engines may only accept the events argument.
        return func(events) or []
