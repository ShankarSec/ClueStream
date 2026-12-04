"""Detection engine tests."""
from cluestream.engine import run_all_detections, DEFAULT_DETECTION
from cluestream.core.models import ParsedEvent


from datetime import datetime, timezone


def make_event(source_ip, username="testuser", event_type="auth_event", timestamp="2026-01-15T08:30:00Z"):
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    return ParsedEvent(
        event_id="evt-1",
        source_file="test.log",
        line_number=1,
        raw="test raw",
        event_type=event_type,
        timestamp=timestamp,
        username=username,
        source_ip=source_ip,
        hostname="testhost",
    )


def test_ssh_bruteforce_detection():
    """Multiple auth failures from same IP should trigger SSH bruteforce."""
    events = []
    for i in range(5):
        ev = make_event("10.0.0.5", username="admin", event_type="authentication_failure")
        events.append(ev)
    detection = {"ssh_bruteforce": {"threshold": 3, "window_minutes": 10}}
    alerts = run_all_detections(events, detection=detection)
    ssh_alerts = [a for a in alerts if "ssh" in a.get("alert_type", "").lower() or "brute" in a.get("alert_type", "").lower()]
    assert len(ssh_alerts) > 0, f"Expected SSH bruteforce alerts, got {len(ssh_alerts)}"


def test_multi_account_failures():
    """Multiple accounts failing from same IP should trigger multi_account."""
    events = []
    for i, user in enumerate(["user1", "user2", "user3", "user4"]):
        ev = make_event("10.0.0.99", username=user, event_type="authentication_failure")
        events.append(ev)
    detection = {"multi_account": {"threshold": 3, "window_minutes": 10}}
    alerts = run_all_detections(events, detection=detection)
    ma_alerts = [a for a in alerts if "multi_account" in a.get("alert_type", "").lower()]
    assert len(ma_alerts) > 0, f"Expected multi_account alerts, got {len(ma_alerts)}"


def test_no_alerts_on_clean_data():
    """Clean login events should not produce brute force alerts."""
    events = []
    for i in range(2):
        ev = make_event("10.0.0.5", username="admin", event_type="auth_success")
        events.append(ev)
    detection = {"ssh_bruteforce": {"threshold": 3, "window_minutes": 10}}
    alerts = run_all_detections(events, detection=detection)
    ssh_alerts = [a for a in alerts if "ssh" in a.get("alert_type", "").lower() or "brute" in a.get("alert_type", "").lower()]
    assert len(ssh_alerts) == 0, f"Expected 0 SSH bruteforce alerts for clean data, got {len(ssh_alerts)}"


def test_empty_events():
    """Empty event list should return no alerts."""
    alerts = run_all_detections([], detection={})
    assert alerts == []


def test_detection_default_detection_key():
    """DEFAULT_DETECTION should have expected keys."""
    assert "window_minutes" in DEFAULT_DETECTION
    assert "ssh_bruteforce" in DEFAULT_DETECTION
    assert DEFAULT_DETECTION["window_minutes"] > 0


def test_alert_has_required_fields():
    """Alerts should have required fields."""
    events = []
    for i in range(5):
        ev = make_event("10.0.0.5", username="admin", event_type="auth_failure")
        events.append(ev)
    detection = {"ssh_bruteforce": {"threshold": 3, "window_minutes": 10}}
    alerts = run_all_detections(events, detection=detection)
    if alerts:
        a = alerts[0]
        assert "alert_id" in a
        assert "alert_type" in a
        assert "name" in a
        assert "severity" in a
        assert "confidence" in a
        assert "evidence" in a
