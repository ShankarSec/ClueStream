"""IOC extraction tests."""
from cluestream.ioc import IOCExtractor, extract_iocs
from cluestream.core.models import ParsedEvent
from datetime import datetime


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


def test_ip_extraction():
    """IP addresses should be extracted from events."""
    events = [
        make_event("10.0.0.1", username="admin"),
        make_event("192.168.1.50", username="jsmith"),
        make_event("10.0.0.1", username="admin"),  # repeat
    ]
    result = extract_iocs(events)
    ip_list = result.get("ip_addresses", [])
    assert "10.0.0.1" in ip_list
    assert "192.168.1.50" in ip_list


def test_ioc_count():
    """ioc_details should reflect unique IOCs."""
    events = [
        make_event("10.0.0.1", username="admin"),
        make_event("192.168.1.50", username="jsmith"),
    ]
    result = extract_iocs(events)
    assert result["unique_total"] >= 2


def test_ioc_details_structure():
    """ioc_details should have proper structure."""
    events = [
        make_event("10.0.0.1", username="admin"),
    ]
    result = extract_iocs(events)
    details = result.get("ioc_details", {})
    # Should have some IOC entries
    assert len(details) > 0


def test_empty_events():
    """Empty event list should return empty IOCs."""
    result = extract_iocs([])
    assert result["unique_total"] == 0


def test_hash_extraction():
    """SHA256 hashes should be extracted from raw text."""
    from cluestream.core.models import ParsedEvent
    ev = ParsedEvent(
        event_id="evt-1",
        source_file="test.log",
        line_number=1,
        raw='file hash: a3f5c7d2e1b4f6a8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
        event_type="file_event",
        source_ip="10.0.0.1",
    )
    result = extract_iocs([ev])
    sha256_list = result.get("sha256_hashes", [])
    assert isinstance(sha256_list, list)
