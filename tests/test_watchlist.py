"""Watchlist tests."""
from cluestream.watchlist import build_watchlist, apply_watchlist, Watchlist


def test_watchlist_creation():
    """Create a watchlist from config."""
    wl = build_watchlist({
        "watchlist": {
            "ip_addresses": ["10.0.0.5", "192.168.1.50"],
            "sha256_hashes": ["abc123"],
        }
    })
    assert wl.is_enabled() is True
    assert wl.count() == 3
    assert wl.contains("ip_addresses", "10.0.0.5") is True
    assert wl.contains("ip_addresses", "10.0.0.99") is False
    assert wl.contains("sha256_hashes", "abc123") is True


def test_watchlist_empty():
    """Empty watchlist should be disabled."""
    wl = build_watchlist({})
    assert wl.is_enabled() is False
    assert wl.count() == 0

    wl2 = build_watchlist(None)
    assert wl2.is_enabled() is False


def test_watchlist_summary():
    """Watchlist summary should return per-category counts."""
    wl = build_watchlist({
        "watchlist": {
            "ip_addresses": ["1.2.3.4", "5.6.7.8"],
            "domains": ["evil.com"],
        }
    })
    summary = wl.summary()
    assert summary["ip_addresses"] == 2
    assert summary["domains"] == 1


def test_apply_watchlist():
    """Apply watchlist to IOC results."""
    from cluestream.core.models import ParsedEvent
    from cluestream.ioc import extract_iocs
    from datetime import datetime, timezone

    watchlist = build_watchlist({
        "watchlist": {
            "ip_addresses": ["10.0.0.5"],
        }
    })

    ev = ParsedEvent(
        event_id="evt-1",
        source_file="test.log",
        line_number=1,
        raw="10.0.0.5 - bad activity",
        event_type="auth_failure",
        timestamp=datetime.now(timezone.utc),
        username="admin",
        source_ip="10.0.0.5",
        hostname="testhost",
    )

    result = extract_iocs([ev])
    result = apply_watchlist(result, watchlist)

    assert result["watchlist_hit_count"] == 1
    assert len(result["watchlist_hits"]) == 1
    assert result["watchlist_hits"][0]["value"] == "10.0.0.5"

    # Check that the IOC detail has watchlist_match=True
    details = result.get("ioc_details", {})
    for key, detail in details.items():
        if detail.get("value") == "10.0.0.5":
            assert detail["watchlist_match"] is True
            break

def test_apply_watchlist_disabled():
    """apply_watchlist with disabled watchlist should not modify results."""
    from cluestream.core.models import ParsedEvent
    from cluestream.ioc import extract_iocs
    from datetime import datetime, timezone

    watchlist = build_watchlist({})
    assert watchlist.is_enabled() is False

    ev = ParsedEvent(
        event_id="evt-1",
        source_file="test.log",
        line_number=1,
        raw="test raw",
        event_type="auth_event",
        timestamp=datetime.now(timezone.utc),
        username="admin",
        source_ip="10.0.0.5",
        hostname="testhost",
    )

    result = extract_iocs([ev])
    result = apply_watchlist(result, watchlist)

    assert result.get("watchlist_hit_count", 0) == 0
    assert result.get("watchlist_hits", []) == []
