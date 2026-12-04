"""Asset registry tests."""
import tempfile
import os
from pathlib import Path

from cluestream.asset_registry import AssetRegistry, AssetRecord


def test_asset_register_and_get():
    """Register an asset and retrieve it by ID."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        rec = registry.register("ip", "10.0.0.5", source_file="test.log")
        assert rec.asset_id is not None
        assert rec.value == "10.0.0.5"
        assert rec.asset_type == "ip"
        assert rec.observation_count == 1

        retrieved = registry.get(rec.asset_id)
        assert retrieved is not None
        assert retrieved.value == "10.0.0.5"
        assert retrieved.observation_count == 1


def test_asset_register_increment_count():
    """Registering the same asset twice should increment observation count."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        registry.register("ip", "10.0.0.5", source_file="file1.log")
        rec = registry.register("ip", "10.0.0.5", source_file="file2.log")
        assert rec.observation_count == 2
        assert "file1.log" in rec.source_files
        assert "file2.log" in rec.source_files


def test_asset_get_by_value():
    """Get asset by type and value."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        registry.register("ip", "10.0.0.5", source_file="test.log")
        retrieved = registry.get_by_value("ip", "10.0.0.5")
        assert retrieved is not None
        assert retrieved.value == "10.0.0.5"


def test_asset_list_by_type():
    """List assets filtered by type."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        registry.register("ip", "10.0.0.1", source_file="f1.log")
        registry.register("ip", "10.0.0.2", source_file="f2.log")
        registry.register("user", "admin", source_file="f3.log")
        ips = registry.list_assets("ip")
        users = registry.list_assets("user")
        assert len(ips) == 2
        assert len(users) == 1


def test_asset_search():
    """Search assets by value."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        registry.register("ip", "10.0.0.5", source_file="f1.log")
        registry.register("ip", "10.0.0.6", source_file="f2.log")
        registry.register("user", "admin", source_file="f3.log")
        results = registry.search("10.0.0.5")
        assert len(results) == 1
        assert results[0].value == "10.0.0.5"


def test_asset_risk_score():
    """Update risk score for an asset."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        rec = registry.register("ip", "10.0.0.5", source_file="f1.log")
        registry.update_risk_score(rec.asset_id, 85.0)
        updated = registry.get(rec.asset_id)
        assert updated.risk_score == 85.0


def test_asset_tags():
    """Add and remove tags from an asset."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        rec = registry.register("ip", "10.0.0.5", source_file="f1.log")
        registry.add_tag(rec.asset_id, "suspicious")
        registry.add_tag(rec.asset_id, "external")
        updated = registry.get(rec.asset_id)
        assert "suspicious" in updated.tags
        assert "external" in updated.tags
        registry.remove_tag(rec.asset_id, "suspicious")
        updated2 = registry.get(rec.asset_id)
        assert "suspicious" not in updated2.tags
        assert "external" in updated2.tags


def test_asset_summary():
    """Get summary statistics."""
    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        registry.register("ip", "10.0.0.1", source_file="f1.log")
        registry.register("ip", "10.0.0.2", source_file="f2.log")
        registry.register("user", "admin", source_file="f3.log")
        summary = registry.summary()
        assert summary["total_assets"] == 3
        assert summary["by_type"]["ip"] == 2
        assert summary["by_type"]["user"] == 1

    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "assets.json"
        registry = AssetRegistry(reg_path)
        summary = registry.summary()
        assert summary["total_assets"] == 0
        assert summary["by_type"] == {}
