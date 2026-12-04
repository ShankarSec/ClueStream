"""Configuration loading and validation tests."""
import tempfile
import os
from pathlib import Path

from cluestream.config import load_config, ConfigError, parse_overrides


def test_default_config_loads():
    """Built-in defaults should load without a config file."""
    cfg = load_config()
    assert cfg["max_events"] == 1_000_000
    assert cfg["max_line_length"] == 8192
    assert cfg["detection"]["window_minutes"] > 0
    assert cfg["sigma"]["enabled"] is True
    assert cfg["report"]["redact_sensitive"] is False


def test_config_yaml_loading():
    """Loading a YAML config file should override defaults."""
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.yaml"
        cfg_path.write_text("max_events: 50000\nmax_line_length: 4096\n")
        cfg = load_config(str(cfg_path))
        assert cfg["max_events"] == 50000
        assert cfg["max_line_length"] == 4096


def test_config_validation_max_events_bounds():
    """max_events outside bounds should raise ConfigError."""
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.yaml"
        cfg_path.write_text("max_events: 500\n")  # below minimum of 1000
        try:
            load_config(str(cfg_path))
            assert False, "Expected ConfigError"
        except ConfigError:
            pass


def test_config_validation_invalid_investigation_mode():
    """Invalid investigation.mode should raise ConfigError."""
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.yaml"
        cfg_path.write_text("investigation:\n  mode: invalid\n")
        try:
            load_config(str(cfg_path))
            assert False, "Expected ConfigError"
        except ConfigError:
            pass


def test_parse_overrides_nested():
    """--set KEY=VALUE should produce nested dicts."""
    overrides = parse_overrides(["detection.ssh_bruteforce.threshold=5", "dedup.window_minutes=10"])
    assert overrides["detection"]["ssh_bruteforce"]["threshold"] == 5
    assert overrides["dedup"]["window_minutes"] == 10


def test_parse_overrides_boolean():
    """Boolean strings should be coerced."""
    overrides = parse_overrides(["report.redact_sensitive=true", "sigma.enabled=false"])
    assert overrides["report"]["redact_sensitive"] is True
    assert overrides["sigma"]["enabled"] is False


def test_parse_overrides_empty_key():
    """Empty key should raise ConfigError."""
    try:
        parse_overrides(["=value"])
        assert False, "Expected ConfigError"
    except ConfigError:
        pass


def test_parse_overrides_no_equals():
    """Missing '=' should raise ConfigError."""
    try:
        parse_overrides(["justakey"])
        assert False, "Expected ConfigError"
    except ConfigError:
        pass


def test_default_year_validation():
    """default_year must be 'auto' or a four-digit year."""
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.yaml"
        cfg_path.write_text("default_year: 202\n")  # only 3 digits
        try:
            load_config(str(cfg_path))
            assert False, "Expected ConfigError"
        except ConfigError:
            pass

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.yaml"
        cfg_path.write_text("default_year: 2026\n")
        cfg = load_config(str(cfg_path))
        assert cfg["default_year"] == 2026
