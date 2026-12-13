"""Tests for modules.config."""

import pytest

from modules.config import (
    DEFAULT_CONFIG,
    ensure_workspace,
    load_config,
    load_state,
    sanitize_name,
    save_state,
)


def test_load_config_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = load_config()
    assert cfg["parallel"] == DEFAULT_CONFIG["parallel"]
    assert cfg["wordlists"]["users"] == DEFAULT_CONFIG["wordlists"]["users"]


def test_load_config_yaml_merge(tmp_path):
    cfg_file = tmp_path / "custom.yaml"
    cfg_file.write_text("parallel: 8\nwordlists:\n  users: /tmp/u.txt\n", encoding="utf-8")
    cfg = load_config(str(cfg_file))
    assert cfg["parallel"] == 8
    assert cfg["wordlists"]["users"] == "/tmp/u.txt"
    assert cfg["wordlists"]["snmp"] == DEFAULT_CONFIG["wordlists"]["snmp"]


def test_load_config_missing_explicit_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_config(str(tmp_path / "nope.yaml"))


def test_sanitize_name():
    assert sanitize_name("10.0.0.0/24") == "10.0.0.0_24"
    assert sanitize_name("host:8443 / test") == "host_8443_test"


def test_workspace_and_atomic_state(tmp_path):
    ws = tmp_path / "eng1"
    paths = ensure_workspace(str(ws))
    assert (ws / "scan-outputs" / "naabu-portsonly").is_dir()
    assert (ws / "scan-outputs" / "nmap-portsonly").is_dir()
    assert (ws / "scan-outputs" / "openports-comparison").is_dir()
    assert (ws / "scan-outputs" / "nmap-full-openportsonly").is_dir()
    assert (ws / "parser-output").is_dir()
    assert (ws / "parse-scans").is_dir()

    state = load_state(str(ws))
    assert state["scans"] == []
    state["parsed_at"] = "2026-01-01T00:00:00Z"
    save_state(str(ws), state)

    reloaded = load_state(str(ws))
    assert reloaded["parsed_at"] == "2026-01-01T00:00:00Z"
    assert not (ws / "state.json.tmp").exists()
    assert paths["state"].endswith("state.json")
