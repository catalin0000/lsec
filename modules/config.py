"""Configuration loading, workspace paths, and atomic state management."""

import copy
import json
import os
import re
from datetime import datetime, timezone

import yaml

DEFAULT_CONFIG = {
    "workspace": "workspace",
    "parallel": 4,
    "probe_workers": 50,
    "enum_workers": 4,
    "probe_timeout": 3.0,
    "tool_timeout": 180,
    "transfer_timeout": 300,
    "remote_base": "/tmp/lsec",
    "jump_host": None,
    "proxy": None,
    "domain": "",
    "tools_file": None,
    "wordlists": {
        "users": "/usr/share/wordlists/users.txt",
        "snmp": "/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt",
    },
    "tools": {},
}

AUTO_CONFIG_PATHS = [
    "lsec.yaml",
    "config.yaml",
    os.path.expanduser("~/.config/lsec/config.yaml"),
]


def _deep_merge(base, override):
    """Recursively merge override dict into base dict."""
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def load_config(config_path=None):
    """Load YAML config merged over DEFAULT_CONFIG."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    path_to_load = None

    if config_path:
        if not os.path.isfile(config_path):
            raise FileNotFoundError(f"Config file not found: {config_path}")
        path_to_load = config_path
    else:
        for candidate in AUTO_CONFIG_PATHS:
            if os.path.isfile(candidate):
                path_to_load = candidate
                break

    if not path_to_load:
        return cfg

    with open(path_to_load, "r", encoding="utf-8") as f:
        loaded = yaml.safe_load(f)

    if loaded is None:
        return cfg
    if not isinstance(loaded, dict):
        raise ValueError(f"Config file must contain a YAML mapping: {path_to_load}")

    return _deep_merge(cfg, loaded)


def sanitize_name(value):
    """Sanitize a string for safe filenames and tmux session names."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value).strip())
    return cleaned.strip("_") or "default"


def get_workspace_paths(workspace_dir):
    """Return standard paths inside an engagement workspace."""
    root = os.path.abspath(workspace_dir)
    scan_dir = os.path.join(root, "scan-outputs")
    naabu_dir = os.path.join(scan_dir, "naabu-portsonly")
    nmap_portsonly_dir = os.path.join(scan_dir, "nmap-portsonly")
    comparison_dir = os.path.join(scan_dir, "openports-comparison")
    nmap_full_dir = os.path.join(scan_dir, "nmap-full-openportsonly")
    parser_output_dir = os.path.join(root, "parser-output")
    parse_scans_dir = os.path.join(root, "parse-scans")
    return {
        "root": root,
        "state": os.path.join(root, "state.json"),
        "targets": os.path.join(root, "targets.txt"),
        "hosts_map": os.path.join(root, "hosts-map.json"),
        "scan_dir": scan_dir,
        "naabu_dir": naabu_dir,
        "nmap_portsonly_dir": nmap_portsonly_dir,
        "comparison_dir": comparison_dir,
        "nmap_full_dir": nmap_full_dir,
        "nmap_dir": nmap_full_dir,
        "commands_file": os.path.join(scan_dir, "scan-commands.txt"),
        "remote_manifest": os.path.join(scan_dir, ".remote-manifest.json"),
        "parser_output_dir": parser_output_dir,
        "parsed_json": os.path.join(parser_output_dir, "parsed.json"),
        "tls_ports_json": os.path.join(parser_output_dir, "tls-ports.json"),
        "planned_commands_json": os.path.join(parser_output_dir, "planned-commands.json"),
        "planned_commands_txt": os.path.join(parser_output_dir, "planned-commands.txt"),
        "parse_scans_dir": parse_scans_dir,
        "enum_dir": parse_scans_dir,
        "cmds_dir": os.path.join(root, "cmds"),
    }


def ensure_workspace(workspace_dir):
    """Create workspace directory structure and return its paths."""
    paths = get_workspace_paths(workspace_dir)
    for key in (
        "root",
        "scan_dir",
        "naabu_dir",
        "nmap_portsonly_dir",
        "comparison_dir",
        "nmap_full_dir",
        "parser_output_dir",
        "parse_scans_dir",
    ):
        os.makedirs(paths[key], exist_ok=True)
    return paths


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_state(workspace_dir):
    """Load workspace state.json or return a fresh state dict."""
    paths = get_workspace_paths(workspace_dir)
    state_path = paths["state"]
    if os.path.isfile(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                data.setdefault("scans", [])
                data.setdefault("parsed_at", None)
                data.setdefault("enum_completed", {})
                return data
        except (json.JSONDecodeError, OSError):
            pass

    now = _now_iso()
    return {
        "workspace": paths["root"],
        "created_at": now,
        "updated_at": now,
        "scans": [],
        "parsed_at": None,
        "enum_completed": {},
    }


def save_state(workspace_dir, state):
    """Atomically write workspace state.json."""
    paths = get_workspace_paths(workspace_dir)
    os.makedirs(paths["root"], exist_ok=True)
    state["updated_at"] = _now_iso()
    state_path = paths["state"]
    tmp_path = state_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp_path, state_path)
