"""Tests for modules.enum."""

import json
import subprocess
from unittest.mock import MagicMock

from modules.config import DEFAULT_CONFIG
from modules.enum import build_enum_tasks, export_commands, extract_domain, load_tools, run_enum
from modules.parser import parse_nmap


def test_extract_domain(sample_workspace):
    data = parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    assert extract_domain(data) == "corp.local"


def test_build_enum_tasks_matching_dedup_and_skips(sample_workspace, tmp_path, monkeypatch):
    data = parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    # Mock installed tools: nxc, ssh-audit, testssl, kerbrute
    installed = {"nxc", "ssh-audit", "testssl", "kerbrute"}
    monkeypatch.setattr(
        "modules.enum.resolve_tool",
        lambda bins: f"/usr/bin/{next(b for b in bins if b in installed)}"
        if any(b in installed for b in bins)
        else None,
    )

    wl = tmp_path / "users.txt"
    wl.write_text("admin\n", encoding="utf-8")
    cfg = dict(DEFAULT_CONFIG)
    cfg["wordlists"] = {"users": str(wl), "snmp": "/nonexistent"}

    tasks, skipped = build_enum_tasks(data, cfg, str(tmp_path / "enum"))
    task_ids = {t["id"] for t in tasks}

    # nxc-smb is per_host so 139 and 445 produce only ONE task
    assert "nxc-smb:10.0.0.10" in task_ids
    assert sum(1 for t in tasks if t["plugin"] == "nxc-smb") == 1
    assert "ssh-audit:10.0.0.10:22" in task_ids
    assert "testssl:10.0.0.10:8443" in task_ids
    assert "kerbrute:10.0.0.10:88" in task_ids
    assert "web-files:10.0.0.10:80" in task_ids
    assert any("nuclei" in s for s in skipped)


def test_build_enum_tasks_only_and_skip_filters(sample_workspace, tmp_path, monkeypatch):
    data = parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    monkeypatch.setattr("modules.enum.resolve_tool", lambda bins: f"/usr/bin/{bins[0]}")
    tasks, _ = build_enum_tasks(data, DEFAULT_CONFIG, str(tmp_path / "enum"), only=["ssh-audit"])
    assert len(tasks) == 1
    assert tasks[0]["plugin"] == "ssh-audit"


def test_export_commands(tmp_path):
    tasks = [
        {
            "id": "ssh-audit:10.0.0.1:22",
            "plugin": "ssh-audit",
            "native": False,
            "cmd": "ssh-audit -jj -p 22 10.0.0.1",
            "writes_file": False,
            "outdir": str(tmp_path / "enum" / "ssh-audit"),
            "outfile": str(tmp_path / "enum" / "ssh-audit" / "10.0.0.1_22.json"),
        }
    ]
    main_sh, files = export_commands(tasks, str(tmp_path / "cmds"))
    assert len(files) == 1
    assert (tmp_path / "cmds" / "main.sh").is_file()
    assert "ssh-audit.cmds" in (tmp_path / "cmds" / "main.sh").read_text(encoding="utf-8")


def test_run_enum_executes_and_resumes(sample_workspace, monkeypatch):
    parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    monkeypatch.setattr("modules.enum.resolve_tool", lambda bins: "/usr/bin/ssh-audit" if "ssh-audit" in bins else None)

    mock_run = MagicMock(return_value=subprocess.CompletedProcess(["bash"], 0, '{"ok": true}', ""))
    monkeypatch.setattr(subprocess, "run", mock_run)

    res1 = run_enum(workspace_dir=str(sample_workspace), config=DEFAULT_CONFIG, only=["ssh-audit"])
    assert res1["completed"] == 1
    assert mock_run.call_count == 1
    ssh_out = sample_workspace / "parse-scans" / "ssh-audit" / "10.0.0.10_22.json"
    assert ssh_out.is_file()
    assert json.loads(ssh_out.read_text(encoding="utf-8")) == {"ok": True}

    # Second run should skip completed task (resume)
    res2 = run_enum(workspace_dir=str(sample_workspace), config=DEFAULT_CONFIG, only=["ssh-audit"])
    assert res2["pending"] == 0
    assert mock_run.call_count == 1

    # With force=True it re-runs
    res3 = run_enum(workspace_dir=str(sample_workspace), config=DEFAULT_CONFIG, only=["ssh-audit"], force=True)
    assert res3["pending"] == 1
    assert mock_run.call_count == 2


def test_run_enum_writes_native_format_without_json_wrapper(sample_workspace, monkeypatch):
    parse_nmap(workspace_dir=str(sample_workspace), probe=False)
    monkeypatch.setattr("modules.enum.resolve_tool", lambda bins: "/usr/bin/sslscan" if "sslscan" in bins else None)
    mock_run = MagicMock(return_value=subprocess.CompletedProcess(["bash"], 0, "TLSv1.3 enabled\n", ""))
    monkeypatch.setattr(subprocess, "run", mock_run)

    res = run_enum(workspace_dir=str(sample_workspace), config=DEFAULT_CONFIG, only=["sslscan"])
    assert res["completed"] == 1
    out = sample_workspace / "parse-scans" / "sslscan" / "10.0.0.10_8443.txt"
    assert out.is_file()
    assert out.read_text(encoding="utf-8") == "TLSv1.3 enabled\n"


def test_load_tools_custom_yaml_and_disabled_entry(sample_workspace, tmp_path, monkeypatch):
    custom_yaml = tmp_path / "custom-tools.yaml"
    custom_yaml.write_text(
        """tools:
  my-ssh-check:
    category: tls_ssh
    binaries: [my-ssh-tool]
    services: [ssh]
    ports: [22]
    cmd: "{bin} --target {host}:{port}"
    writes_file: false
    ext: txt
  disabled-tool:
    enabled: false
    binaries: [nope]
    services: [ssh]
    cmd: "{bin} {host}"
""",
        encoding="utf-8",
    )
    loaded = load_tools(str(custom_yaml))
    assert "my-ssh-check" in loaded
    assert "disabled-tool" not in loaded

    data = parse_nmap(workspace_dir=str(sample_workspace), probe=False, tools_file=str(custom_yaml))
    monkeypatch.setattr("modules.enum.resolve_tool", lambda bins: f"/usr/bin/{bins[0]}")
    tasks, _ = build_enum_tasks(data, DEFAULT_CONFIG, str(tmp_path / "parse-scans"), tools_file=str(custom_yaml))
    assert len(tasks) == 1
    assert tasks[0]["plugin"] == "my-ssh-check"
    assert tasks[0]["cmd"] == "my-ssh-tool --target 10.0.0.10:22"
    assert tasks[0]["outfile"].endswith("10.0.0.10_22.txt")
