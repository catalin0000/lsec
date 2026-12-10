"""Tests for modules.scan."""

import json
import subprocess
from unittest.mock import MagicMock

from modules.scan import (
    build_discovery_cmd,
    build_targeted_nmap_cmd,
    check_status,
    generate_commands,
    parse_discovery_ports,
    retrieve_scan,
    run_scan,
)


def test_generate_commands_profiles_and_flags():
    cmds = generate_commands(
        ["10.0.0.1"],
        "/tmp/out",
        profile="standard",
        tcp_only=True,
        use_sudo=True,
        excludes=["10.0.0.2"],
    )
    assert len(cmds) == 1
    assert cmds[0].startswith("sudo nmap ")
    assert "--exclude 10.0.0.2" in cmds[0]
    assert ".tcp" in cmds[0]


def test_parse_discovery_ports(tmp_path):
    nmap_gnmap = tmp_path / "nmap.gnmap"
    nmap_gnmap.write_text("Host: 10.0.0.1 ()\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///\n")
    assert parse_discovery_ports(str(nmap_gnmap), tool="nmap") == [22, 443]

    naabu_out = tmp_path / "naabu.txt"
    naabu_out.write_text("10.0.0.1:80\n10.0.0.1:8080\n")
    assert parse_discovery_ports(str(naabu_out), tool="naabu") == [80, 8080]

    masscan_out = tmp_path / "masscan.txt"
    masscan_out.write_text("open tcp 445 10.0.0.1 1700000000\n")
    assert parse_discovery_ports(str(masscan_out), tool="masscan") == [445]


def test_discovery_and_targeted_cmd():
    dcmd = build_discovery_cmd("10.0.0.1", "/tmp/d.gnmap", tool="nmap", use_sudo=True)
    assert "sudo nmap -p-" in dcmd
    tcmd = build_targeted_nmap_cmd("10.0.0.1", [80, 22, 80], "/tmp/out")
    assert "-p 22,80" in tcmd


def test_run_scan_local_dry_run(tmp_path):
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    res = run_scan(str(tfile), workspace_dir=str(ws), profile="quick", dry_run=True, resolve_dns=False)
    assert res["dry_run"] is True
    assert res["command_count"] == 1
    assert (ws / "scan" / "nmap-commands.txt").is_file()


def test_run_scan_remote_empty_stdout_rc_zero_succeeds(tmp_path, monkeypatch):
    """Verify ssh_exec rc == 0 succeeds even when stdout is empty (regression test)."""
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"

    monkeypatch.setattr("modules.scan.ssh_exec", lambda host, cmd, timeout=60: ("", "", 0))
    monkeypatch.setattr("modules.scan.sync_to_remote", lambda host, l, r, timeout=300: True)

    rec = run_scan(
        str(tfile),
        workspace_dir=str(ws),
        profile="quick",
        jump_host="jumpbox",
        resolve_dns=False,
    )
    assert rec["jump_host"] == "jumpbox"
    assert rec["remote_path"].startswith("/tmp/lsec/ws-")
    assert rec["tmux_session"].startswith("lsec-ws-")
    assert (ws / "scan" / ".remote-manifest.json").is_file()


def test_check_status_and_retrieve(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    scan_dir = ws / "scan"
    scan_dir.mkdir(parents=True)
    manifest = {
        "jump_host": "jumpbox",
        "remote_path": "/tmp/lsec/ws-1",
        "tmux_session": "lsec-ws-1",
        "command_count": 2,
    }
    (scan_dir / ".remote-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def fake_ssh(host, cmd, timeout=60):
        if "has-session" in cmd:
            return ("", "", 1)  # not running
        if "wc -l" in cmd:
            return ("2\n", "", 0)
        return ("", "", 0)

    monkeypatch.setattr("modules.scan.ssh_exec", fake_ssh)
    st = check_status(str(ws))
    assert st["running"] is False
    assert st["completed_xml"] == 2

    monkeypatch.setattr("modules.scan.sync_from_remote", lambda host, r, l, timeout=300: True)
    assert retrieve_scan(str(ws)) is True
