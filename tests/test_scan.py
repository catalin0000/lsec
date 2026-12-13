"""Tests for modules.scan (4-stage naabu + nmap port-only -> compare -> full nmap)."""

import json
import os
import subprocess

from modules.scan import (
    build_naabu_cmd,
    build_nmap_full_cmd,
    build_nmap_portsonly_cmd,
    check_status,
    compare_open_ports,
    generate_discovery_commands,
    parse_naabu_dir,
    parse_nmap_portsonly_dir,
    retrieve_scan,
    run_scan,
)

SAMPLE_PORTSONLY_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/></port>
      <port protocol="tcp" portid="80"><state state="open"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/></port>
    </ports>
  </host>
  <host>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>
"""


def test_command_builders():
    naabu_cmd = build_naabu_cmd("10.0.0.1", "/tmp/naabu.txt", use_sudo=True, excludes=["10.0.0.9"])
    assert naabu_cmd.startswith("sudo naabu -host 10.0.0.1")
    assert "-exclude-hosts 10.0.0.9" in naabu_cmd
    assert "-silent" in naabu_cmd

    nmap_po = build_nmap_portsonly_cmd("10.0.0.1", "/tmp/10.0.0.1.tcp", excludes=["10.0.0.9"])
    assert nmap_po.startswith("nmap ")
    assert "-sV" not in nmap_po
    assert "-sC" not in nmap_po
    assert " -A " not in nmap_po
    assert "--script" not in nmap_po
    assert "--exclude 10.0.0.9" in nmap_po

    full_unpriv = build_nmap_full_cmd("10.0.0.1", [80, 22, 80], "/tmp/full")
    assert "-sV -sC -T4" in full_unpriv
    assert "-p 22,80" in full_unpriv

    full_sudo = build_nmap_full_cmd("10.0.0.1", [443], "/tmp/full", use_sudo=True)
    assert full_sudo.startswith("sudo nmap -A -T4 -p 443")


def test_generate_discovery_commands():
    cmds = generate_discovery_commands(
        ["10.0.0.1"],
        "/tmp/naabu-portsonly",
        "/tmp/nmap-portsonly",
        profile="standard",
        tcp_only=True,
    )
    assert len(cmds["naabu_tcp"]) == 1
    assert len(cmds["nmap_tcp"]) == 1
    assert cmds["naabu_udp"] == []
    assert cmds["nmap_udp"] == []

    cmds_both = generate_discovery_commands(
        ["10.0.0.1"],
        "/tmp/naabu-portsonly",
        "/tmp/nmap-portsonly",
        profile="standard",
    )
    assert len(cmds_both["naabu_tcp"]) == 1
    assert len(cmds_both["nmap_tcp"]) == 1
    assert len(cmds_both["naabu_udp"]) == 1
    assert len(cmds_both["nmap_udp"]) == 1
    assert "-p u:" in cmds_both["naabu_udp"][0]

    cmds_default = generate_discovery_commands(
        ["10.0.0.1"],
        "/tmp/naabu-portsonly",
        "/tmp/nmap-portsonly",
    )
    assert "-p- --min-rate 1000 -T4" in cmds_default["nmap_tcp"][0]
    assert "--open" not in cmds_default["nmap_tcp"][0]
    assert "-sU -p- --min-rate 2000 -T4" in cmds_default["nmap_udp"][0]
    assert "--open" not in cmds_default["nmap_udp"][0]


def test_parse_naabu_dir_and_hostname_normalization(tmp_path):
    naabu_dir = tmp_path / "naabu-portsonly"
    naabu_dir.mkdir()
    (naabu_dir / "web.txt").write_text("web.example.local:80\nweb.example.local:8080\n10.0.0.2:445\n", encoding="utf-8")

    parsed = parse_naabu_dir(str(naabu_dir), hosts_map={"10.0.0.1": ["web.example.local"]})
    assert parsed == {
        "10.0.0.1": [80, 8080],
        "10.0.0.2": [445],
    }


def test_parse_nmap_portsonly_dir_xml_and_gnmap_fallback(tmp_path):
    nmap_dir = tmp_path / "nmap-portsonly"
    nmap_dir.mkdir()
    (nmap_dir / "scan1.xml").write_text(SAMPLE_PORTSONLY_XML, encoding="utf-8")
    (nmap_dir / "broken.xml").write_text("<nmaprun><unclosed>", encoding="utf-8")
    (nmap_dir / "scan2.gnmap").write_text(
        "Host: 10.0.0.3 ()\tPorts: 3389/open/tcp//ms-wbt-server///, 53/open/udp//domain///\n",
        encoding="utf-8",
    )

    tcp_ports = parse_nmap_portsonly_dir(str(nmap_dir), protocol="tcp")
    assert tcp_ports == {
        "10.0.0.1": [22, 80],
        "10.0.0.2": [445],
        "10.0.0.3": [3389],
    }
    udp_ports = parse_nmap_portsonly_dir(str(nmap_dir), protocol="udp")
    assert udp_ports == {"10.0.0.3": [53]}


def test_compare_open_ports(tmp_path):
    naabu_dir = tmp_path / "naabu-portsonly"
    nmap_dir = tmp_path / "nmap-portsonly"
    comp_dir = tmp_path / "openports-comparison"
    naabu_dir.mkdir()
    nmap_dir.mkdir()

    (naabu_dir / "t1.txt").write_text("10.0.0.1:80\n10.0.0.1:8080\n", encoding="utf-8")
    (nmap_dir / "t1.xml").write_text(SAMPLE_PORTSONLY_XML, encoding="utf-8")

    result = compare_open_ports(str(naabu_dir), str(nmap_dir), str(comp_dir))
    assert result["hosts"]["10.0.0.1"] == {
        "naabu": [80, 8080],
        "nmap": [22, 80],
        "both": [80],
        "naabu_only": [8080],
        "nmap_only": [22],
        "union": [22, 80, 8080],
    }
    assert result["hosts"]["10.0.0.2"]["nmap_only"] == [445]
    assert result["summary"]["total_hosts"] == 2
    assert result["summary"]["hosts_with_differences"] == 2

    assert (comp_dir / "comparison.json").is_file()
    assert (comp_dir / "comparison.txt").is_file()
    open_ports_txt = (comp_dir / "open-ports.txt").read_text(encoding="utf-8")
    assert "10.0.0.1: 22,80,8080" in open_ports_txt
    assert "10.0.0.2: 445" in open_ports_txt


def test_run_scan_local_dry_run(tmp_path):
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    res = run_scan(str(tfile), workspace_dir=str(ws), profile="quick", dry_run=True, resolve_dns=False)
    assert res["dry_run"] is True
    assert res["command_count"] == 2  # 1 naabu + 1 nmap port-only
    assert (ws / "scan-outputs" / "scan-commands.txt").is_file()
    assert (ws / "scan-outputs" / "naabu-portsonly").is_dir()
    assert (ws / "scan-outputs" / "nmap-portsonly").is_dir()
    assert (ws / "scan-outputs" / "openports-comparison").is_dir()
    assert (ws / "scan-outputs" / "nmap-full-openportsonly").is_dir()


def test_run_scan_local_full_4_stage_pipeline(tmp_path, monkeypatch):
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    executed = []

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name in ("naabu", "nmap") else None)

    def fake_run(args, check=False):
        executed.append(args)
        if args[0] == "naabu":
            out_idx = args.index("-o") + 1
            with open(args[out_idx], "w", encoding="utf-8") as f:
                f.write("10.0.0.1:80\n10.0.0.1:8443\n")
        elif args[0] == "nmap" and "-sV" not in args:
            oa_idx = args.index("-oA") + 1
            with open(args[oa_idx] + ".xml", "w", encoding="utf-8") as f:
                f.write(SAMPLE_PORTSONLY_XML)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr("subprocess.run", fake_run)

    rec = run_scan(
        str(tfile),
        workspace_dir=str(ws),
        profile="quick",
        wait=True,
        resolve_dns=False,
    )
    assert rec["status"] == "completed"
    assert rec["open_hosts"] == 2
    assert rec["full_scan_count"] == 2

    # Step 4 should run per-IP full nmap on union open ports only
    full_cmds = [a for a in executed if a[0] == "nmap" and "-sV" in a]
    assert len(full_cmds) == 2
    joined = [" ".join(c) for c in full_cmds]
    assert any("-p 22,80,8443" in c and "10.0.0.1" in c for c in joined)
    assert any("-p 445" in c and "10.0.0.2" in c for c in joined)
    assert (ws / "scan-outputs" / "openports-comparison" / "tcp-comparison.json").is_file()
    assert (ws / "scan-outputs" / "openports-comparison" / "comparison.json").is_file()


def test_run_scan_tcp_then_udp_sequential_order(tmp_path, monkeypatch):
    """Verify all 4 TCP steps complete before UDP Step 1 starts."""
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    events = []

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name in ("naabu", "nmap") else None)

    def fake_run(args, check=False):
        cmd_str = " ".join(args)
        if args[0] == "naabu":
            out_idx = args.index("-o") + 1
            if "-p u:" in cmd_str:
                events.append("udp_naabu")
                with open(args[out_idx], "w", encoding="utf-8") as f:
                    f.write("10.0.0.1:53\n")
            else:
                events.append("tcp_naabu")
                with open(args[out_idx], "w", encoding="utf-8") as f:
                    f.write("10.0.0.1:80\n")
        elif args[0] == "nmap":
            oa_idx = args.index("-oA") + 1
            if "-sU" in args and "-sV" not in args:
                events.append("udp_nmap_portsonly")
                with open(args[oa_idx] + ".gnmap", "w", encoding="utf-8") as f:
                    f.write("Host: 10.0.0.1 ()\tPorts: 161/open/udp//snmp///\n")
            elif "-sU" in args and "-sV" in args:
                events.append("udp_nmap_full")
            elif "-sV" not in args:
                events.append("tcp_nmap_portsonly")
                with open(args[oa_idx] + ".xml", "w", encoding="utf-8") as f:
                    f.write(SAMPLE_PORTSONLY_XML)
            else:
                events.append("tcp_nmap_full")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr("subprocess.run", fake_run)

    rec = run_scan(
        str(tfile),
        workspace_dir=str(ws),
        profile="standard",
        wait=True,
        resolve_dns=False,
    )
    assert rec["status"] == "completed"
    # Every TCP step must occur before the first UDP step
    first_udp = min(i for i, e in enumerate(events) if e.startswith("udp_"))
    last_tcp = max(i for i, e in enumerate(events) if e.startswith("tcp_"))
    assert last_tcp < first_udp
    assert "udp_nmap_full" in events
    udp_comp = json.loads((ws / "scan-outputs" / "openports-comparison" / "udp-comparison.json").read_text(encoding="utf-8"))
    assert udp_comp["hosts"]["10.0.0.1"]["union"] == [53, 161]


def test_run_scan_local_missing_naabu_graceful(tmp_path, monkeypatch):
    tfile = tmp_path / "targets.txt"
    tfile.write_text("10.0.0.1\n", encoding="utf-8")
    ws = tmp_path / "ws"

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)

    def fake_run(args, check=False):
        if args[0] == "nmap" and "-sV" not in args:
            oa_idx = args.index("-oA") + 1
            with open(args[oa_idx] + ".xml", "w", encoding="utf-8") as f:
                f.write(SAMPLE_PORTSONLY_XML)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr("subprocess.run", fake_run)

    rec = run_scan(str(tfile), workspace_dir=str(ws), profile="quick", wait=True, resolve_dns=False)
    assert rec["status"] == "completed"
    comp = json.loads((ws / "scan-outputs" / "openports-comparison" / "comparison.json").read_text(encoding="utf-8"))
    assert comp["naabu_skipped"] is True
    assert comp["hosts"]["10.0.0.1"]["union"] == [22, 80]


def test_run_scan_remote_empty_stdout_rc_zero_succeeds(tmp_path, monkeypatch):
    """Verify ssh_exec rc == 0 succeeds even when stdout is empty."""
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
    assert (ws / "scan-outputs" / ".remote-manifest.json").is_file()
    assert (ws / "scan-outputs" / "run-scan-pipeline.sh").is_file()


def test_check_status_and_retrieve(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    scan_dir = ws / "scan-outputs"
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
            return ("", "", 1)
        if "wc -l" in cmd:
            return ("2\n", "", 0)
        return ("", "", 0)

    monkeypatch.setattr("modules.scan.ssh_exec", fake_ssh)
    st = check_status(str(ws))
    assert st["running"] is False
    assert st["completed_xml"] == 2

    synced = []
    def fake_sync(host, r, l, timeout=300):
        synced.append((r, l))
        return True

    monkeypatch.setattr("modules.scan.sync_from_remote", fake_sync)
    assert retrieve_scan(str(ws)) is True
    assert synced[0][0].endswith("/scan-outputs/")
