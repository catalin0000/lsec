"""4-stage scanning pipeline (TCP iteration, then UDP iteration):
1. naabu port-only -> scan-outputs/naabu-portsonly/
2. nmap port-only  -> scan-outputs/nmap-portsonly/
3. compare ports   -> scan-outputs/openports-comparison/
4. per-IP full nmap on open ports -> scan-outputs/nmap-full-openportsonly/
"""

import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table

from modules.config import (
    ensure_workspace,
    get_workspace_paths,
    load_state,
    sanitize_name,
    save_state,
)
from modules.ssh import ssh_exec, sync_from_remote, sync_to_remote
from modules.targets import load_targets, resolve_targets, save_hosts_map

TOP_UDP_PORTS = (
    53, 67, 68, 69, 88, 111, 123, 135, 137, 138, 161, 162, 389, 445,
    500, 514, 520, 623, 631, 1194, 1434, 1645, 1646, 1701, 1812, 1813,
    1900, 2049, 4500, 5060, 5353, 5632, 11211,
)


def _naabu_udp_port_arg(ports=TOP_UDP_PORTS):
    return ",".join(f"u:{p}" for p in ports)


SCAN_PROFILES = {
    "quick": {
        "naabu_args": "-top-ports 100",
        "nmap_portsonly_args": "--top-ports 100 -T4 --open",
        "naabu_udp_args": None,
        "udp_portsonly_args": None,
    },
    "standard": {
        "naabu_args": "-top-ports 1000",
        "nmap_portsonly_args": "--top-ports 1000 -T4 --open",
        "naabu_udp_args": f"-p {_naabu_udp_port_arg()}",
        "udp_portsonly_args": "-sU --top-ports 100 -T4 --open",
    },
    "full": {
        "naabu_args": "-p -",
        "nmap_portsonly_args": "-p- --min-rate 1000 -T4 --open",
        "naabu_udp_args": f"-p {_naabu_udp_port_arg()}",
        "udp_portsonly_args": "-sU --top-ports 200 -T4 --open",
    },
    "stealth": {
        "naabu_args": "-top-ports 1000 -rate 200",
        "nmap_portsonly_args": "-sS --top-ports 1000 -T2 --open",
        "naabu_udp_args": f"-p {_naabu_udp_port_arg()} -rate 200",
        "udp_portsonly_args": "-sU --top-ports 50 -T2 --open",
    },
    "udp-top": {
        "naabu_args": None,
        "nmap_portsonly_args": None,
        "naabu_udp_args": f"-p {_naabu_udp_port_arg()}",
        "udp_portsonly_args": "-sU --top-ports 200 -T4 --open",
    },
}

DEFAULT_PARALLEL = 4


def build_naabu_cmd(target, out_file, naabu_args="-top-ports 1000", use_sudo=False, excludes=None):
    """Build Step 1 simple naabu port-only command for a single target."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" -exclude-hosts {','.join(excludes)}" if excludes else ""
    return (
        f"{prefix}naabu -host {shlex.quote(target)} {naabu_args} -silent"
        f"{excl_arg} -o {shlex.quote(out_file)}"
    )


def build_nmap_portsonly_cmd(
    target,
    out_prefix,
    nmap_args="--top-ports 1000 -T4 --open",
    use_sudo=False,
    excludes=None,
):
    """Build Step 2 simple nmap port-only command (no scripts, no version detection)."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""
    return (
        f"{prefix}nmap {nmap_args}{excl_arg} "
        f"-oA {shlex.quote(out_prefix)} {shlex.quote(target)}"
    )


def build_nmap_full_cmd(ip, ports, out_prefix, use_sudo=False, excludes=None, protocol="tcp"):
    """Build Step 4 per-IP full nmap command with scripts on discovered open ports only."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""
    ports_csv = ",".join(str(p) for p in sorted(set(ports)))
    if protocol == "udp":
        full_args = "-sU -sV -sC -T4"
    else:
        full_args = "-A -T4" if use_sudo else "-sV -sC -T4"
    return (
        f"{prefix}nmap {full_args} -p {ports_csv}{excl_arg} "
        f"-oA {shlex.quote(out_prefix)} {shlex.quote(ip)}"
    )


def parse_naabu_dir(naabu_dir, hosts_map=None, protocol="tcp"):
    """Parse *.txt files in naabu-portsonly/ for protocol ('tcp' or 'udp')."""
    reverse_hosts = {}
    if hosts_map:
        for ip, names in hosts_map.items():
            for name in names:
                reverse_hosts[str(name).strip().lower()] = ip

    ports_by_host = {}
    if not os.path.isdir(naabu_dir):
        return ports_by_host

    proto = protocol.lower()
    for fname in sorted(os.listdir(naabu_dir)):
        if not fname.endswith(".txt"):
            continue
        if proto == "udp" and not fname.endswith(".udp.txt"):
            continue
        if proto == "tcp" and fname.endswith(".udp.txt"):
            continue
        fpath = os.path.join(naabu_dir, fname)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                host_part, port_str = line.rsplit(":", 1)
                host_part = host_part.strip()
                port_str = port_str.strip()
                if not host_part or not port_str.isdigit():
                    continue
                ip = reverse_hosts.get(host_part.lower(), host_part)
                ports_by_host.setdefault(ip, set()).add(int(port_str))

    return {ip: sorted(ports) for ip, ports in sorted(ports_by_host.items())}


def _parse_nmap_xml_ports(xml_path, protocol="tcp"):
    """Extract {ip: set(open_ports)} from a single Nmap XML file."""
    found = {}
    try:
        tree = ET.parse(xml_path)
    except (ET.ParseError, OSError):
        return found

    root = tree.getroot()
    for host in root.findall("host"):
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
                break
        if not ip:
            continue
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            if port_el.get("protocol", "tcp").lower() != protocol.lower():
                continue
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            port_id = port_el.get("portid", "")
            if port_id.isdigit():
                found.setdefault(ip, set()).add(int(port_id))
    return found


def _parse_nmap_gnmap_ports(gnmap_path, protocol="tcp"):
    """Extract {ip: set(open_ports)} from a single Nmap .gnmap file."""
    found = {}
    if not os.path.isfile(gnmap_path):
        return found
    proto = protocol.lower()
    with open(gnmap_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line.startswith("Host:") or "Ports:" not in line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ip = parts[1].strip()
            for m in re.finditer(rf"(\d+)/open/{re.escape(proto)}/", line):
                found.setdefault(ip, set()).add(int(m.group(1)))
    return found


def parse_nmap_portsonly_dir(nmap_portsonly_dir, protocol="tcp"):
    """Parse nmap-portsonly/ XML files (with .gnmap fallback) into {ip: sorted_ports}."""
    ports_by_ip = {}
    if not os.path.isdir(nmap_portsonly_dir):
        return ports_by_ip

    files = sorted(os.listdir(nmap_portsonly_dir))
    xml_stems = set()
    for fname in files:
        if not fname.endswith(".xml"):
            continue
        stem = fname[:-4]
        xml_stems.add(stem)
        parsed = _parse_nmap_xml_ports(os.path.join(nmap_portsonly_dir, fname), protocol=protocol)
        for ip, ports in parsed.items():
            ports_by_ip.setdefault(ip, set()).update(ports)

    for fname in files:
        if not fname.endswith(".gnmap"):
            continue
        stem = fname[:-6]
        if stem in xml_stems:
            continue
        parsed = _parse_nmap_gnmap_ports(os.path.join(nmap_portsonly_dir, fname), protocol=protocol)
        for ip, ports in parsed.items():
            ports_by_ip.setdefault(ip, set()).update(ports)

    return {ip: sorted(ports) for ip, ports in sorted(ports_by_ip.items())}


def _fmt_ports(ports):
    return ",".join(str(p) for p in ports) if ports else "-"


def compare_open_ports(
    naabu_dir,
    nmap_portsonly_dir,
    comparison_dir,
    hosts_map=None,
    naabu_skipped=False,
    protocol="tcp",
):
    """Step 3: Compare open ports between naabu and nmap for protocol ('tcp' or 'udp')."""
    os.makedirs(comparison_dir, exist_ok=True)
    proto = protocol.lower()
    naabu_map = parse_naabu_dir(naabu_dir, hosts_map=hosts_map, protocol=proto)
    nmap_map = parse_nmap_portsonly_dir(nmap_portsonly_dir, protocol=proto)

    all_ips = sorted(set(naabu_map) | set(nmap_map))
    hosts = {}
    total_unique_ports = 0
    hosts_with_differences = 0

    for ip in all_ips:
        naabu_set = set(naabu_map.get(ip, []))
        nmap_set = set(nmap_map.get(ip, []))
        both = sorted(naabu_set & nmap_set)
        naabu_only = sorted(naabu_set - nmap_set)
        nmap_only = sorted(nmap_set - naabu_set)
        union = sorted(naabu_set | nmap_set)
        total_unique_ports += len(union)
        if naabu_only or nmap_only:
            hosts_with_differences += 1
        hosts[ip] = {
            "naabu": sorted(naabu_set),
            "nmap": sorted(nmap_set),
            "both": both,
            "naabu_only": naabu_only,
            "nmap_only": nmap_only,
            "union": union,
        }

    result = {
        "protocol": proto,
        "naabu_skipped": bool(naabu_skipped),
        "summary": {
            "total_hosts": len(all_ips),
            "total_unique_ports": total_unique_ports,
            "hosts_with_differences": hosts_with_differences,
        },
        "hosts": hosts,
    }

    txt_lines = [
        f"Open {proto.upper()} Ports Comparison (naabu vs nmap)",
        "=========================================",
    ]
    if naabu_skipped:
        txt_lines.append("Note: naabu was skipped (not installed).")
    txt_lines.append(
        f"Hosts: {len(all_ips)} | Unique open {proto.upper()} ports: {total_unique_ports} | "
        f"Hosts with differences: {hosts_with_differences}"
    )
    txt_lines.append("")
    for ip, info in hosts.items():
        txt_lines.append(f"Host: {ip}")
        txt_lines.append(f"  Naabu:      {_fmt_ports(info['naabu'])}")
        txt_lines.append(f"  Nmap:       {_fmt_ports(info['nmap'])}")
        txt_lines.append(f"  Both:       {_fmt_ports(info['both'])}")
        txt_lines.append(f"  Naabu-only: {_fmt_ports(info['naabu_only'])}")
        txt_lines.append(f"  Nmap-only:  {_fmt_ports(info['nmap_only'])}")
        txt_lines.append(f"  Union:      {_fmt_ports(info['union'])}")
        txt_lines.append("")

    open_ports_lines = [
        f"{ip}: {','.join(str(p) for p in info['union'])}"
        for ip, info in hosts.items()
        if info["union"]
    ]

    prefixes = [f"{proto}-"]
    if proto == "tcp":
        prefixes.append("")

    for pref in prefixes:
        with open(os.path.join(comparison_dir, f"{pref}comparison.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        with open(os.path.join(comparison_dir, f"{pref}comparison.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(txt_lines))
        with open(os.path.join(comparison_dir, f"{pref}open-ports.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(open_ports_lines) + ("\n" if open_ports_lines else ""))

    console = Console()
    table = Table(title=f"Open {proto.upper()} Ports Comparison (naabu vs nmap)")
    table.add_column("Host", style="cyan")
    table.add_column("Naabu")
    table.add_column("Nmap")
    table.add_column("Both", style="green")
    table.add_column("Naabu-only", style="yellow")
    table.add_column("Nmap-only", style="magenta")
    table.add_column("Union", style="bold")
    for ip, info in hosts.items():
        table.add_row(
            ip,
            _fmt_ports(info["naabu"]),
            _fmt_ports(info["nmap"]),
            _fmt_ports(info["both"]),
            _fmt_ports(info["naabu_only"]),
            _fmt_ports(info["nmap_only"]),
            _fmt_ports(info["union"]),
        )
    console.print(table)
    return result


def generate_discovery_commands(
    targets,
    naabu_dir,
    nmap_portsonly_dir,
    profile="standard",
    tcp_only=False,
    udp_only=False,
    use_sudo=False,
    excludes=None,
):
    """Generate Step 1 (naabu) and Step 2 (nmap port-only) commands for TCP and UDP."""
    if profile not in SCAN_PROFILES:
        raise ValueError(f"Unknown scan profile: {profile}. Choose from: {', '.join(SCAN_PROFILES)}")
    if tcp_only and udp_only:
        raise ValueError("Cannot specify both --tcp-only and --udp-only")

    prof = SCAN_PROFILES[profile]
    naabu_tcp_args = None if udp_only else prof["naabu_args"]
    nmap_tcp_args = None if udp_only else prof["nmap_portsonly_args"]
    naabu_udp_args = None if tcp_only else prof["naabu_udp_args"]
    nmap_udp_args = None if tcp_only else prof["udp_portsonly_args"]

    naabu_tcp_cmds = []
    nmap_tcp_cmds = []
    naabu_udp_cmds = []
    nmap_udp_cmds = []

    for target in targets:
        sanitized = sanitize_name(target)
        if naabu_tcp_args:
            out_file = os.path.join(naabu_dir, f"{sanitized}.tcp.txt")
            naabu_tcp_cmds.append(
                build_naabu_cmd(
                    target,
                    out_file,
                    naabu_args=naabu_tcp_args,
                    use_sudo=use_sudo,
                    excludes=excludes,
                )
            )
        if nmap_tcp_args:
            out_prefix = os.path.join(nmap_portsonly_dir, f"{sanitized}.tcp")
            nmap_tcp_cmds.append(
                build_nmap_portsonly_cmd(
                    target,
                    out_prefix,
                    nmap_args=nmap_tcp_args,
                    use_sudo=use_sudo,
                    excludes=excludes,
                )
            )
        if naabu_udp_args:
            out_file = os.path.join(naabu_dir, f"{sanitized}.udp.txt")
            naabu_udp_cmds.append(
                build_naabu_cmd(
                    target,
                    out_file,
                    naabu_args=naabu_udp_args,
                    use_sudo=use_sudo,
                    excludes=excludes,
                )
            )
        if nmap_udp_args:
            out_prefix = os.path.join(nmap_portsonly_dir, f"{sanitized}.udp")
            nmap_udp_cmds.append(
                build_nmap_portsonly_cmd(
                    target,
                    out_prefix,
                    nmap_args=nmap_udp_args,
                    use_sudo=use_sudo,
                    excludes=excludes,
                )
            )

    return {
        "naabu_tcp": naabu_tcp_cmds,
        "nmap_tcp": nmap_tcp_cmds,
        "naabu_udp": naabu_udp_cmds,
        "nmap_udp": nmap_udp_cmds,
    }


def _run_commands_parallel(commands, parallelism):
    """Run shell commands concurrently via ThreadPoolExecutor (cross-platform)."""
    if not commands:
        return True

    def _exec(cmd):
        args = shlex.split(cmd)
        r = subprocess.run(args, check=False)
        return r.returncode == 0

    ok = True
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(parallelism))) as pool:
        futures = [pool.submit(_exec, c) for c in commands]
        for fut in concurrent.futures.as_completed(futures):
            if not fut.result():
                ok = False
    return ok


def write_pipeline_script(
    script_path,
    naabu_tcp_cmds,
    nmap_tcp_cmds,
    naabu_udp_cmds,
    nmap_udp_cmds,
    scan_dir,
    hosts_map_path,
    parallelism=DEFAULT_PARALLEL,
    use_sudo=False,
    excludes=None,
):
    """Write a self-contained bash script for sequential TCP -> UDP 4-stage scanning."""
    naabu_dir = f"{scan_dir}/naabu-portsonly"
    nmap_portsonly_dir = f"{scan_dir}/nmap-portsonly"
    comparison_dir = f"{scan_dir}/openports-comparison"
    nmap_full_dir = f"{scan_dir}/nmap-full-openportsonly"

    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""
    tcp_full_args = "-A -T4" if use_sudo else "-sV -sC -T4"
    udp_full_args = "-sU -sV -sC -T4"

    naabu_tcp_block = "\n".join(naabu_tcp_cmds)
    nmap_tcp_block = "\n".join(nmap_tcp_cmds)
    naabu_udp_block = "\n".join(naabu_udp_cmds)
    nmap_udp_block = "\n".join(nmap_udp_cmds)

    script = f"""#!/usr/bin/env bash
set -uo pipefail

SCAN_DIR={shlex.quote(scan_dir)}
NAABU_DIR={shlex.quote(naabu_dir)}
NMAP_PORTS_DIR={shlex.quote(nmap_portsonly_dir)}
COMP_DIR={shlex.quote(comparison_dir)}
NMAP_FULL_DIR={shlex.quote(nmap_full_dir)}
HOSTS_MAP={shlex.quote(hosts_map_path)}
PARALLEL={int(parallelism)}

mkdir -p "$NAABU_DIR" "$NMAP_PORTS_DIR" "$COMP_DIR" "$NMAP_FULL_DIR"

run_cmd_file() {{
    local cmd_file="$1"
    if [ ! -s "$cmd_file" ]; then
        return 0
    fi
    if command -v parallel >/dev/null 2>&1; then
        parallel -j "$PARALLEL" < "$cmd_file"
    else
        while IFS= read -r c; do
            [ -n "$c" ] && eval "$c"
        done < "$cmd_file"
    fi
}}

compare_proto() {{
    local proto="$1"
    local naabu_skipped="$2"
    python3 - "$NAABU_DIR" "$NMAP_PORTS_DIR" "$COMP_DIR" "$HOSTS_MAP" "$proto" "$naabu_skipped" <<'EOF_PY'
import json, os, re, sys, xml.etree.ElementTree as ET

naabu_dir, nmap_dir, comp_dir, hosts_map_path, proto, naabu_skipped = sys.argv[1:7]
naabu_skipped = naabu_skipped == "1"

reverse_hosts = {{}}
if os.path.isfile(hosts_map_path):
    try:
        with open(hosts_map_path, "r", encoding="utf-8") as f:
            hmap = json.load(f)
        for ip, names in hmap.items():
            for n in names:
                reverse_hosts[str(n).strip().lower()] = ip
    except Exception:
        pass

naabu_map = {{}}
if os.path.isdir(naabu_dir):
    for fn in sorted(os.listdir(naabu_dir)):
        if not fn.endswith(".txt"):
            continue
        if proto == "udp" and not fn.endswith(".udp.txt"):
            continue
        if proto == "tcp" and fn.endswith(".udp.txt"):
            continue
        with open(os.path.join(naabu_dir, fn), "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                h, p = line.rsplit(":", 1)
                if p.strip().isdigit():
                    ip = reverse_hosts.get(h.strip().lower(), h.strip())
                    naabu_map.setdefault(ip, set()).add(int(p.strip()))

nmap_map = {{}}
if os.path.isdir(nmap_dir):
    files = sorted(os.listdir(nmap_dir))
    xml_stems = set()
    for fn in files:
        if fn.endswith(".xml"):
            xml_stems.add(fn[:-4])
            try:
                root = ET.parse(os.path.join(nmap_dir, fn)).getroot()
                for host in root.findall("host"):
                    ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
                    if not ip:
                        continue
                    ports_el = host.find("ports")
                    if ports_el is None:
                        continue
                    for pel in ports_el.findall("port"):
                        if pel.get("protocol", "tcp").lower() != proto:
                            continue
                        st = pel.find("state")
                        if st is not None and st.get("state") == "open" and pel.get("portid", "").isdigit():
                            nmap_map.setdefault(ip, set()).add(int(pel.get("portid")))
            except Exception:
                pass
    for fn in files:
        if fn.endswith(".gnmap") and fn[:-6] not in xml_stems:
            with open(os.path.join(nmap_dir, fn), "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("Host:") and "Ports:" in line:
                        ip = line.split()[1].strip()
                        for m in re.finditer(rf"(\\d+)/open/{{proto}}/", line):
                            nmap_map.setdefault(ip, set()).add(int(m.group(1)))

all_ips = sorted(set(naabu_map) | set(nmap_map))
hosts = {{}}
total_ports = 0
diffs = 0
for ip in all_ips:
    ns = naabu_map.get(ip, set())
    ms = nmap_map.get(ip, set())
    both = sorted(ns & ms)
    n_only = sorted(ns - ms)
    m_only = sorted(ms - ns)
    union = sorted(ns | ms)
    total_ports += len(union)
    if n_only or m_only:
        diffs += 1
    hosts[ip] = {{"naabu": sorted(ns), "nmap": sorted(ms), "both": both, "naabu_only": n_only, "nmap_only": m_only, "union": union}}

payload = {{"protocol": proto, "naabu_skipped": naabu_skipped, "summary": {{"total_hosts": len(all_ips), "total_unique_ports": total_ports, "hosts_with_differences": diffs}}, "hosts": hosts}}
fmt = lambda ps: ",".join(str(p) for p in ps) if ps else "-"
lines = [f"Open {{proto.upper()}} Ports Comparison (naabu vs nmap)", "=========================================", f"Hosts: {{len(all_ips)}} | Unique open {{proto.upper()}} ports: {{total_ports}} | Hosts with differences: {{diffs}}", ""]
for ip, info in hosts.items():
    lines += [f"Host: {{ip}}", f"  Naabu:      {{fmt(info['naabu'])}}", f"  Nmap:       {{fmt(info['nmap'])}}", f"  Both:       {{fmt(info['both'])}}", f"  Naabu-only: {{fmt(info['naabu_only'])}}", f"  Nmap-only:  {{fmt(info['nmap_only'])}}", f"  Union:      {{fmt(info['union'])}}", ""]
open_lines = [f"{{ip}}: {{','.join(str(p) for p in info['union'])}}" for ip, info in hosts.items() if info["union"]]

prefixes = [f"{{proto}}-"] + ([""] if proto == "tcp" else [])
for pref in prefixes:
    with open(os.path.join(comp_dir, f"{{pref}}comparison.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    with open(os.path.join(comp_dir, f"{{pref}}comparison.txt"), "w", encoding="utf-8") as f:
        f.write("\\n".join(lines))
    with open(os.path.join(comp_dir, f"{{pref}}open-ports.txt"), "w", encoding="utf-8") as f:
        f.write("\\n".join(open_lines) + ("\\n" if open_lines else ""))
EOF_PY
}}

run_iteration() {{
    local proto="$1"
    local naabu_file="$2"
    local nmap_file="$3"
    local full_args="$4"
    local naabu_skipped=0

    if [ ! -s "$naabu_file" ] && [ ! -s "$nmap_file" ]; then
        return 0
    fi

    echo "[*] === Starting $proto 4-stage scan iteration ==="
    if [ -s "$naabu_file" ]; then
        if command -v naabu >/dev/null 2>&1; then
            echo "[*] [$proto Step 1/4] Running naabu port-only scan..."
            run_cmd_file "$naabu_file"
        else
            echo "[!] naabu not found — skipping $proto Step 1 (naabu-portsonly)"
            naabu_skipped=1
        fi
    fi

    if [ -s "$nmap_file" ]; then
        echo "[*] [$proto Step 2/4] Running nmap port-only scan..."
        run_cmd_file "$nmap_file"
    fi

    echo "[*] [$proto Step 3/4] Comparing open $proto ports (naabu vs nmap)..."
    compare_proto "$proto" "$naabu_skipped"

    local full_cmds="$SCAN_DIR/nmap-full-$proto-commands.txt"
    : > "$full_cmds"
    if [ -s "$COMP_DIR/$proto-open-ports.txt" ]; then
        while IFS=: read -r ip ports; do
            ip=$(echo "$ip" | xargs)
            ports=$(echo "$ports" | xargs)
            [ -z "$ip" ] || [ -z "$ports" ] && continue
            safe_ip=$(echo "$ip" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^_*//;s/_*$//')
            echo "{prefix}nmap $full_args -p $ports{excl_arg} -oA '$NMAP_FULL_DIR/$safe_ip.$proto' '$ip'" >> "$full_cmds"
        done < "$COMP_DIR/$proto-open-ports.txt"
    fi

    if [ -s "$full_cmds" ]; then
        echo "[*] [$proto Step 4/4] Running per-IP full nmap $proto scans on open ports..."
        run_cmd_file "$full_cmds"
    else
        echo "[*] No open $proto ports discovered; skipping full $proto nmap scan."
    fi
}}

cat <<'EOF_NAABU_TCP' > "$SCAN_DIR/.step1-naabu-tcp.cmds"
{naabu_tcp_block}
EOF_NAABU_TCP
cat <<'EOF_NMAP_TCP' > "$SCAN_DIR/.step2-nmap-tcp.cmds"
{nmap_tcp_block}
EOF_NMAP_TCP
cat <<'EOF_NAABU_UDP' > "$SCAN_DIR/.step1-naabu-udp.cmds"
{naabu_udp_block}
EOF_NAABU_UDP
cat <<'EOF_NMAP_UDP' > "$SCAN_DIR/.step2-nmap-udp.cmds"
{nmap_udp_block}
EOF_NMAP_UDP

# Run full TCP 4-stage iteration first, then full UDP 4-stage iteration
run_iteration "tcp" "$SCAN_DIR/.step1-naabu-tcp.cmds" "$SCAN_DIR/.step2-nmap-tcp.cmds" "{tcp_full_args}"
run_iteration "udp" "$SCAN_DIR/.step1-naabu-udp.cmds" "$SCAN_DIR/.step2-nmap-udp.cmds" "{udp_full_args}"
"""
    os.makedirs(os.path.dirname(os.path.abspath(script_path)), exist_ok=True)
    with open(script_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    os.chmod(script_path, 0o755)
    return script_path


def _run_in_tmux(session_name, command):
    try:
        subprocess.run(["tmux", "new-session", "-d", "-s", session_name, command], check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def _run_protocol_iteration(
    protocol,
    naabu_cmds,
    nmap_cmds,
    paths,
    hosts_map,
    parallelism,
    use_sudo=False,
    excludes=None,
):
    """Run all 4 stages (naabu -> nmap port-only -> compare -> full nmap) for one protocol."""
    proto = protocol.lower()
    if not naabu_cmds and not nmap_cmds:
        return True, None, []

    print(f"\n[*] === Starting {proto.upper()} 4-stage scan iteration ===")
    naabu_skipped = False
    if naabu_cmds:
        if shutil.which("naabu"):
            print(f"[*] [{proto.upper()} Step 1/4] Running naabu port-only scan ({len(naabu_cmds)} target(s))...")
            _run_commands_parallel(naabu_cmds, parallelism)
        else:
            print(f"[!] naabu not found in PATH — skipping {proto.upper()} Step 1 (naabu-portsonly)")
            naabu_skipped = True

    if nmap_cmds:
        if not shutil.which("nmap"):
            raise RuntimeError("nmap is required but was not found in PATH")
        print(f"[*] [{proto.upper()} Step 2/4] Running nmap port-only scan ({len(nmap_cmds)} target(s))...")
        _run_commands_parallel(nmap_cmds, parallelism)

    print(f"[*] [{proto.upper()} Step 3/4] Comparing open {proto.upper()} ports (naabu vs nmap)...")
    comparison = compare_open_ports(
        paths["naabu_dir"],
        paths["nmap_portsonly_dir"],
        paths["comparison_dir"],
        hosts_map=hosts_map,
        naabu_skipped=naabu_skipped,
        protocol=proto,
    )

    full_cmds = []
    for ip, info in comparison["hosts"].items():
        if not info["union"]:
            print(f"[*] No open {proto.upper()} ports found on {ip}")
            continue
        out_prefix = os.path.join(paths["nmap_full_dir"], f"{sanitize_name(ip)}.{proto}")
        full_cmds.append(
            build_nmap_full_cmd(
                ip,
                info["union"],
                out_prefix,
                use_sudo=use_sudo,
                excludes=excludes,
                protocol=proto,
            )
        )

    if full_cmds:
        print(
            f"[*] [{proto.upper()} Step 4/4] Running per-IP full nmap {proto.upper()} scan "
            f"on open ports ({len(full_cmds)} host(s))..."
        )
        ok = _run_commands_parallel(full_cmds, parallelism)
    else:
        print(f"[*] No open {proto.upper()} ports discovered; skipping full {proto.upper()} nmap scan.")
        ok = True

    return ok, comparison, full_cmds


def _run_local_pipeline(
    cmds,
    paths,
    hosts_map,
    parallelism,
    use_sudo=False,
    excludes=None,
):
    """Execute full TCP 4-stage iteration first, then full UDP 4-stage iteration."""
    tcp_ok, tcp_comp, tcp_full = _run_protocol_iteration(
        "tcp",
        cmds["naabu_tcp"],
        cmds["nmap_tcp"],
        paths,
        hosts_map,
        parallelism=parallelism,
        use_sudo=use_sudo,
        excludes=excludes,
    )
    udp_ok, udp_comp, udp_full = _run_protocol_iteration(
        "udp",
        cmds["naabu_udp"],
        cmds["nmap_udp"],
        paths,
        hosts_map,
        parallelism=parallelism,
        use_sudo=use_sudo,
        excludes=excludes,
    )

    all_full_cmds = tcp_full + udp_full
    full_cmds_file = os.path.join(paths["scan_dir"], "nmap-full-commands.txt")
    with open(full_cmds_file, "w", encoding="utf-8") as f:
        for line in all_full_cmds:
            f.write(line + "\n")

    open_hosts = set()
    for comp in (tcp_comp, udp_comp):
        if comp:
            open_hosts.update(comp["hosts"].keys())

    return (tcp_ok and udp_ok), len(open_hosts), len(all_full_cmds)


def run_scan(
    targets_file,
    workspace_dir="workspace",
    profile="standard",
    tcp_only=False,
    udp_only=False,
    exclude=None,
    exclude_file=None,
    use_sudo=False,
    jump_host=None,
    parallelism=DEFAULT_PARALLEL,
    dry_run=False,
    wait=False,
    remote_base="/tmp/lsec",
    transfer_timeout=300,
    resolve_dns=True,
):
    """Run sequential TCP -> UDP 4-stage scan pipeline locally or on a remote SSH jump host."""
    targets, excludes = load_targets(targets_file, exclude=exclude, exclude_file=exclude_file)
    paths = ensure_workspace(workspace_dir)

    with open(paths["targets"], "w", encoding="utf-8") as f:
        for t in targets:
            f.write(t + "\n")

    hosts_map = {}
    if resolve_dns:
        hosts_map = resolve_targets(targets)
        save_hosts_map(paths["hosts_map"], hosts_map)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ws_name = sanitize_name(os.path.basename(paths["root"]))
    tmux_session = f"lsec-{ws_name}-{run_id}"

    if jump_host:
        remote_path = f"{remote_base.rstrip('/')}/{ws_name}-{run_id}"
        remote_scan_dir = f"{remote_path}/scan-outputs"
        cmds = generate_discovery_commands(
            targets,
            f"{remote_scan_dir}/naabu-portsonly",
            f"{remote_scan_dir}/nmap-portsonly",
            profile=profile,
            tcp_only=tcp_only,
            udp_only=udp_only,
            use_sudo=use_sudo,
            excludes=excludes,
        )
    else:
        cmds = generate_discovery_commands(
            targets,
            paths["naabu_dir"],
            paths["nmap_portsonly_dir"],
            profile=profile,
            tcp_only=tcp_only,
            udp_only=udp_only,
            use_sudo=use_sudo,
            excludes=excludes,
        )

    all_planned = cmds["naabu_tcp"] + cmds["nmap_tcp"] + cmds["naabu_udp"] + cmds["nmap_udp"]
    with open(paths["commands_file"], "w", encoding="utf-8") as f:
        for line in all_planned:
            f.write(line + "\n")

    if dry_run:
        print(f"[*] Dry run — {len(all_planned)} discovery commands written to {paths['commands_file']}")
        if cmds["naabu_tcp"] or cmds["nmap_tcp"]:
            print("  === TCP 4-Stage Iteration ===")
            print("  Step 1 (naabu-portsonly):")
            for line in cmds["naabu_tcp"]:
                print(f"    {line}")
            print("  Step 2 (nmap-portsonly):")
            for line in cmds["nmap_tcp"]:
                print(f"    {line}")
            print(f"  Step 3 (openports-comparison): compare TCP naabu vs nmap -> {paths['comparison_dir']}")
            print(f"  Step 4 (nmap-full-openportsonly): per-IP full TCP nmap -> {paths['nmap_full_dir']}")
        if cmds["naabu_udp"] or cmds["nmap_udp"]:
            print("  === UDP 4-Stage Iteration (runs after TCP finishes) ===")
            print("  Step 1 (naabu-portsonly):")
            for line in cmds["naabu_udp"]:
                print(f"    {line}")
            print("  Step 2 (nmap-portsonly):")
            for line in cmds["nmap_udp"]:
                print(f"    {line}")
            print(f"  Step 3 (openports-comparison): compare UDP naabu vs nmap -> {paths['comparison_dir']}")
            print(f"  Step 4 (nmap-full-openportsonly): per-IP full UDP nmap -> {paths['nmap_full_dir']}")
        return {
            "run_id": run_id,
            "dry_run": True,
            "command_count": len(all_planned),
            "commands_file": paths["commands_file"],
        }

    scan_record = {
        "run_id": run_id,
        "profile": profile,
        "jump_host": jump_host,
        "tmux_session": tmux_session,
        "target_count": len(targets),
        "command_count": len(all_planned),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "running",
    }

    if jump_host:
        remote_scan_dir = f"{remote_path}/scan-outputs"
        remote_script = f"{remote_path}/run-scan-pipeline.sh"
        remote_targets = f"{remote_path}/targets.txt"
        remote_hosts_map = f"{remote_path}/hosts-map.json"
        local_script = os.path.join(paths["scan_dir"], "run-scan-pipeline.sh")

        write_pipeline_script(
            local_script,
            cmds["naabu_tcp"],
            cmds["nmap_tcp"],
            cmds["naabu_udp"],
            cmds["nmap_udp"],
            scan_dir=remote_scan_dir,
            hosts_map_path=remote_hosts_map,
            parallelism=parallelism,
            use_sudo=use_sudo,
            excludes=excludes,
        )

        print(f"[+] Setting up remote directory {remote_path} on {jump_host}...")
        mkdir_cmd = (
            f"mkdir -p {shlex.quote(remote_scan_dir + '/naabu-portsonly')} "
            f"{shlex.quote(remote_scan_dir + '/nmap-portsonly')} "
            f"{shlex.quote(remote_scan_dir + '/openports-comparison')} "
            f"{shlex.quote(remote_scan_dir + '/nmap-full-openportsonly')}"
        )
        _, stderr, rc = ssh_exec(jump_host, mkdir_cmd)
        if rc != 0:
            raise RuntimeError(f"Failed to connect to {jump_host}: {stderr.strip()}")

        if not sync_to_remote(jump_host, paths["targets"], remote_targets, timeout=transfer_timeout):
            raise RuntimeError(f"Failed to upload targets file to {jump_host}")
        if os.path.isfile(paths["hosts_map"]):
            sync_to_remote(jump_host, paths["hosts_map"], remote_hosts_map, timeout=transfer_timeout)
        if not sync_to_remote(jump_host, local_script, remote_script, timeout=transfer_timeout):
            raise RuntimeError(f"Failed to upload scan pipeline script to {jump_host}")
        ssh_exec(jump_host, f"chmod +x {shlex.quote(remote_script)}")

        run_cmd = f"cd {shlex.quote(remote_path)} && bash {shlex.quote(remote_script)}"
        _, _, tmux_rc = ssh_exec(jump_host, "command -v tmux")
        if tmux_rc == 0:
            tmux_cmd = f"tmux new-session -d -s {shlex.quote(tmux_session)} {shlex.quote(run_cmd)}"
            _, stderr, launch_rc = ssh_exec(jump_host, tmux_cmd)
            if launch_rc == 0:
                print(f"[+] Running TCP->UDP 4-stage pipeline in tmux session '{tmux_session}' on {jump_host}")
            else:
                print(f"[!] Remote tmux failed ({stderr.strip()}), falling back to nohup")
                ssh_exec(
                    jump_host,
                    f"nohup bash -c {shlex.quote(run_cmd)} > {shlex.quote(remote_path + '/scan.log')} 2>&1 &",
                )
        else:
            ssh_exec(
                jump_host,
                f"nohup bash -c {shlex.quote(run_cmd)} > {shlex.quote(remote_path + '/scan.log')} 2>&1 &",
            )
            print(f"[+] Running TCP->UDP 4-stage pipeline in background via nohup on {jump_host}")

        manifest = {
            "run_id": run_id,
            "jump_host": jump_host,
            "remote_path": remote_path,
            "tmux_session": tmux_session,
            "started_at": scan_record["started_at"],
            "target_count": len(targets),
            "command_count": len(all_planned),
        }
        with open(paths["remote_manifest"], "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        scan_record["remote_path"] = remote_path

        state = load_state(workspace_dir)
        state["scans"].append(scan_record)
        save_state(workspace_dir, state)

        print(f"[!] Check status:     lsec status -w {workspace_dir}")
        print(f"[!] Retrieve results: lsec retrieve -w {workspace_dir}")
        return scan_record

    # Local execution
    if not wait and shutil.which("tmux"):
        local_script = os.path.join(paths["scan_dir"], "run-scan-pipeline.sh")
        write_pipeline_script(
            local_script,
            cmds["naabu_tcp"],
            cmds["nmap_tcp"],
            cmds["naabu_udp"],
            cmds["nmap_udp"],
            scan_dir=paths["scan_dir"],
            hosts_map_path=paths["hosts_map"],
            parallelism=parallelism,
            use_sudo=use_sudo,
            excludes=excludes,
        )
        if _run_in_tmux(tmux_session, f"bash {shlex.quote(local_script)}"):
            print(f"[+] Launched TCP->UDP 4-stage pipeline in tmux session '{tmux_session}'")
            print(f"[+]   Attach: tmux attach -t {tmux_session}")
            state = load_state(workspace_dir)
            state["scans"].append(scan_record)
            save_state(workspace_dir, state)
            return scan_record

    ok, open_host_count, full_count = _run_local_pipeline(
        cmds,
        paths,
        hosts_map,
        parallelism=parallelism,
        use_sudo=use_sudo,
        excludes=excludes,
    )
    scan_record["status"] = "completed" if ok else "failed"
    scan_record["full_scan_count"] = full_count
    scan_record["open_hosts"] = open_host_count

    state = load_state(workspace_dir)
    state["scans"].append(scan_record)
    save_state(workspace_dir, state)
    return scan_record


def check_status(workspace_dir="workspace"):
    """Inspect local or remote scan progress for a workspace."""
    paths = get_workspace_paths(workspace_dir)
    state = load_state(workspace_dir)
    scans = state.get("scans", [])
    latest = scans[-1] if scans else None

    manifest = None
    if os.path.isfile(paths["remote_manifest"]):
        with open(paths["remote_manifest"], "r", encoding="utf-8") as f:
            manifest = json.load(f)

    if not latest and not manifest:
        print(f"[-] No scans recorded in workspace: {workspace_dir}")
        return {"running": False, "completed_xml": 0, "expected_commands": 0, "is_remote": False}

    is_remote = bool((latest and latest.get("jump_host")) or manifest)
    expected = (latest or manifest or {}).get("command_count", 0)
    tmux_session = (latest or manifest or {}).get("tmux_session")
    jump_host = (latest or {}).get("jump_host") or (manifest or {}).get("jump_host")

    running = False
    completed_xml = 0

    if is_remote and jump_host:
        remote_path = (latest or {}).get("remote_path") or (manifest or {}).get("remote_path", "")
        if tmux_session:
            _, _, rc = ssh_exec(jump_host, f"tmux has-session -t {shlex.quote(tmux_session)} 2>/dev/null")
            running = rc == 0
        if remote_path:
            full_dir = f"{remote_path}/scan-outputs/nmap-full-openportsonly"
            stdout, _, rc = ssh_exec(jump_host, f"ls -1 {shlex.quote(full_dir)}/*.xml 2>/dev/null | wc -l")
            if rc == 0 and stdout.strip().isdigit():
                completed_xml = int(stdout.strip())
    else:
        if tmux_session and shutil.which("tmux"):
            r = subprocess.run(
                ["tmux", "has-session", "-t", tmux_session],
                capture_output=True,
                check=False,
            )
            running = r.returncode == 0
        if os.path.isdir(paths["nmap_full_dir"]):
            completed_xml = len([f for f in os.listdir(paths["nmap_full_dir"]) if f.endswith(".xml")])

    status_label = "RUNNING" if running else "IDLE / COMPLETE"
    print(f"[*] Workspace:      {paths['root']}")
    print(f"[*] Mode:           {'Remote (' + jump_host + ')' if is_remote else 'Local'}")
    if tmux_session:
        print(f"[*] Session:        {tmux_session}")
    print(f"[*] Status:         {status_label}")
    print(f"[*] Full Nmap XMLs: {completed_xml}")

    return {
        "running": running,
        "completed_xml": completed_xml,
        "expected_commands": expected,
        "is_remote": is_remote,
        "jump_host": jump_host,
        "tmux_session": tmux_session,
    }


def retrieve_scan(workspace_dir="workspace", jump_host=None, timeout=300):
    """Retrieve remote scan-outputs/ into workspace using .remote-manifest.json."""
    paths = get_workspace_paths(workspace_dir)
    manifest_path = paths["remote_manifest"]

    if not os.path.isfile(manifest_path):
        print(f"[-] No remote manifest found in {workspace_dir}")
        return False

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    host = jump_host or manifest.get("jump_host")
    remote_path = manifest.get("remote_path")
    if not host or not remote_path:
        print("[-] Invalid remote manifest (missing jump_host or remote_path)")
        return False

    os.makedirs(paths["scan_dir"], exist_ok=True)
    remote_scan = remote_path.rstrip("/") + "/scan-outputs/"
    local_scan = paths["scan_dir"].rstrip("/") + "/"

    print(f"[*] Retrieving from {host}:{remote_scan} -> {local_scan}")
    ok = sync_from_remote(host, remote_scan, local_scan, timeout=timeout)
    if ok:
        state = load_state(workspace_dir)
        if state.get("scans"):
            state["scans"][-1]["status"] = "retrieved"
        save_state(workspace_dir, state)
        print(f"[+] Results retrieved to {paths['scan_dir']}")
    else:
        print("[-] Retrieve failed.")
    return ok
