"""Nmap scanning, scan profiles, two-stage discovery, status, and remote retrieval."""

import json
import os
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone

from modules.config import (
    ensure_workspace,
    get_workspace_paths,
    load_state,
    sanitize_name,
    save_state,
)
from modules.ssh import ssh_exec, sync_from_remote, sync_to_remote
from modules.targets import load_targets, resolve_targets, save_hosts_map

SCAN_PROFILES = {
    "quick": {
        "tcp": "-sV --top-ports 100 -T4",
        "udp": None,
    },
    "standard": {
        "tcp": "-sV -sC --top-ports 1000 -T4",
        "udp": "-sU -sV -sC --top-ports 100 -T4",
    },
    "full": {
        "tcp": "-sV -sC -p- -T4",
        "udp": "-sU -sV -sC --top-ports 200 -T4",
    },
    "stealth": {
        "tcp": "-sS -sV --top-ports 1000 -T2",
        "udp": "-sU --top-ports 50 -T2",
    },
    "udp-top": {
        "tcp": None,
        "udp": "-sU -sV -sC --top-ports 200 -T4",
    },
}

DEFAULT_PARALLEL = 4


def select_discovery_tool(requested="auto"):
    """Select fast port discovery tool: auto prefers naabu -> masscan -> nmap."""
    if requested == "auto":
        for candidate in ("naabu", "masscan", "nmap"):
            if shutil.which(candidate):
                return candidate
        return "nmap"
    if requested not in ("nmap", "masscan", "naabu"):
        raise ValueError(f"Unsupported discovery tool: {requested}")
    return requested


def build_discovery_cmd(target, out_file, tool="nmap", use_sudo=False, excludes=None):
    """Build stage-1 port discovery command for a single target."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""

    if tool == "naabu":
        return f"{prefix}naabu -host {shlex.quote(target)} -p - -silent -o {shlex.quote(out_file)}"
    if tool == "masscan":
        return f"{prefix}masscan {shlex.quote(target)} -p1-65535 --rate 1000 -oG {shlex.quote(out_file)}"
    return (
        f"{prefix}nmap -p- --min-rate 1000 -T4 --open{excl_arg} "
        f"-oG {shlex.quote(out_file)} {shlex.quote(target)}"
    )


def parse_discovery_ports(out_file, tool="nmap"):
    """Parse open TCP ports from nmap -oG, masscan -oG/-oL, or naabu host:port output."""
    if not os.path.isfile(out_file):
        return []

    ports = set()
    with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if tool == "naabu":
                if ":" in line:
                    port_str = line.rsplit(":", 1)[1].strip()
                    if port_str.isdigit():
                        ports.add(int(port_str))
            elif tool == "masscan":
                # Supports both -oG ("Ports: 80/open/tcp//...") and -oL ("open tcp 80 1.2.3.4 ...")
                for m in re.finditer(r"(\d+)/open/", line):
                    ports.add(int(m.group(1)))
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "open" and parts[2].isdigit():
                    ports.add(int(parts[2]))
            else:
                # Nmap -oG format: "Ports: 22/open/tcp//ssh///, 80/open/tcp//http///"
                for m in re.finditer(r"(\d+)/open/", line):
                    ports.add(int(m.group(1)))

    return sorted(ports)


def build_targeted_nmap_cmd(target, ports, out_prefix, service_args="-sV -sC -T4", use_sudo=False, excludes=None):
    """Build stage-2 targeted nmap -sV -sC command for discovered ports."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""
    ports_csv = ",".join(str(p) for p in sorted(set(ports)))
    return (
        f"{prefix}nmap {service_args} -p {ports_csv}{excl_arg} "
        f"-oA {shlex.quote(out_prefix)} {shlex.quote(target)}"
    )


def write_two_stage_script(script_path, discovery_tool="nmap", service_args="-sV -sC -T4", use_sudo=False, excludes=None):
    """Write a self-contained bash helper for two-stage scanning (works locally and remotely)."""
    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""

    if discovery_tool == "naabu":
        disc_cmd = f'{prefix}naabu -host "$TARGET" -p - -silent -o "$DISC_FILE"'
        extract_cmd = r'''PORTS=$(awk -F: '/:[0-9]+$/ {print $NF}' "$DISC_FILE" | sort -nu | paste -sd, -)'''
    elif discovery_tool == "masscan":
        disc_cmd = f'{prefix}masscan "$TARGET" -p1-65535 --rate 1000 -oG "$DISC_FILE"'
        extract_cmd = r'''PORTS=$(grep -oE '[0-9]+/open/' "$DISC_FILE" | cut -d/ -f1 | sort -nu | paste -sd, -)'''
    else:
        disc_cmd = f'{prefix}nmap -p- --min-rate 1000 -T4 --open{excl_arg} -oG "$DISC_FILE" "$TARGET"'
        extract_cmd = r'''PORTS=$(grep -oE '[0-9]+/open/' "$DISC_FILE" | cut -d/ -f1 | sort -nu | paste -sd, -)'''

    script = f"""#!/usr/bin/env bash
set -euo pipefail
TARGET="$1"
DISC_FILE="$2"
OUT_PREFIX="$3"

{disc_cmd}
{extract_cmd}

if [ -n "$PORTS" ]; then
    {prefix}nmap {service_args} -p "$PORTS"{excl_arg} -oA "$OUT_PREFIX" "$TARGET"
else
    echo "[*] No open TCP ports found on $TARGET"
fi
"""
    os.makedirs(os.path.dirname(os.path.abspath(script_path)), exist_ok=True)
    with open(script_path, "w", encoding="utf-8") as f:
        f.write(script)
    os.chmod(script_path, 0o755)
    return script_path


def generate_commands(
    targets,
    nmap_output_dir,
    profile="standard",
    tcp_only=False,
    udp_only=False,
    two_stage=False,
    two_stage_script=None,
    discovery_dir=None,
    use_sudo=False,
    excludes=None,
):
    """Generate nmap (or two-stage) command lines for all targets."""
    if profile not in SCAN_PROFILES:
        raise ValueError(f"Unknown scan profile: {profile}. Choose from: {', '.join(SCAN_PROFILES)}")
    if tcp_only and udp_only:
        raise ValueError("Cannot specify both --tcp-only and --udp-only")

    prof = SCAN_PROFILES[profile]
    tcp_args = None if udp_only else prof["tcp"]
    udp_args = None if tcp_only else prof["udp"]

    prefix = "sudo " if use_sudo else ""
    excl_arg = f" --exclude {','.join(excludes)}" if excludes else ""

    lines = []
    for target in targets:
        sanitized = sanitize_name(target)
        if tcp_args:
            if two_stage and two_stage_script and discovery_dir:
                disc_file = os.path.join(discovery_dir, f"{sanitized}.disc")
                out_prefix = os.path.join(nmap_output_dir, f"{sanitized}.tcp")
                lines.append(
                    f"bash {shlex.quote(two_stage_script)} {shlex.quote(target)} "
                    f"{shlex.quote(disc_file)} {shlex.quote(out_prefix)}"
                )
            else:
                out_prefix = os.path.join(nmap_output_dir, f"{sanitized}.tcp")
                lines.append(
                    f"{prefix}nmap {tcp_args}{excl_arg} -oA {shlex.quote(out_prefix)} {shlex.quote(target)}"
                )
        if udp_args:
            out_prefix = os.path.join(nmap_output_dir, f"{sanitized}.udp")
            lines.append(
                f"{prefix}nmap {udp_args}{excl_arg} -oA {shlex.quote(out_prefix)} {shlex.quote(target)}"
            )

    return lines


def _run_in_tmux(session_name, command):
    try:
        subprocess.run(["tmux", "new-session", "-d", "-s", session_name, command], check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def _run_nohup(command, log_file):
    nohup_cmd = f"nohup {command} > {shlex.quote(log_file)} 2>&1 &"
    subprocess.run(["bash", "-c", nohup_cmd], check=False)


def _run_foreground(commands_file, parallelism):
    """Run commands file in foreground (blocking) using parallel or sequential bash."""
    if shutil.which("parallel"):
        cmd = f"parallel -j {int(parallelism)} < {shlex.quote(commands_file)}"
    else:
        cmd = f'while IFS= read -r c; do eval "$c"; done < {shlex.quote(commands_file)}'
    r = subprocess.run(["bash", "-c", cmd], check=False)
    return r.returncode == 0


def run_scan(
    targets_file,
    workspace_dir="workspace",
    profile="standard",
    tcp_only=False,
    udp_only=False,
    two_stage=False,
    discovery_tool="auto",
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
    """Run local or remote Nmap scans for a workspace."""
    targets, excludes = load_targets(targets_file, exclude=exclude, exclude_file=exclude_file)
    paths = ensure_workspace(workspace_dir)

    # Write normalized targets into workspace
    with open(paths["targets"], "w", encoding="utf-8") as f:
        for t in targets:
            f.write(t + "\n")

    # Resolve DNS and save IP<->hostname map for SNI / HTTP Host headers
    if resolve_dns:
        hosts_map = resolve_targets(targets)
        save_hosts_map(paths["hosts_map"], hosts_map)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ws_name = sanitize_name(os.path.basename(paths["root"]))
    tmux_session = f"lsec-{ws_name}-{run_id}"

    selected_disc = select_discovery_tool(discovery_tool) if two_stage else None
    local_two_stage_script = os.path.join(paths["scan_dir"], "run-two-stage.sh")

    if jump_host:
        remote_path = f"{remote_base.rstrip('/')}/{ws_name}-{run_id}"
        remote_nmap_dir = f"{remote_path}/nmap-output"
        remote_disc_dir = f"{remote_path}/discovery"
        remote_commands = f"{remote_path}/nmap-commands.txt"
        remote_targets = f"{remote_path}/targets.txt"
        remote_two_stage = f"{remote_path}/run-two-stage.sh"

        if two_stage:
            write_two_stage_script(
                local_two_stage_script,
                discovery_tool=selected_disc,
                use_sudo=use_sudo,
                excludes=excludes,
            )

        cmd_lines = generate_commands(
            targets,
            remote_nmap_dir,
            profile=profile,
            tcp_only=tcp_only,
            udp_only=udp_only,
            two_stage=two_stage,
            two_stage_script=remote_two_stage if two_stage else None,
            discovery_dir=remote_disc_dir if two_stage else None,
            use_sudo=use_sudo,
            excludes=excludes,
        )
    else:
        if two_stage:
            write_two_stage_script(
                local_two_stage_script,
                discovery_tool=selected_disc,
                use_sudo=use_sudo,
                excludes=excludes,
            )

        cmd_lines = generate_commands(
            targets,
            paths["nmap_dir"],
            profile=profile,
            tcp_only=tcp_only,
            udp_only=udp_only,
            two_stage=two_stage,
            two_stage_script=local_two_stage_script if two_stage else None,
            discovery_dir=paths["discovery_dir"] if two_stage else None,
            use_sudo=use_sudo,
            excludes=excludes,
        )

    with open(paths["commands_file"], "w", encoding="utf-8") as f:
        for line in cmd_lines:
            f.write(line + "\n")

    if dry_run:
        print(f"[*] Dry run — {len(cmd_lines)} commands written to {paths['commands_file']}")
        for line in cmd_lines:
            print(f"    {line}")
        return {
            "run_id": run_id,
            "dry_run": True,
            "command_count": len(cmd_lines),
            "commands_file": paths["commands_file"],
        }

    scan_record = {
        "run_id": run_id,
        "profile": profile,
        "two_stage": two_stage,
        "jump_host": jump_host,
        "tmux_session": tmux_session,
        "target_count": len(targets),
        "command_count": len(cmd_lines),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "running",
    }

    if jump_host:
        print(f"[+] Setting up remote directory {remote_path} on {jump_host}...")
        _, stderr, rc = ssh_exec(jump_host, f"mkdir -p {shlex.quote(remote_nmap_dir)} {shlex.quote(remote_disc_dir)}")
        if rc != 0:
            raise RuntimeError(f"Failed to connect to {jump_host}: {stderr.strip()}")

        if not sync_to_remote(jump_host, paths["targets"], remote_targets, timeout=transfer_timeout):
            raise RuntimeError(f"Failed to upload targets file to {jump_host}")
        if not sync_to_remote(jump_host, paths["commands_file"], remote_commands, timeout=transfer_timeout):
            raise RuntimeError(f"Failed to upload commands file to {jump_host}")
        if two_stage:
            if not sync_to_remote(jump_host, local_two_stage_script, remote_two_stage, timeout=transfer_timeout):
                raise RuntimeError(f"Failed to upload two-stage script to {jump_host}")
            ssh_exec(jump_host, f"chmod +x {shlex.quote(remote_two_stage)}")

        _, _, parallel_rc = ssh_exec(jump_host, "command -v parallel")
        if parallel_rc == 0:
            run_cmd = f"cd {shlex.quote(remote_path)} && parallel -j {int(parallelism)} < {shlex.quote(remote_commands)}"
        else:
            run_cmd = f'cd {shlex.quote(remote_path)} && while IFS= read -r c; do eval "$c"; done < {shlex.quote(remote_commands)}'

        _, _, tmux_rc = ssh_exec(jump_host, "command -v tmux")
        if tmux_rc == 0:
            tmux_cmd = f"tmux new-session -d -s {shlex.quote(tmux_session)} {shlex.quote(run_cmd)}"
            _, stderr, launch_rc = ssh_exec(jump_host, tmux_cmd)
            if launch_rc == 0:
                print(f"[+] Running in tmux session '{tmux_session}' on {jump_host}")
            else:
                print(f"[!] Remote tmux failed ({stderr.strip()}), falling back to nohup")
                ssh_exec(jump_host, f"nohup bash -c {shlex.quote(run_cmd)} > {shlex.quote(remote_path + '/scan.log')} 2>&1 &")
        else:
            ssh_exec(jump_host, f"nohup bash -c {shlex.quote(run_cmd)} > {shlex.quote(remote_path + '/scan.log')} 2>&1 &")
            print(f"[+] Running in background via nohup on {jump_host}")

        manifest = {
            "run_id": run_id,
            "jump_host": jump_host,
            "remote_path": remote_path,
            "tmux_session": tmux_session,
            "started_at": scan_record["started_at"],
            "target_count": len(targets),
            "command_count": len(cmd_lines),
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
    print(f"[+] Generated {len(cmd_lines)} scan commands ({len(targets)} targets, profile={profile})")
    if wait:
        ok = _run_foreground(paths["commands_file"], parallelism)
        scan_record["status"] = "completed" if ok else "failed"
    else:
        has_tmux = shutil.which("tmux") is not None
        has_parallel = shutil.which("parallel") is not None
        if has_parallel:
            run_cmd = f"parallel -j {int(parallelism)} < {shlex.quote(paths['commands_file'])}"
        else:
            run_cmd = f'while IFS= read -r c; do eval "$c"; done < {shlex.quote(paths["commands_file"])}'

        if has_tmux and _run_in_tmux(tmux_session, run_cmd):
            print(f"[+] Launched in tmux session '{tmux_session}'")
            print(f"[+]   Attach: tmux attach -t {tmux_session}")
        else:
            log_file = os.path.join(paths["scan_dir"], "scan.log")
            _run_nohup(run_cmd, log_file)
            print(f"[+] Running in background (log: {log_file})")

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
            stdout, _, rc = ssh_exec(
                jump_host,
                f"ls -1 {shlex.quote(remote_path + '/nmap-output')}/*.xml 2>/dev/null | wc -l",
            )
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
        if os.path.isdir(paths["nmap_dir"]):
            completed_xml = len([f for f in os.listdir(paths["nmap_dir"]) if f.endswith(".xml")])

    status_label = "RUNNING" if running else "IDLE / COMPLETE"
    print(f"[*] Workspace:  {paths['root']}")
    print(f"[*] Mode:       {'Remote (' + jump_host + ')' if is_remote else 'Local'}")
    if tmux_session:
        print(f"[*] Session:    {tmux_session}")
    print(f"[*] Status:     {status_label}")
    print(f"[*] XML files:  {completed_xml} / {expected}")

    return {
        "running": running,
        "completed_xml": completed_xml,
        "expected_commands": expected,
        "is_remote": is_remote,
        "jump_host": jump_host,
        "tmux_session": tmux_session,
    }


def retrieve_scan(workspace_dir="workspace", jump_host=None, timeout=300):
    """Retrieve remote Nmap results into workspace using .remote-manifest.json."""
    paths = get_workspace_paths(workspace_dir)
    manifest_path = paths["remote_manifest"]

    # Backwards compatibility with legacy scan/.remote-manifest.json
    if not os.path.isfile(manifest_path) and os.path.isfile("scan/.remote-manifest.json"):
        manifest_path = "scan/.remote-manifest.json"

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

    os.makedirs(paths["nmap_dir"], exist_ok=True)
    remote_nmap = remote_path.rstrip("/") + "/nmap-output/"
    local_nmap = paths["nmap_dir"].rstrip("/") + "/"

    print(f"[*] Retrieving from {host}:{remote_nmap} -> {local_nmap}")
    ok = sync_from_remote(host, remote_nmap, local_nmap, timeout=timeout)
    if ok:
        state = load_state(workspace_dir)
        if state.get("scans"):
            state["scans"][-1]["status"] = "retrieved"
        save_state(workspace_dir, state)
        print(f"[+] Results retrieved to {paths['nmap_dir']}")
    else:
        print("[-] Retrieve failed.")
    return ok
