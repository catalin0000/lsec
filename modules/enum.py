"""Plugin-based automated infrastructure and unauthenticated web enumeration."""

import ftplib
import json
import os
import re
import shlex
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from modules.config import (
    ensure_workspace,
    get_workspace_paths,
    load_state,
    sanitize_name,
    save_state,
)
from modules.doctor import resolve_tool
from modules.probes import _send_http_request, probe_web_files
from modules.ssh import ssh_exec

# Data-driven plugin registry covering unauth web checks, TLS/SSH, Windows/AD, and infra/DB.
PLUGINS = {
    # --- Unauthenticated Web Checks ---
    "web-files": {
        "category": "web_unauth",
        "native": True,
        "match_web": True,
        "ext": "json",
    },
    "httpx": {
        "category": "web_unauth",
        "binaries": ["httpx"],
        "match_web": True,
        "cmd": "{bin} -silent -status-code -title -tech-detect -server -json -u {url} -o {outfile}",
        "writes_file": True,
        "ext": "json",
    },
    "whatweb": {
        "category": "web_unauth",
        "binaries": ["whatweb"],
        "match_web": True,
        "cmd": "{bin} {url} --log-json={outfile}",
        "writes_file": True,
        "ext": "json",
    },
    "nuclei": {
        "category": "web_unauth",
        "binaries": ["nuclei"],
        "match_web": True,
        "cmd": "{bin} -u {url} -tags misconfig,exposure,panel,default-login,cve -severity low,medium,high,critical -jsonl -o {outfile}",
        "writes_file": True,
        "ext": "jsonl",
        "timeout": 300,
    },
    "nikto": {
        "category": "web_unauth",
        "binaries": ["nikto"],
        "match_web": True,
        "cmd": "{bin} {nikto_ssl} -timeout 10 -host {host} -port {port} -Format json -output {outfile}",
        "writes_file": True,
        "ext": "json",
        "timeout": 240,
    },
    "gowitness": {
        "category": "web_unauth",
        "binaries": ["gowitness"],
        "match_web": True,
        "cmd": "{bin} scan single -u {url} --screenshot-path {outdir}",
        "writes_file": True,
        "ext": "log",
    },
    # --- TLS / Crypto ---
    "testssl": {
        "category": "tls_ssh",
        "binaries": ["testssl.sh", "testssl"],
        "match_tls": True,
        "cmd": "{bin} --quiet --overwrite --jsonfile-pretty {outfile} {host}:{port}",
        "writes_file": True,
        "ext": "json",
        "timeout": 240,
    },
    "sslscan": {
        "category": "tls_ssh",
        "binaries": ["sslscan"],
        "match_tls": True,
        "cmd": "{bin} --no-colour {host}:{port}",
        "writes_file": False,
        "ext": "json",
    },
    # --- SSH ---
    "ssh-audit": {
        "category": "tls_ssh",
        "binaries": ["ssh-audit"],
        "services": ["ssh"],
        "ports": [22],
        "cmd": "{bin} -jj -p {port} {host}",
        "writes_file": False,
        "native_json_stdout": True,
        "ext": "json",
    },
    # --- Windows / AD / SMB ---
    "nxc-smb": {
        "category": "windows_ad",
        "binaries": ["nxc", "netexec"],
        "services": ["microsoft-ds", "netbios-ssn"],
        "ports": [139, 445],
        "per_host": True,
        "cmd": "{bin} smb {host} -u '' -p '' --shares",
        "writes_file": False,
        "ext": "json",
    },
    "nxc-ldap": {
        "category": "windows_ad",
        "binaries": ["nxc", "netexec"],
        "services": ["ldap", "ldaps"],
        "ports": [389, 636],
        "per_host": True,
        "cmd": "{bin} ldap {host} -u '' -p ''",
        "writes_file": False,
        "ext": "json",
    },
    "nxc-winrm": {
        "category": "windows_ad",
        "binaries": ["nxc", "netexec"],
        "services": ["wsman", "http-alt"],
        "ports": [5985, 5986],
        "per_host": True,
        "cmd": "{bin} winrm {host}",
        "writes_file": False,
        "ext": "json",
    },
    "nxc-mssql": {
        "category": "windows_ad",
        "binaries": ["nxc", "netexec"],
        "services": ["ms-sql-s"],
        "ports": [1433],
        "per_host": True,
        "cmd": "{bin} mssql {host}",
        "writes_file": False,
        "ext": "json",
    },
    "nxc-rdp": {
        "category": "windows_ad",
        "binaries": ["nxc", "netexec"],
        "services": ["ms-wbt-server"],
        "ports": [3389],
        "per_host": True,
        "cmd": "{bin} rdp {host}",
        "writes_file": False,
        "ext": "json",
    },
    "enum4linux": {
        "category": "windows_ad",
        "binaries": ["enum4linux-ng", "enum4linux"],
        "services": ["microsoft-ds", "netbios-ssn"],
        "ports": [139, 445],
        "per_host": True,
        "cmd_ng": "{bin} -A {host} -oJ {outfile}",
        "cmd": "{bin} -a {host}",
        "writes_file": False,
        "ext": "json",
    },
    "smbclient": {
        "category": "windows_ad",
        "binaries": ["smbclient"],
        "services": ["microsoft-ds", "netbios-ssn"],
        "ports": [139, 445],
        "per_host": True,
        "cmd": "{bin} -L //{host} -N",
        "writes_file": False,
        "ext": "json",
        "timeout": 45,
    },
    "rpcclient": {
        "category": "windows_ad",
        "binaries": ["rpcclient"],
        "services": ["microsoft-ds", "netbios-ssn", "msrpc"],
        "ports": [135, 139, 445],
        "per_host": True,
        "cmd": "{bin} -U '' -N {host} -c 'querydominfo;enumdomusers;enumdomgroups'",
        "writes_file": False,
        "ext": "json",
        "timeout": 45,
    },
    "ldapsearch": {
        "category": "windows_ad",
        "binaries": ["ldapsearch"],
        "services": ["ldap", "ldaps"],
        "ports": [389, 636],
        "cmd": "{bin} -x -H {ldap_scheme}://{host}:{port} -b '' -s base namingContexts",
        "writes_file": False,
        "ext": "json",
    },
    "kerbrute": {
        "category": "windows_ad",
        "binaries": ["kerbrute"],
        "services": ["kerberos-sec", "kerberos"],
        "ports": [88],
        "requires_domain": True,
        "requires_wordlist": "users",
        "cmd": "{bin} userenum -d {domain} {users_wordlist} --dc {host}:{port} -o {outfile}",
        "writes_file": True,
        "ext": "json",
    },
    # --- Infra / Network / DB / Misc ---
    "ftp-anon": {
        "category": "infra_db",
        "native": True,
        "services": ["ftp"],
        "ports": [21],
        "ext": "json",
    },
    "showmount": {
        "category": "infra_db",
        "binaries": ["showmount"],
        "services": ["nfs", "rpcbind"],
        "ports": [111, 2049],
        "per_host": True,
        "cmd": "{bin} -e {host}",
        "writes_file": False,
        "ext": "json",
    },
    "snmp-check": {
        "category": "infra_db",
        "binaries": ["snmp-check"],
        "services": ["snmp"],
        "ports": [161],
        "protocol": "udp",
        "cmd": "{bin} {host} -c public -p {port}",
        "writes_file": False,
        "ext": "json",
    },
    "snmpwalk": {
        "category": "infra_db",
        "binaries": ["snmpwalk"],
        "services": ["snmp"],
        "ports": [161],
        "protocol": "udp",
        "cmd": "{bin} -v2c -c public {host}:{port}",
        "writes_file": False,
        "ext": "json",
    },
    "onesixtyone": {
        "category": "infra_db",
        "binaries": ["onesixtyone"],
        "services": ["snmp"],
        "ports": [161],
        "protocol": "udp",
        "requires_wordlist": "snmp",
        "cmd": "{bin} -c {snmp_wordlist} {host}",
        "writes_file": False,
        "ext": "json",
    },
    "smtp-user-enum": {
        "category": "infra_db",
        "binaries": ["smtp-user-enum"],
        "services": ["smtp", "smtps", "submission"],
        "ports": [25, 465, 587],
        "requires_wordlist": "users",
        "cmd": "{bin} -M VRFY -U {users_wordlist} -t {host} -p {port}",
        "writes_file": False,
        "ext": "json",
    },
    "dns-check": {
        "category": "infra_db",
        "binaries": ["dig"],
        "services": ["domain"],
        "ports": [53],
        "per_host": True,
        "cmd": "{bin} @{host} -p {port} version.bind chaos txt",
        "cmd_domain": "{bin} @{host} -p {port} {domain} axfr",
        "writes_file": False,
        "ext": "json",
    },
    "redis-info": {
        "category": "infra_db",
        "binaries": ["redis-cli"],
        "services": ["redis"],
        "ports": [6379],
        "cmd": "{bin} -h {host} -p {port} INFO",
        "writes_file": False,
        "ext": "json",
        "timeout": 30,
    },
    "mongodb-unauth": {
        "category": "infra_db",
        "binaries": ["nmap"],
        "services": ["mongod", "mongodb"],
        "ports": [27017],
        "cmd": "{bin} -p {port} --script mongodb-info,mongodb-databases {host}",
        "writes_file": False,
        "ext": "json",
        "timeout": 60,
    },
    "elasticsearch-unauth": {
        "category": "infra_db",
        "native": True,
        "services": ["elasticsearch", "wap-wsp"],
        "ports": [9200],
        "ext": "json",
    },
    "docker-unauth": {
        "category": "infra_db",
        "native": True,
        "services": ["docker"],
        "ports": [2375, 2376],
        "ext": "json",
    },
    "kubelet-unauth": {
        "category": "infra_db",
        "native": True,
        "services": ["kubelet"],
        "ports": [10250],
        "ext": "json",
    },
    "mysql-check": {
        "category": "infra_db",
        "binaries": ["mysql"],
        "services": ["mysql", "mariadb"],
        "ports": [3306],
        "cmd": "{bin} -h {host} -P {port} -u root --skip-password -e 'SHOW DATABASES;'",
        "writes_file": False,
        "ext": "json",
        "timeout": 30,
    },
    "psql-check": {
        "category": "infra_db",
        "binaries": ["psql"],
        "services": ["postgresql"],
        "ports": [5432],
        "cmd": "PGPASSWORD=postgres {bin} -h {host} -p {port} -U postgres -c 'SELECT datname FROM pg_database;'",
        "writes_file": False,
        "ext": "json",
        "timeout": 30,
    },
    "ike-scan": {
        "category": "infra_db",
        "binaries": ["ike-scan"],
        "services": ["isakmp"],
        "ports": [500],
        "protocol": "udp",
        "cmd": "{bin} {host}",
        "writes_file": False,
        "ext": "json",
        "timeout": 45,
    },
}


def extract_domain(parsed_data, host=None):
    """Best-effort AD/DNS domain extraction from Nmap scripts or FQDNs (never hardcoded)."""
    hosts = parsed_data.get("hosts", {})
    target_hosts = {host: hosts[host]} if host and host in hosts else hosts

    for _, hinfo in target_hosts.items():
        # Check host-level scripts (e.g. smb-os-discovery)
        for script_out in hinfo.get("scripts", {}).values():
            m = re.search(r"Domain name:\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})", script_out)
            if m:
                return m.group(1).lower()

        # Check port-level scripts (e.g. ldap-rootdse, rdp-ntlm-info)
        for svc in hinfo.get("services", []):
            for script_out in svc.get("scripts", {}).values():
                m = re.search(r"DNS_Domain_Name:\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})", script_out)
                if m:
                    return m.group(1).lower()
                dcs = re.findall(r"DC=([A-Za-z0-9-]+)", script_out)
                if len(dcs) >= 2:
                    return ".".join(dcs).lower()

        # Check FQDNs
        for hn in hinfo.get("hostnames", []):
            if hn.count(".") >= 2:
                return hn.split(".", 1)[1].lower()

    return ""


def _service_matches_plugin(svc, plugin_cfg):
    """Return True if a parsed service matches a plugin's criteria."""
    proto_req = plugin_cfg.get("protocol")
    if proto_req and svc.get("protocol") != proto_req:
        return False

    if plugin_cfg.get("match_web"):
        return bool(svc.get("is_web"))

    if plugin_cfg.get("match_tls"):
        return bool(svc.get("tls"))

    services = plugin_cfg.get("services", [])
    ports = plugin_cfg.get("ports", [])
    return svc.get("service") in services or svc.get("port") in ports


def build_enum_tasks(
    parsed_data,
    config,
    enum_dir,
    only=None,
    skip=None,
    domain=None,
    include_unavailable=False,
):
    """Build list of runnable enumeration tasks from parsed.json. Returns (tasks, skipped_reasons)."""
    only_set = set(only) if only else None
    skip_set = set(skip) if skip else set()
    services = parsed_data.get("services", [])
    wordlists = config.get("wordlists", {})
    default_timeout = int(config.get("tool_timeout", 180))
    tool_overrides = config.get("tools", {})
    resolved_domain = domain or config.get("domain") or extract_domain(parsed_data)

    tasks = []
    skipped_reasons = []

    for plugin_name, cfg in PLUGINS.items():
        if only_set is not None and plugin_name not in only_set:
            continue
        if plugin_name in skip_set:
            continue

        is_native = bool(cfg.get("native"))
        bin_path = None
        installed = True
        if not is_native:
            bin_path = resolve_tool(cfg.get("binaries", []))
            installed = bin_path is not None
            if not bin_path and not include_unavailable:
                skipped_reasons.append(f"{plugin_name}: binary not installed")
                continue

        req_wl = cfg.get("requires_wordlist")
        wl_path = wordlists.get(req_wl, "") if req_wl else ""
        if req_wl and (not wl_path or not os.path.isfile(wl_path)):
            if not include_unavailable:
                skipped_reasons.append(f"{plugin_name}: wordlist '{req_wl}' not found ({wl_path or 'unset'})")
                continue

        if cfg.get("requires_domain") and not resolved_domain:
            if not include_unavailable:
                skipped_reasons.append(f"{plugin_name}: no domain configured or discovered")
                continue

        seen = set()
        outdir = os.path.join(enum_dir, plugin_name)
        ext = cfg.get("ext", "json")
        override = tool_overrides.get(plugin_name, {})
        timeout = int(override.get("timeout", cfg.get("timeout", default_timeout)))
        extra_args = override.get("extra_args", "").strip()

        for svc in services:
            if not _service_matches_plugin(svc, cfg):
                continue

            host = svc["host"]
            port = svc["port"]
            dedup_key = host if cfg.get("per_host") else f"{host}:{port}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            task_id = f"{plugin_name}:{dedup_key}"
            safe_name = sanitize_name(dedup_key)
            outfile = os.path.join(outdir, f"{safe_name}.{ext}")

            if is_native:
                tasks.append({
                    "id": task_id,
                    "plugin": plugin_name,
                    "native": True,
                    "installed": True,
                    "host": host,
                    "port": port,
                    "hostname": svc.get("hostname", ""),
                    "tls": bool(svc.get("tls")),
                    "outdir": outdir,
                    "outfile": outfile,
                    "timeout": timeout,
                })
                continue

            scheme = "https" if svc.get("tls") else "http"
            url = svc.get("web_info", {}).get("url") or f"{scheme}://{svc.get('hostname') or host}:{port}"
            ldap_scheme = "ldaps" if (svc.get("tls") or port == 636) else "ldap"
            nikto_ssl = "-ssl" if svc.get("tls") else ""

            bin_name = os.path.basename(bin_path) if bin_path else cfg.get("binaries", [plugin_name])[0]
            template = cfg["cmd"]
            writes_file = bool(cfg.get("writes_file"))

            if plugin_name == "enum4linux" and "enum4linux-ng" in bin_name:
                template = cfg["cmd_ng"]
                writes_file = True
                outfile = os.path.join(outdir, f"{safe_name}.json")
            elif plugin_name == "dns-check" and resolved_domain:
                template = cfg["cmd_domain"]

            cmd = template.format(
                bin=bin_name,
                host=host,
                port=port,
                url=url,
                outdir=outdir,
                outfile=outfile,
                nikto_ssl=nikto_ssl,
                ldap_scheme=ldap_scheme,
                domain=resolved_domain or "<domain>",
                users_wordlist=wordlists.get("users", ""),
                snmp_wordlist=wordlists.get("snmp", ""),
            )
            if extra_args:
                cmd = f"{cmd} {extra_args}"

            tasks.append({
                "id": task_id,
                "plugin": plugin_name,
                "native": False,
                "installed": installed,
                "host": host,
                "port": port,
                "cmd": cmd,
                "writes_file": writes_file,
                "native_json_stdout": bool(cfg.get("native_json_stdout")),
                "outdir": outdir,
                "outfile": outfile,
                "timeout": timeout,
            })

    return tasks, skipped_reasons


def export_commands(tasks, cmds_dir):
    """Export CLI tasks to per-tool .cmds files and a main.sh runner script."""
    os.makedirs(cmds_dir, exist_ok=True)
    by_plugin = {}
    for t in tasks:
        if t.get("native"):
            continue
        by_plugin.setdefault(t["plugin"], []).append(t)

    written_files = []
    for plugin, ptasks in sorted(by_plugin.items()):
        cpath = os.path.join(cmds_dir, f"{plugin}.cmds")
        with open(cpath, "w", encoding="utf-8") as f:
            for t in ptasks:
                line = t["cmd"]
                if not t.get("writes_file"):
                    line = f"{line} > {shlex.quote(t['outfile'])} 2>&1"
                f.write(line + "\n")
        written_files.append(cpath)

    main_sh = os.path.join(cmds_dir, "main.sh")
    with open(main_sh, "w", encoding="utf-8") as f:
        f.write("#!/usr/bin/env bash\n")
        f.write("set -euo pipefail\n")
        f.write('JOBS="${1:-4}"\n\n')
        for plugin in sorted(by_plugin):
            outdir = by_plugin[plugin][0]["outdir"]
            f.write(f"mkdir -p {shlex.quote(outdir)}\n")
        f.write("\n")
        for plugin in sorted(by_plugin):
            cpath = os.path.join(cmds_dir, f"{plugin}.cmds")
            f.write(f'echo "[*] Running {plugin}..."\n')
            f.write(f'parallel -j "$JOBS" < {shlex.quote(cpath)} || true\n')
        f.write('\necho "[+] All exported commands complete"\n')
    os.chmod(main_sh, 0o755)
    return main_sh, written_files


def _run_native_task(task, proxy=None):
    """Execute a native Python unauthenticated check and write JSON output."""
    plugin = task["plugin"]
    host = task["host"]
    port = task["port"]
    timeout = min(float(task.get("timeout", 10)), 10.0)
    os.makedirs(task["outdir"], exist_ok=True)

    result = {"plugin": plugin, "host": host, "port": port}

    if plugin == "web-files":
        result = probe_web_files(
            host, port, use_tls=task.get("tls", False), hostname=task.get("hostname") or None, timeout=timeout, proxy=proxy
        )
    elif plugin == "ftp-anon":
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, int(port), timeout=timeout)
            banner = ftp.getwelcome()
            ftp.login("anonymous", "anonymous@example.com")
            files = ftp.nlst()
            ftp.quit()
            result.update({"anonymous_login": True, "banner": banner, "files": files[:100]})
        except Exception as e:
            result.update({"anonymous_login": False, "error": str(e)})
    elif plugin in ("elasticsearch-unauth", "docker-unauth", "kubelet-unauth"):
        path_map = {
            "elasticsearch-unauth": ("/_cat/indices?v", False),
            "docker-unauth": ("/version", port == 2376),
            "kubelet-unauth": ("/pods", True),
        }
        path, default_tls = path_map[plugin]
        use_tls = task.get("tls", default_tls)
        try:
            raw = _send_http_request(host, port, path=path, use_tls=use_tls, timeout=timeout, proxy=proxy)
            text = raw.decode("utf-8", errors="ignore")
            first_line = text.splitlines()[0] if text else ""
            result.update({"path": path, "status_line": first_line, "response_preview": text[:2000]})
        except Exception as e:
            result.update({"path": path, "error": str(e)})

    with open(task["outfile"], "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    return "ok"


def _write_cli_output(task, stdout, stderr, returncode):
    """Write CLI tool output as native JSON when produced, else a structured JSON envelope."""
    if task.get("native_json_stdout") and stdout:
        try:
            parsed = json.loads(stdout)
            with open(task["outfile"], "w", encoding="utf-8") as f:
                json.dump(parsed, f, indent=2)
            return
        except json.JSONDecodeError:
            pass

    if task["outfile"].endswith(".json"):
        payload = {
            "plugin": task["plugin"],
            "host": task["host"],
            "port": task["port"],
            "cmd": task["cmd"],
            "returncode": returncode,
            "stdout": stdout or "",
            "stderr": stderr or "",
        }
        with open(task["outfile"], "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
    else:
        with open(task["outfile"], "w", encoding="utf-8") as f:
            if stdout:
                f.write(stdout)
            if stderr:
                f.write("\n" + stderr)


def _run_cli_task(task, jump_host=None, proxy=None):
    """Execute an external CLI task locally, via proxychains, or via SSH jump host."""
    os.makedirs(task["outdir"], exist_ok=True)
    cmd = task["cmd"]
    timeout = int(task.get("timeout", 180))

    if jump_host:
        stdout, stderr, rc = ssh_exec(jump_host, cmd, timeout=timeout)
        _write_cli_output(task, stdout, stderr, rc)
        return "ok" if rc == 0 else "failed"

    if proxy:
        pc = resolve_tool(["proxychains4", "proxychains"])
        if pc:
            cmd = f"{os.path.basename(pc)} -q {cmd}"

    try:
        r = subprocess.run(
            ["bash", "-c", cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if not task.get("writes_file") or not os.path.isfile(task["outfile"]):
            _write_cli_output(task, r.stdout, r.stderr, r.returncode)
        return "ok" if r.returncode == 0 else "failed"
    except subprocess.TimeoutExpired:
        return "timeout"
    except Exception:
        return "failed"


def run_enum(
    workspace_dir="workspace",
    config=None,
    only=None,
    skip=None,
    domain=None,
    jump_host=None,
    proxy=None,
    workers=4,
    force=False,
    dry_run=False,
    export_cmds=False,
):
    """Run automated enumeration plugins against parsed.json with resume support."""
    cfg = config or {}
    paths = ensure_workspace(workspace_dir)

    parsed_path = paths["parsed_json"]
    if not os.path.isfile(parsed_path):
        legacy_parsed = os.path.join(paths["root"], "parsed.json")
        if os.path.isfile(legacy_parsed):
            parsed_path = legacy_parsed
        else:
            raise FileNotFoundError(
                f"Parsed scan file not found: {paths['parsed_json']}. Run 'lsec parse' first."
            )

    with open(parsed_path, "r", encoding="utf-8") as f:
        parsed_data = json.load(f)

    tasks, skipped_reasons = build_enum_tasks(
        parsed_data, cfg, paths["enum_dir"], only=only, skip=skip, domain=domain
    )

    if skipped_reasons:
        for reason in skipped_reasons:
            print(f"  [!] Skipped {reason}")

    if export_cmds:
        main_sh, files = export_commands(tasks, paths["cmds_dir"])
        print(f"[+] Exported {len(files)} .cmds file(s) and {main_sh}")

    state = load_state(workspace_dir)
    completed = state.get("enum_completed", {})

    pending = []
    already_done = 0
    for t in tasks:
        if not force and completed.get(t["id"], {}).get("status") == "ok":
            already_done += 1
            continue
        pending.append(t)

    if already_done:
        print(f"[*] Resuming: skipping {already_done} already-completed task(s)")

    if dry_run:
        print(f"[*] Dry run — {len(pending)} enumeration task(s) would run:")
        for t in pending:
            desc = f"[native:{t['plugin']}] {t['host']}:{t['port']}" if t["native"] else t["cmd"]
            print(f"    {desc}")
        return {"total": len(tasks), "pending": len(pending), "completed": already_done, "dry_run": True}

    if not pending:
        print("[+] All enumeration tasks are already complete.")
        return {"total": len(tasks), "pending": 0, "completed": already_done, "failed": 0}

    state_lock = threading.Lock()
    results = {"ok": 0, "failed": 0, "timeout": 0}

    def _exec(task):
        if task["native"]:
            status = _run_native_task(task, proxy=proxy)
        else:
            status = _run_cli_task(task, jump_host=jump_host, proxy=proxy)
        with state_lock:
            state["enum_completed"][task["id"]] = {
                "status": status,
                "output": task["outfile"],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            save_state(workspace_dir, state)
        return task["id"], status

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
    ) as progress:
        bar = progress.add_task("Enumerating...", total=len(pending))
        with ThreadPoolExecutor(max_workers=int(workers)) as executor:
            futures = {executor.submit(_exec, t): t for t in pending}
            for fut in as_completed(futures):
                _, status = fut.result()
                results[status] = results.get(status, 0) + 1
                progress.advance(bar)

    print(
        f"[+] Enumeration finished: {results['ok']} ok, "
        f"{results['failed']} failed, {results['timeout']} timed out "
        f"(output: {paths['enum_dir']})"
    )
    return {
        "total": len(tasks),
        "pending": len(pending),
        "completed": already_done + results["ok"],
        "failed": results["failed"],
        "timeout": results["timeout"],
    }
