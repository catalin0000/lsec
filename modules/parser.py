"""Unified Nmap XML parser, deduplication, active probing, and structured output."""

import json
import os
from datetime import datetime, timezone
from xml.etree import ElementTree

from rich.console import Console
from rich.table import Table

from modules.config import DEFAULT_CONFIG, get_workspace_paths, load_state, save_state
from modules.enum import build_enum_tasks, run_enum
from modules.probes import probe_services
from modules.targets import load_hosts_map

TLS_PORTS = {
    443, 465, 636, 989, 990, 992, 993, 994, 995,
    3269, 5061, 6443, 8443, 9443, 4443, 4444, 9090, 10443,
}

TLS_SERVICES = {"https", "ssl/http", "ssl", "tls", "ssl/https", "ldaps", "smtps", "imaps", "pop3s", "ftps"}


def parse_nmap_xml(xml_path):
    """Parse a single Nmap XML file into (hosts_meta, services)."""
    try:
        tree = ElementTree.parse(xml_path)
        root = tree.getroot()
    except ElementTree.ParseError as e:
        print(f"  [!] Skipping malformed XML: {os.path.basename(xml_path)}: {e}")
        return {}, []

    hosts_meta = {}
    services = []

    for host_elem in root.findall("host"):
        status_el = host_elem.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue

        ip_addr = ""
        mac_addr = ""
        mac_vendor = ""
        for addr_el in host_elem.findall("address"):
            atype = addr_el.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr_el.get("addr", "")
            elif atype == "mac":
                mac_addr = addr_el.get("addr", "")
                mac_vendor = addr_el.get("vendor", "")

        if not ip_addr:
            first_addr = host_elem.find("address")
            if first_addr is None:
                continue
            ip_addr = first_addr.get("addr", "")
        if not ip_addr:
            continue

        hostnames = []
        hostnames_el = host_elem.find("hostnames")
        if hostnames_el is not None:
            for hn in hostnames_el.findall("hostname"):
                name = hn.get("name", "").strip()
                if name and name not in hostnames:
                    hostnames.append(name)

        os_info = ""
        os_el = host_elem.find("os")
        if os_el is not None:
            for osm in os_el.findall("osmatch"):
                name = osm.get("name", "").strip()
                if name:
                    os_info = name
                    break

        host_scripts = {}
        hostscript_el = host_elem.find("hostscript")
        if hostscript_el is not None:
            for sc in hostscript_el.findall("script"):
                sid = sc.get("id", "")
                if sid:
                    host_scripts[sid] = sc.get("output", "")

        hosts_meta[ip_addr] = {
            "hostnames": hostnames,
            "os": os_info,
            "mac": mac_addr,
            "vendor": mac_vendor,
            "scripts": host_scripts,
        }

        ports_el = host_elem.find("ports")
        if ports_el is None:
            continue

        primary_hostname = hostnames[0] if hostnames else ""

        for port_el in ports_el.findall("port"):
            port_id = port_el.get("portid")
            protocol = port_el.get("protocol", "tcp")
            if not port_id or not port_id.isdigit():
                continue

            state_el = port_el.find("state")
            state = state_el.get("state") if state_el is not None else "unknown"
            if state != "open":
                continue

            svc_el = port_el.find("service")
            service = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""
            extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
            tunnel = svc_el.get("tunnel", "") if svc_el is not None else ""
            method = svc_el.get("method", "") if svc_el is not None else ""
            conf = svc_el.get("conf", "") if svc_el is not None else ""

            cpes = []
            if svc_el is not None:
                for cpe_el in svc_el.findall("cpe"):
                    if cpe_el.text and cpe_el.text.strip():
                        cpes.append(cpe_el.text.strip())

            scripts = {}
            for sc in port_el.findall("script"):
                sid = sc.get("id", "")
                if sid:
                    scripts[sid] = sc.get("output", "")

            services.append({
                "host": ip_addr,
                "hostname": primary_hostname,
                "os": os_info,
                "port": int(port_id),
                "protocol": protocol,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "tunnel": tunnel,
                "method": method,
                "conf": conf,
                "cpes": cpes,
                "scripts": scripts,
            })

    return hosts_meta, services


def deduplicate_services(services):
    """Deduplicate services by (host, port, protocol), merging richer metadata."""
    merged = {}
    for svc in services:
        key = (svc["host"], svc["port"], svc["protocol"])
        if key not in merged:
            entry = dict(svc)
            entry["cpes"] = list(svc.get("cpes", []))
            entry["scripts"] = dict(svc.get("scripts", {}))
            merged[key] = entry
        else:
            existing = merged[key]
            for field in ("hostname", "os", "product", "version", "extrainfo", "tunnel", "method", "conf"):
                if not existing.get(field) and svc.get(field):
                    existing[field] = svc[field]
            if existing.get("service") == "unknown" and svc.get("service") != "unknown":
                existing["service"] = svc["service"]
            for cpe in svc.get("cpes", []):
                if cpe not in existing["cpes"]:
                    existing["cpes"].append(cpe)
            existing["scripts"].update(svc.get("scripts", {}))

    return sorted(merged.values(), key=lambda s: (s["host"], s["protocol"], s["port"]))


def _heuristic_tls(svc):
    if svc.get("protocol") != "tcp":
        return False, "none"
    if svc.get("tunnel") == "ssl":
        return True, "nmap_tunnel"
    if svc.get("service") in TLS_SERVICES:
        return True, "nmap_service"
    if svc.get("port") in TLS_PORTS:
        return True, "port_heuristic"
    return False, "none"


def _heuristic_web(svc):
    if svc.get("protocol") != "tcp":
        return False
    sname = svc.get("service", "").lower()
    return "http" in sname


def _find_nmap_dir(workspace_dir, scan_dir=None):
    """Locate directory containing Nmap .xml files."""
    candidates = []
    if scan_dir:
        candidates.extend([
            scan_dir,
            os.path.join(scan_dir, "nmap-full-openportsonly"),
            os.path.join(scan_dir, "nmap-output"),
        ])
    paths = get_workspace_paths(workspace_dir)
    candidates.extend([
        paths["nmap_full_dir"],
        paths["scan_dir"],
        os.path.join(paths["root"], "scan", "nmap-output"),
        "scan-outputs/nmap-full-openportsonly",
        "scan/nmap-output",
        "scan",
    ])

    for d in candidates:
        if os.path.isdir(d) and any(f.endswith(".xml") for f in os.listdir(d)):
            return d
    return None


def _print_summary(data):
    """Print a concise rich summary of parsed hosts and services."""
    console = Console()
    table = Table(title="lsec Scan Summary")
    table.add_column("Host", style="cyan")
    table.add_column("Hostnames", style="dim")
    table.add_column("Open Services")

    for host, info in sorted(data["hosts"].items()):
        ports = []
        for s in info["services"]:
            tags = []
            if s.get("tls"):
                tags.append("tls")
            if s.get("is_web"):
                tags.append("web")
            tag_str = f"[{','.join(tags)}]" if tags else ""
            ports.append(f"{s['port']}/{s['protocol']}({s['service']}){tag_str}")
        hnames = ", ".join(info.get("hostnames", []))
        table.add_row(host, hnames, ", ".join(ports))

    console.print(table)
    console.print(
        f"Hosts: {data['host_count']} | Services: {data['service_count']} | "
        f"TLS: {data['tls_count']} | Web: {data['web_count']}"
    )


def _load_comparison_open_ports(comparison_dir):
    """Load union open ports from openports-comparison/{tcp,udp}-comparison.json as safety net."""
    extra_services = []
    if not os.path.isdir(comparison_dir):
        return extra_services

    seen_files = []
    for fname, default_proto in (
        ("tcp-comparison.json", "tcp"),
        ("udp-comparison.json", "udp"),
        ("comparison.json", "tcp"),
    ):
        fpath = os.path.join(comparison_dir, fname)
        if os.path.isfile(fpath):
            seen_files.append((fpath, default_proto))

    seen_keys = set()
    for fpath, default_proto in seen_files:
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                comp = json.load(f)
        except (json.JSONDecodeError, OSError):
            continue
        proto = comp.get("protocol", default_proto).lower()
        for ip, info in comp.get("hosts", {}).items():
            for port in info.get("union", []):
                key = (ip, int(port), proto)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                extra_services.append({
                    "host": ip,
                    "hostname": "",
                    "os": "",
                    "port": int(port),
                    "protocol": proto,
                    "state": "open",
                    "service": "unknown",
                    "product": "",
                    "version": "",
                    "extrainfo": "",
                    "tunnel": "",
                    "method": "comparison",
                    "conf": "",
                    "cpes": [],
                    "scripts": {},
                })
    return extra_services


def _write_parser_outputs(paths, parsed_data, config, output=None, tools_file=None):
    """Write parsed.json, tls-ports.json, planned-commands.json, and planned-commands.txt."""
    os.makedirs(paths["parser_output_dir"], exist_ok=True)
    output_path = output or paths["parsed_json"]
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(parsed_data, f, indent=2)
    print(f"[+] Wrote: {output_path}")

    tls_ports = [
        {
            "host": svc["host"],
            "hostname": svc.get("hostname", ""),
            "port": svc["port"],
            "protocol": svc["protocol"],
            "service": svc["service"],
            "detected_by": svc.get("tls_detected_by", "unknown"),
            "tls_info": svc.get("tls_info", {}),
        }
        for svc in parsed_data["services"]
        if svc.get("tls")
    ]
    with open(paths["tls_ports_json"], "w", encoding="utf-8") as f:
        json.dump(
            {
                "parsed_at": parsed_data["parsed_at"],
                "tls_count": len(tls_ports),
                "tls_ports": tls_ports,
            },
            f,
            indent=2,
        )
    print(f"[+] Wrote: {paths['tls_ports_json']}")

    cfg = config or DEFAULT_CONFIG
    planned_tasks, _ = build_enum_tasks(
        parsed_data,
        cfg,
        paths["parse_scans_dir"],
        include_unavailable=True,
        tools_file=tools_file or cfg.get("tools_file"),
    )
    planned_payload = {
        "parsed_at": parsed_data["parsed_at"],
        "parse_scans_dir": paths["parse_scans_dir"],
        "total_commands": len(planned_tasks),
        "commands": [
            {
                "id": t["id"],
                "plugin": t["plugin"],
                "host": t["host"],
                "port": t["port"],
                "native": bool(t.get("native")),
                "installed": bool(t.get("installed", True)),
                "cmd": t.get("cmd", f"[native:{t['plugin']}] {t['host']}:{t['port']}"),
                "outfile": t["outfile"],
            }
            for t in planned_tasks
        ],
    }
    with open(paths["planned_commands_json"], "w", encoding="utf-8") as f:
        json.dump(planned_payload, f, indent=2)
    print(f"[+] Wrote: {paths['planned_commands_json']}")

    by_tool = {}
    for item in planned_payload["commands"]:
        by_tool.setdefault(item["plugin"], []).append(item)

    txt_lines = [
        "Planned Tool Commands",
        "=====================",
        f"Total planned commands: {len(planned_tasks)}",
        f"Output directory: {paths['parse_scans_dir']}",
        "",
    ]
    for plugin, items in sorted(by_tool.items()):
        txt_lines.append(f"[{plugin}]")
        for item in items:
            suffix = "" if item["installed"] else "  # [not installed]"
            txt_lines.append(f"  {item['cmd']}{suffix}")
        txt_lines.append("")

    with open(paths["planned_commands_txt"], "w", encoding="utf-8") as f:
        f.write("\n".join(txt_lines))
    print(f"[+] Wrote: {paths['planned_commands_txt']}")
    return planned_payload


def parse_nmap(
    workspace_dir="workspace",
    scan_dir=None,
    output=None,
    probe=True,
    jump_host=None,
    proxy=None,
    timeout=3.0,
    workers=50,
    config=None,
    run_tools=False,
    tools_file=None,
):
    """Parse full Nmap XMLs (+ comparison fallback), run TLS/HTTP probes, and write parser-output/."""
    paths = get_workspace_paths(workspace_dir)
    nmap_dir = _find_nmap_dir(workspace_dir, scan_dir=scan_dir)
    comparison_services = _load_comparison_open_ports(paths["comparison_dir"])

    if not nmap_dir and not comparison_services:
        raise FileNotFoundError(
            f"No Nmap .xml files found (checked workspace '{workspace_dir}' and scan_dir '{scan_dir}')"
        )

    all_hosts_meta = {}
    raw_services = []

    if nmap_dir:
        xml_files = sorted(f for f in os.listdir(nmap_dir) if f.endswith(".xml"))
        print(f"[*] Parsing {len(xml_files)} Nmap XML file(s) from {nmap_dir}...")
        for xml_file in xml_files:
            h_meta, svcs = parse_nmap_xml(os.path.join(nmap_dir, xml_file))
            for ip, meta in h_meta.items():
                if ip not in all_hosts_meta:
                    all_hosts_meta[ip] = meta
                else:
                    for hn in meta["hostnames"]:
                        if hn not in all_hosts_meta[ip]["hostnames"]:
                            all_hosts_meta[ip]["hostnames"].append(hn)
                    if not all_hosts_meta[ip]["os"] and meta["os"]:
                        all_hosts_meta[ip]["os"] = meta["os"]
                    if not all_hosts_meta[ip]["mac"] and meta["mac"]:
                        all_hosts_meta[ip]["mac"] = meta["mac"]
                        all_hosts_meta[ip]["vendor"] = meta["vendor"]
                    all_hosts_meta[ip]["scripts"].update(meta["scripts"])
            raw_services.extend(svcs)

    if comparison_services:
        raw_services.extend(comparison_services)

    services = deduplicate_services(raw_services)
    if not services:
        raise ValueError("No open services found in any Nmap XML files")

    # Enrich with hosts-map.json if present
    hosts_map = load_hosts_map(paths["hosts_map"])
    ip_to_hostnames = hosts_map.get("ip_to_hostnames", {})
    for ip, hnames in ip_to_hostnames.items():
        if ip in all_hosts_meta:
            for hn in hnames:
                if hn not in all_hosts_meta[ip]["hostnames"]:
                    all_hosts_meta[ip]["hostnames"].append(hn)

    for svc in services:
        ip = svc["host"]
        known_hnames = all_hosts_meta.get(ip, {}).get("hostnames", [])
        if not svc.get("hostname") and known_hnames:
            svc["hostname"] = known_hnames[0]

        tls, method = _heuristic_tls(svc)
        svc["tls"] = tls
        svc["tls_detected_by"] = method
        svc["tls_info"] = {}
        svc["is_web"] = _heuristic_web(svc)
        svc["web_info"] = {}

    if probe:
        print(f"[*] Running concurrent TCP TLS/HTTP probes on {len(services)} service(s)...")
        probe_services(services, jump_host=jump_host, proxy=proxy, timeout=timeout, workers=workers)

    hosts = {}
    services_index = {}
    web_targets = []
    tls_targets = []

    for svc in services:
        ip = svc["host"]
        meta = all_hosts_meta.get(ip, {})
        if ip not in hosts:
            hosts[ip] = {
                "hostname": svc.get("hostname", ""),
                "hostnames": meta.get("hostnames", []),
                "os": meta.get("os", svc.get("os", "")),
                "mac": meta.get("mac", ""),
                "vendor": meta.get("vendor", ""),
                "scripts": meta.get("scripts", {}),
                "services": [],
            }
        hosts[ip]["services"].append(svc)

        sname = svc["service"]
        services_index.setdefault(sname, []).append(f"{ip}:{svc['port']}")

        if svc.get("tls"):
            tls_targets.append(f"{ip}:{svc['port']}")
        if svc.get("is_web"):
            url = svc.get("web_info", {}).get("url")
            if not url:
                scheme = "https" if svc.get("tls") else "http"
                url = f"{scheme}://{svc.get('hostname') or ip}:{svc['port']}"
            web_targets.append(url)

    parsed_data = {
        "scan_dir": nmap_dir or paths["comparison_dir"],
        "parsed_at": datetime.now(timezone.utc).isoformat(),
        "host_count": len(hosts),
        "service_count": len(services),
        "tls_count": len(tls_targets),
        "web_count": len(web_targets),
        "hosts": hosts,
        "services": services,
        "services_index": services_index,
        "web_targets": sorted(set(web_targets)),
        "tls_targets": sorted(set(tls_targets)),
    }

    _write_parser_outputs(paths, parsed_data, config=config, output=output, tools_file=tools_file)

    state = load_state(workspace_dir)
    state["parsed_at"] = parsed_data["parsed_at"]
    save_state(workspace_dir, state)

    _print_summary(parsed_data)

    if run_tools:
        run_enum(
            workspace_dir=workspace_dir,
            config=config or DEFAULT_CONFIG,
            jump_host=jump_host,
            proxy=proxy,
            tools_file=tools_file,
        )

    return parsed_data
