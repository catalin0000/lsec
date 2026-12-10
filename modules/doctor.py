"""Pre-flight external CLI tool availability checker."""

import shutil
from rich.console import Console
from rich.table import Table

TOOL_CATEGORIES = {
    "Core": [
        {"label": "nmap", "binaries": ["nmap"], "required": True},
        {"label": "parallel", "binaries": ["parallel"], "required": False},
        {"label": "tmux", "binaries": ["tmux"], "required": False},
        {"label": "ssh", "binaries": ["ssh"], "required": False},
        {"label": "rsync", "binaries": ["rsync"], "required": False},
    ],
    "Discovery": [
        {"label": "masscan", "binaries": ["masscan"], "required": False},
        {"label": "naabu", "binaries": ["naabu"], "required": False},
    ],
    "Unauth Web": [
        {"label": "httpx", "binaries": ["httpx"], "required": False},
        {"label": "whatweb", "binaries": ["whatweb"], "required": False},
        {"label": "nuclei", "binaries": ["nuclei"], "required": False},
        {"label": "nikto", "binaries": ["nikto"], "required": False},
        {"label": "gowitness", "binaries": ["gowitness"], "required": False},
        {"label": "aquatone", "binaries": ["aquatone"], "required": False},
    ],
    "TLS & SSH": [
        {"label": "testssl", "binaries": ["testssl.sh", "testssl"], "required": False},
        {"label": "sslscan", "binaries": ["sslscan"], "required": False},
        {"label": "ssh-audit", "binaries": ["ssh-audit"], "required": False},
        {"label": "openssl", "binaries": ["openssl"], "required": False},
    ],
    "Windows & AD": [
        {"label": "nxc", "binaries": ["nxc", "netexec"], "required": False},
        {"label": "enum4linux", "binaries": ["enum4linux-ng", "enum4linux"], "required": False},
        {"label": "smbclient", "binaries": ["smbclient"], "required": False},
        {"label": "rpcclient", "binaries": ["rpcclient"], "required": False},
        {"label": "ldapsearch", "binaries": ["ldapsearch"], "required": False},
        {"label": "kerbrute", "binaries": ["kerbrute"], "required": False},
    ],
    "Infra & DB": [
        {"label": "showmount", "binaries": ["showmount"], "required": False},
        {"label": "onesixtyone", "binaries": ["onesixtyone"], "required": False},
        {"label": "snmpwalk", "binaries": ["snmpwalk"], "required": False},
        {"label": "snmp-check", "binaries": ["snmp-check"], "required": False},
        {"label": "smtp-user-enum", "binaries": ["smtp-user-enum"], "required": False},
        {"label": "dig", "binaries": ["dig"], "required": False},
        {"label": "redis-cli", "binaries": ["redis-cli"], "required": False},
        {"label": "mysql", "binaries": ["mysql"], "required": False},
        {"label": "psql", "binaries": ["psql"], "required": False},
        {"label": "ike-scan", "binaries": ["ike-scan"], "required": False},
        {"label": "proxychains", "binaries": ["proxychains4", "proxychains"], "required": False},
    ],
}


def resolve_tool(binaries):
    """Return the path of the first installed binary from a name or list of names."""
    if isinstance(binaries, str):
        binaries = [binaries]
    for name in binaries:
        path = shutil.which(name)
        if path:
            return path
    return None


def check_tools():
    """Check availability of all categorized external tools."""
    results = {}
    for category, items in TOOL_CATEGORIES.items():
        results[category] = []
        for item in items:
            path = resolve_tool(item["binaries"])
            results[category].append({
                "label": item["label"],
                "binaries": item["binaries"],
                "required": item["required"],
                "installed": path is not None,
                "path": path or "",
            })
    return results


def run_doctor():
    """Print a table of installed/missing tools. Returns True if all required tools exist."""
    results = check_tools()
    console = Console()
    table = Table(title="lsec Tool Doctor")
    table.add_column("Category", style="cyan")
    table.add_column("Tool", style="bold")
    table.add_column("Status")
    table.add_column("Path", style="dim")

    all_required_ok = True
    installed_count = 0
    total_count = 0

    for category, items in results.items():
        for item in items:
            total_count += 1
            if item["installed"]:
                installed_count += 1
                status = "[green]OK[/green]"
            elif item["required"]:
                all_required_ok = False
                status = "[bold red]MISSING (required)[/bold red]"
            else:
                status = "[yellow]missing[/yellow]"
            table.add_row(category, item["label"], status, item["path"])

    console.print(table)
    console.print(f"\nInstalled: {installed_count}/{total_count} tools")
    if not all_required_ok:
        console.print("[bold red]One or more required tools are missing![/bold red]")
    return all_required_ok
