"""One-command end-to-end assessment pipeline (scan -> retrieve -> parse -> enum)."""

import time
from rich.console import Console

from modules.enum import run_enum
from modules.parser import parse_nmap
from modules.scan import check_status, retrieve_scan, run_scan


def run_auto(
    targets_file,
    workspace_dir="workspace",
    config=None,
    profile="standard",
    tcp_only=False,
    udp_only=False,
    two_stage=False,
    discovery_tool="auto",
    exclude=None,
    exclude_file=None,
    use_sudo=False,
    jump_host=None,
    proxy=None,
    parallel=4,
    probe=True,
    probe_workers=50,
    enum_workers=4,
    only=None,
    skip=None,
    domain=None,
    dry_run=False,
    poll_interval=15,
):
    """Chain scan -> (wait & retrieve if remote) -> parse -> enum with safe Ctrl+C resume."""
    cfg = config or {}
    console = Console()

    try:
        console.rule("[bold cyan]Stage 1/3: Scanning[/bold cyan]")
        run_scan(
            targets_file=targets_file,
            workspace_dir=workspace_dir,
            profile=profile,
            tcp_only=tcp_only,
            udp_only=udp_only,
            two_stage=two_stage,
            discovery_tool=discovery_tool,
            exclude=exclude,
            exclude_file=exclude_file,
            use_sudo=use_sudo,
            jump_host=jump_host,
            parallelism=parallel,
            dry_run=dry_run,
            wait=not bool(jump_host),
            remote_base=cfg.get("remote_base", "/tmp/lsec"),
            transfer_timeout=cfg.get("transfer_timeout", 300),
        )

        if dry_run:
            console.print("[yellow]Dry run complete — stopping before parse and enum.[/yellow]")
            return {"dry_run": True}

        if jump_host:
            console.print(f"[*] Waiting for remote scan on {jump_host} to finish...")
            while True:
                st = check_status(workspace_dir)
                if not st.get("running"):
                    break
                time.sleep(poll_interval)

            ok = retrieve_scan(
                workspace_dir=workspace_dir,
                jump_host=jump_host,
                timeout=cfg.get("transfer_timeout", 300),
            )
            if not ok:
                raise RuntimeError("Failed to retrieve remote scan results")

        console.rule("[bold cyan]Stage 2/3: Parsing & Probing[/bold cyan]")
        parsed = parse_nmap(
            workspace_dir=workspace_dir,
            probe=probe,
            jump_host=jump_host,
            proxy=proxy,
            timeout=cfg.get("probe_timeout", 3.0),
            workers=probe_workers,
        )

        console.rule("[bold cyan]Stage 3/3: Automated Enumeration[/bold cyan]")
        enum_res = run_enum(
            workspace_dir=workspace_dir,
            config=cfg,
            only=only,
            skip=skip,
            domain=domain,
            jump_host=jump_host,
            proxy=proxy,
            workers=enum_workers,
        )

        console.rule("[bold green]Pipeline Complete[/bold green]")
        return {"parsed": parsed, "enum": enum_res}

    except KeyboardInterrupt:
        console.print("\n[bold yellow]Interrupted! Progress has been saved in state.json.[/bold yellow]")
        console.print(f"Resume with: ./lsec.py enum -w {workspace_dir}")
        return {"interrupted": True}
