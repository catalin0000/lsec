#!/usr/bin/env python3
"""lsec — Automated external & internal infrastructure security assessment CLI."""

import argparse
import sys

from modules.auto import run_auto
from modules.config import load_config
from modules.doctor import run_doctor
from modules.enum import run_enum
from modules.parser import parse_nmap
from modules.scan import SCAN_PROFILES, check_status, retrieve_scan, run_scan


def _split_csv(value):
    if not value:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def cmd_doctor(args, cfg):
    ok = run_doctor()
    sys.exit(0 if ok else 1)


def cmd_scan(args, cfg):
    run_scan(
        targets_file=args.file,
        workspace_dir=args.workspace or cfg["workspace"],
        profile=args.profile,
        tcp_only=args.tcp_only,
        udp_only=args.udp_only,
        exclude=args.exclude,
        exclude_file=args.exclude_file,
        use_sudo=args.sudo,
        jump_host=args.jump_host or cfg.get("jump_host"),
        parallelism=args.parallel or cfg["parallel"],
        dry_run=args.dry_run,
        wait=args.wait,
        remote_base=cfg["remote_base"],
        transfer_timeout=cfg["transfer_timeout"],
    )


def cmd_status(args, cfg):
    check_status(workspace_dir=args.workspace or cfg["workspace"])


def cmd_retrieve(args, cfg):
    ok = retrieve_scan(
        workspace_dir=args.workspace or cfg["workspace"],
        jump_host=args.jump_host or cfg.get("jump_host"),
        timeout=cfg["transfer_timeout"],
    )
    if not ok:
        sys.exit(1)


def cmd_parse(args, cfg):
    parse_nmap(
        workspace_dir=args.workspace or cfg["workspace"],
        scan_dir=args.dir,
        output=args.output,
        probe=not args.no_probe,
        jump_host=args.jump_host or cfg.get("jump_host"),
        proxy=args.proxy or cfg.get("proxy"),
        timeout=cfg["probe_timeout"],
        workers=args.workers or cfg["probe_workers"],
        config=cfg,
        run_tools=args.run_tools,
        tools_file=args.tools_file or cfg.get("tools_file"),
    )


def cmd_enum(args, cfg):
    run_enum(
        workspace_dir=args.workspace or cfg["workspace"],
        config=cfg,
        only=_split_csv(args.only),
        skip=_split_csv(args.skip),
        domain=args.domain or cfg.get("domain") or None,
        jump_host=args.jump_host or cfg.get("jump_host"),
        proxy=args.proxy or cfg.get("proxy"),
        workers=args.workers or cfg["enum_workers"],
        force=args.force,
        dry_run=args.dry_run,
        export_cmds=args.export_cmds,
        tools_file=args.tools_file or cfg.get("tools_file"),
    )


def cmd_auto(args, cfg):
    run_auto(
        targets_file=args.file,
        workspace_dir=args.workspace or cfg["workspace"],
        config=cfg,
        profile=args.profile,
        tcp_only=args.tcp_only,
        udp_only=args.udp_only,
        exclude=args.exclude,
        exclude_file=args.exclude_file,
        use_sudo=args.sudo,
        jump_host=args.jump_host or cfg.get("jump_host"),
        proxy=args.proxy or cfg.get("proxy"),
        parallel=args.parallel or cfg["parallel"],
        probe=not args.no_probe,
        probe_workers=cfg["probe_workers"],
        enum_workers=args.workers or cfg["enum_workers"],
        only=_split_csv(args.only),
        skip=_split_csv(args.skip),
        domain=args.domain or cfg.get("domain") or None,
        dry_run=args.dry_run,
        tools_file=args.tools_file or cfg.get("tools_file"),
    )


def build_parser():
    """Build the top-level argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog="lsec",
        description="Automated external and internal infrastructure security assessment tool",
    )
    parser.add_argument("-c", "--config", help="Path to YAML config file")
    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    doc_p = sub.add_parser("doctor", help="Check installed external CLI tools")
    doc_p.set_defaults(func=cmd_doctor)

    # scan
    scan_p = sub.add_parser("scan", help="Run Nmap scans against targets")
    scan_p.add_argument("-f", "--file", required=True, help="Targets file (IP, CIDR, hostname, URL)")
    scan_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    scan_p.add_argument("--profile", choices=list(SCAN_PROFILES), default="standard", help="Scan profile")
    scan_p.add_argument("--tcp-only", action="store_true", help="Run TCP scans only")
    scan_p.add_argument("--udp-only", action="store_true", help="Run UDP scans only")
    scan_p.add_argument("--exclude", help="Comma-separated IPs/CIDRs/hosts to exclude")
    scan_p.add_argument("--exclude-file", help="File with targets to exclude")
    scan_p.add_argument("--sudo", action="store_true", help="Prefix scan commands with sudo")
    scan_p.add_argument("--jump-host", help="SSH jump host for remote scanning")
    scan_p.add_argument("--parallel", type=int, help="Parallel jobs")
    scan_p.add_argument("--wait", action="store_true", help="Run local scan in foreground until complete")
    scan_p.add_argument("--dry-run", action="store_true", help="Generate commands without executing")
    scan_p.set_defaults(func=cmd_scan)

    # status
    st_p = sub.add_parser("status", help="Check local or remote scan status")
    st_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    st_p.set_defaults(func=cmd_status)

    # retrieve
    ret_p = sub.add_parser("retrieve", help="Retrieve remote scan results from jump host")
    ret_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    ret_p.add_argument("--jump-host", help="SSH jump host (overrides manifest)")
    ret_p.set_defaults(func=cmd_retrieve)

    # parse
    parse_p = sub.add_parser("parse", help="Parse Nmap XML and run active TLS/HTTP probes")
    parse_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    parse_p.add_argument("-d", "--dir", help="Nmap XML input directory (overrides workspace)")
    parse_p.add_argument("-o", "--output", help="Output path for parsed.json")
    parse_p.add_argument("--no-probe", action="store_true", help="Skip active TCP TLS/HTTP probing")
    parse_p.add_argument("--jump-host", help="SSH jump host for remote probing")
    parse_p.add_argument("--proxy", help="SOCKS5 proxy URL (e.g. socks5://127.0.0.1:1080)")
    parse_p.add_argument("--workers", type=int, help="Concurrent probe workers")
    parse_p.add_argument("--run-tools", action="store_true", help="Immediately run planned port-specific tools into parse-scans/")
    parse_p.add_argument("--tools-file", help="Path to YAML tools definition file (default: tools.yaml)")
    parse_p.set_defaults(func=cmd_parse)

    # enum
    enum_p = sub.add_parser("enum", help="Run automated enumeration plugins against parsed services")
    enum_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    enum_p.add_argument("--only", help="Comma-separated plugin names to run")
    enum_p.add_argument("--skip", help="Comma-separated plugin names to skip")
    enum_p.add_argument("--domain", help="Target AD/DNS domain (overrides auto-detection)")
    enum_p.add_argument("--jump-host", help="SSH jump host for remote execution")
    enum_p.add_argument("--proxy", help="SOCKS5 proxy URL (uses proxychains for CLI tools)")
    enum_p.add_argument("--workers", type=int, help="Concurrent enumeration workers")
    enum_p.add_argument("--force", action="store_true", help="Re-run already-completed tasks")
    enum_p.add_argument("--dry-run", action="store_true", help="Show planned tasks without running")
    enum_p.add_argument("--export-cmds", action="store_true", help="Export .cmds files and main.sh")
    enum_p.add_argument("--tools-file", help="Path to YAML tools definition file (default: tools.yaml)")
    enum_p.set_defaults(func=cmd_enum)

    # auto
    auto_p = sub.add_parser("auto", help="Run full pipeline: scan -> retrieve -> parse -> enum")
    auto_p.add_argument("-f", "--file", required=True, help="Targets file")
    auto_p.add_argument("-w", "--workspace", help="Engagement workspace directory")
    auto_p.add_argument("--profile", choices=list(SCAN_PROFILES), default="standard")
    auto_p.add_argument("--tcp-only", action="store_true")
    auto_p.add_argument("--udp-only", action="store_true")
    auto_p.add_argument("--exclude", help="Comma-separated targets to exclude")
    auto_p.add_argument("--exclude-file", help="File with targets to exclude")
    auto_p.add_argument("--sudo", action="store_true")
    auto_p.add_argument("--jump-host", help="SSH jump host")
    auto_p.add_argument("--proxy", help="SOCKS5 proxy URL")
    auto_p.add_argument("--parallel", type=int, help="Parallel scan jobs")
    auto_p.add_argument("--no-probe", action="store_true", help="Skip active TCP probing")
    auto_p.add_argument("--workers", type=int, help="Concurrent enumeration workers")
    auto_p.add_argument("--only", help="Comma-separated enum plugins to run")
    auto_p.add_argument("--skip", help="Comma-separated enum plugins to skip")
    auto_p.add_argument("--domain", help="Target AD/DNS domain")
    auto_p.add_argument("--dry-run", action="store_true", help="Dry run scan stage only")
    auto_p.add_argument("--tools-file", help="Path to YAML tools definition file (default: tools.yaml)")
    auto_p.set_defaults(func=cmd_auto)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        args.func(args, cfg)
    except (FileNotFoundError, ValueError, RuntimeError) as e:
        print(f"[-] Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
