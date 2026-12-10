# lsec

Modular CLI tool for automating external and internal infrastructure security assessments (scanning, service classification, and follow-up enumeration, including unauthenticated web checks).

> **Status:** Active development — see [PLAN.md](PLAN.md) for the roadmap and [AGENTS.md](AGENTS.md) for project guidelines.

## Requirements

- Python 3
- `nmap`
- `parallel` (GNU Parallel) and `tmux` (optional, falls back to `nohup` / sequential execution)
- `ssh` / `scp` (for `--jump-host` remote scanning)
- Optional enumeration tools (`nuclei`, `whatweb`, `nikto`, `testssl.sh`, `sslscan`, `ssh-audit`, `enum4linux`, `smbclient`, `ldapsearch`, `showmount`, `snmp-check`, `smtp-user-enum`, `redis-cli`, `mysql`, `psql`, `kerbrute`, `ike-scan`, etc.)

## Current Usage

### 1. Scan targets (`scan`)
Run TCP and UDP Nmap scans locally or via an SSH jump host:

```bash
# Local scan
./lsec.py scan -f targets.txt --parallel 4

# Dry run (generate commands without executing)
./lsec.py scan -f targets.txt --dry-run

# Remote scan via SSH jump host (uses ~/.ssh/config host entry)
./lsec.py scan -f targets.txt --jump-host jumpbox --parallel 4
```

### 2. Retrieve remote results (`retrieve`)
Pull Nmap output back from a jump host:

```bash
./lsec.py retrieve --jump-host jumpbox -o scan
```

### 3. Parse Nmap XML (`parse`)
Parse Nmap XML files into structured data and probe open ports:

```bash
./lsec.py parse -d scan -o parsed.json --probe
```

*(Note: `parse` is currently being unified and refactored as part of Phase 1 in [PLAN.md](PLAN.md).)*

## Roadmap & Guidelines

- [PLAN.md](PLAN.md) — Phased improvement plan and bug-fix checklist.
- [AGENTS.md](AGENTS.md) — Coding standards, testing requirements, and git workflow.
