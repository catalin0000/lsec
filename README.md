# lsec

Modular CLI tool for automating **external and internal infrastructure** security assessments: scanning, service classification, concurrent TLS/HTTP probing, and plugin-based enumeration (including unauthenticated web checks).

## Installation

```bash
pip install -r requirements.txt
```

Check which external CLI tools are available on your system:

```bash
./lsec.py doctor
```

## Configuration

Copy [config.example.yaml](config.example.yaml) to `lsec.yaml`, `config.yaml`, or `~/.config/lsec/config.yaml` (or pass `-c <file>`):

```bash
cp config.example.yaml lsec.yaml
```

All engagement outputs are isolated inside a workspace directory (`-w <dir>`, default `workspace/`), with resumable state tracked in `<workspace>/state.json`.

## Usage

### 1. Check installed tools (`doctor`)
```bash
./lsec.py doctor
```

### 2. Scan targets (`scan`)
Supports IPs, CIDRs, hostnames, and URLs, with scan profiles (`quick`, `standard`, `full`, `stealth`, `udp-top`), exclusions, two-stage fast port discovery (`naabu`/`masscan`/`nmap` -> targeted `-sV -sC`), and remote SSH jump-host execution:

```bash
# Standard local scan
./lsec.py scan -f targets.txt -w eng1 --profile standard --parallel 4

# Fast two-stage TCP scan with exclusions
./lsec.py scan -f targets.txt -w eng1 --two-stage --tcp-only --exclude 10.0.0.1

# Remote scan via SSH jump host
./lsec.py scan -f targets.txt -w eng1 --jump-host jumpbox --profile full

# Dry run (generate commands without executing)
./lsec.py scan -f targets.txt -w eng1 --dry-run
```

### 3. Check scan status & retrieve remote results (`status`, `retrieve`)
```bash
./lsec.py status -w eng1
./lsec.py retrieve -w eng1
```

### 4. Parse Nmap XML & active TLS/HTTP probing (`parse`)
Ingests all Nmap XML files (including NSE `<script>` outputs, CPEs, OS, MAC/vendor, deduplication across files) and runs concurrent TCP-only TLS and unauthenticated HTTP/HTTPS probes:

```bash
./lsec.py parse -w eng1
./lsec.py parse -w eng1 --proxy socks5://127.0.0.1:1080
./lsec.py parse -w eng1 --jump-host jumpbox
./lsec.py parse -w eng1 --no-probe
```

### 5. Automated enumeration (`enum`)
Runs matching enumeration plugins (unauth web checks, TLS/SSH, Windows/AD/SMB, infra/network/DB) concurrently with automatic resume via `state.json`:

```bash
# Run all matching available plugins
./lsec.py enum -w eng1 --workers 4

# Filter plugins or export .cmds / main.sh
./lsec.py enum -w eng1 --only nuclei,testssl,ssh-audit,nxc-smb
./lsec.py enum -w eng1 --skip nikto --export-cmds --dry-run

# Run through a SOCKS5 proxy (proxychains) or SSH jump host
./lsec.py enum -w eng1 --proxy socks5://127.0.0.1:1080
./lsec.py enum -w eng1 --jump-host jumpbox
```

### 6. One-command pipeline (`auto`)
Chains `scan` -> (`retrieve` if remote) -> `parse` -> `enum` end-to-end with safe Ctrl+C resume:

```bash
./lsec.py auto -f targets.txt -w eng1 --profile standard --two-stage
```

## Testing

Run the offline unit and integration test suite:

```bash
pytest -v
```

## Roadmap & Guidelines

- [PLAN.md](PLAN.md) — Completed roadmap and deferred items.
- [AGENTS.md](AGENTS.md) — Coding standards, testing requirements, and git workflow.
