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
Supports IPs, CIDRs, hostnames, and URLs, with scan profiles (`quick`, `standard`, `full` [default], `stealth`, `udp-top`), exclusions, and remote SSH jump-host execution.

Every scan runs a 4-stage pipeline for **TCP first**, and once all 4 TCP stages finish, runs the same 4-stage pipeline for **UDP** (unless `--tcp-only` or `--udp-only` is set):
1. **Naabu port-only scan** (`scan-outputs/naabu-portsonly/`) — fast port discovery only (`*.tcp.txt`, `*.udp.txt`).
2. **Nmap port-only scan** (`scan-outputs/nmap-portsonly/`) — simple port identification with no scripts or version detection.
3. **Open ports comparison** (`scan-outputs/openports-comparison/`) — compares open ports between `naabu` and `nmap` (`tcp-comparison.{json,txt}`, `udp-comparison.{json,txt}`, `*-open-ports.txt`).
4. **Per-IP full Nmap scan** (`scan-outputs/nmap-full-openportsonly/`) — runs full Nmap scripts/version detection (`-sV -sC`, or `-A` with `--sudo`, and `-sU -sV -sC` for UDP) per IP on discovered open ports only.

```bash
# Standard local 4-stage scan
./lsec.py scan -f targets.txt -w eng1 --profile standard --parallel 4

# TCP-only full port scan with exclusions
./lsec.py scan -f targets.txt -w eng1 --profile full --tcp-only --exclude 10.0.0.1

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

### 4. Parse Nmap XML, TLS/HTTP probing & command planning (`parse`)
Ingests full Nmap XMLs from `scan-outputs/nmap-full-openportsonly/` (merging any comparison-only open ports from `scan-outputs/openports-comparison/` as a safety net), runs concurrent TCP TLS and unauthenticated HTTP/HTTPS probes, and writes structured outputs into `<workspace>/parser-output/`:
- `parser-output/parsed.json` — full parsed services, TLS/web metadata, hosts, and scripts
- `parser-output/tls-ports.json` — identified TLS ports and certificate/cipher metadata
- `parser-output/planned-commands.json` & `planned-commands.txt` — recommended port-specific tool commands (e.g. `testssl`, `sslscan`, `ssh-audit`, `httpx`, `nuclei`, `nikto`, `nxc-*`)

```bash
./lsec.py parse -w eng1
./lsec.py parse -w eng1 --run-tools
./lsec.py parse -w eng1 --proxy socks5://127.0.0.1:1080
./lsec.py parse -w eng1 --jump-host jumpbox
./lsec.py parse -w eng1 --no-probe
```

### 5. Automated port-specific tool execution (`enum`)
Tool definitions and command templates live in [tools.yaml](tools.yaml) so you can add, edit, or disable (`enabled: false`) tools for any service/port without touching Python (or pass `--tools-file <path>`).

Runs matching tools (TLS checks like `testssl`/`sslscan` on TLS ports, `ssh-audit` on SSH ports, unauth web checks, Windows/AD/SMB, infra/network/DB) concurrently with automatic resume via `state.json`. Tool outputs are saved under `<workspace>/parse-scans/<tool-name>/` — in **JSON** where natively supported (`testssl`, `ssh-audit`, `httpx`, `whatweb`, `nikto`, `nuclei`, `enum4linux-ng`) and in each tool's native format (`.txt`) otherwise:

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
./lsec.py auto -f targets.txt -w eng1 --profile standard
```

## Testing

Run the offline unit and integration test suite:

```bash
pytest -v
```

## Roadmap & Guidelines

- [PLAN.md](PLAN.md) — Completed roadmap and deferred items.
- [AGENTS.md](AGENTS.md) — Coding standards, testing requirements, and git workflow.
