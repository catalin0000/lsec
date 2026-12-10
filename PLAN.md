# `lsec` Improvement Plan

## Scope & Design Principles
- **Target use case:** External and internal infrastructure security assessments.
- **Web scope:** Unauthenticated web checks only (HTTP/HTTPS detection on all open TCP ports, headers, titles, tech fingerprinting, unauth `nuclei`/`nikto`, TLS/cert checks, optional screenshots). No deep web application testing.
- **Code style:** Simple, readable, modular Python (see [AGENTS.md](AGENTS.md)).
- **Dependencies:** Standard library first; lightweight third-party Python packages (`pyyaml`, `rich`, `pytest`, etc.) are allowed when helpful and tracked in `requirements.txt`.
- **Testing:** Every phase includes `pytest` unit/integration tests with mocked network/subprocess calls and Nmap XML fixtures.

---

## Known Bugs & Cleanup (From Initial Inspection)
- [ ] Fix broken `parse` import in `lsec.py` (`modules.me_parser` currently discards parsed results instead of writing outputs).
- [ ] Consolidate `modules/parser.py` and `modules/me_parser.py`, and remove unused prototype files (`modules/http_ssl.py`, `modules/http_ssl2.py`, `modules/me_*.py`).
- [ ] Fix `ssh_exec` return-value checks in `modules/scan.py` (currently checks stdout truthiness instead of `returncode == 0`).
- [ ] Fix hardcoded 30s `scp` timeout in `modules/ssh.py` and hardcoded `/tmp/lsec-scan` remote path / `lsec-scan` tmux session name.
- [ ] Fix `modules/me_parser.py` typo (`"methode"` instead of `"method"`), stop probing UDP ports as TCP, and honor `--probe` / `--jump-host`.
- [ ] Add Nmap NSE `<script>` parsing, deduplication across multiple XML files, and remove hardcoded wordlists/domains (`example.com`) from tool commands.

---

## Phase 1 — Clean Foundation, Bug Fixes & Workspaces
- [ ] Fix all known bugs listed above and unify the parser/prober modules.
- [ ] Establish a clean, simple module layout (`lsec.py`, `modules/`, `tests/`, `requirements.txt`).
- [ ] Add engagement workspace support (`-w <dir>`) with `state.json` for resumability and clean file layout (no clutter in the repo root).
- [ ] Fix SSH/remote layer: proper exit-code checks, configurable transfer timeout (or `rsync`), unique remote workspace directories, and unique tmux session names.
- [ ] Add `config.yaml` support (wordlists, timeouts, threads, jump host, tool options) and `lsec doctor` to check installed external CLI tools.
- [ ] Set up `pytest` test suite with Nmap XML fixtures covering parsing, probing, command generation, and SSH wrappers.

## Phase 2 — Smarter Discovery & Scanning (`lsec scan`, `lsec status`, `lsec retrieve`)
- [ ] Add two-stage scanning option: fast port discovery (`masscan` / `naabu` / fast `nmap`) followed by targeted `-sV -sC` on discovered open ports.
- [ ] Add scan profiles (`quick`, `standard`, `full`, `stealth`, `udp-top`) plus `--tcp-only`, `--udp-only`, `--exclude`, and optional `sudo` handling for SYN/UDP scans.
- [ ] Add target normalization (IPs, CIDRs, hostnames), DNS resolution, and IP-to-hostname tracking (for TLS SNI and HTTP `Host` headers).
- [ ] Add `lsec status` to inspect running local/remote scans and improve `lsec retrieve` using workspace manifests.

## Phase 3 — Deep Service Classification & Active Probing (`lsec parse`)
- [ ] Full Nmap XML ingestion: NSE `<script>` outputs, CPEs, OS, hostnames, and deduplication across multiple XML files.
- [ ] Fast concurrent active probing (TCP ports only):
  - [ ] TLS probe (version, cipher, cert CN/SANs, expiry, self-signed status) working locally, over SSH jump host, or via SOCKS proxy.
  - [ ] Unauthenticated HTTP/HTTPS detection on every open TCP port (catching web interfaces on non-standard ports): status code, title, redirects, `Server`/`X-Powered-By`, and basic security headers natively in Python.
- [ ] Clean structured `parsed.json` output and readable terminal summary.

## Phase 4 — Plugin-Based Automated Enumeration (`lsec enum`)
- [ ] Replace static `TOOL_CMDS` with a simple plugin/runner system (while still supporting `--dry-run` / exporting `.cmds` if desired).
- [ ] Support service/tag matching (`is_tls`, `is_web`, service name, port), pre-flight tool checks, per-tool timeouts, concurrency, `--only` / `--skip` filters, and resume (skip already-completed tasks).
- [ ] Support execution locally, over `--jump-host`, or via `--proxy` (`proxychains`).
- [ ] Infrastructure and unauthenticated web check coverage:
  - [ ] **Unauth Web Checks:** `httpx`/`whatweb`, unauth `nuclei` (misconfig/exposed-panels/default-logins/CVEs), `nikto`, native security headers + common exposed files (`robots.txt`, `sitemap.xml`, `/.git`), optional screenshots (`gowitness`/`aquatone`).
  - [ ] **TLS/Crypto:** `testssl.sh` / `sslscan` on all TLS-enabled ports.
  - [ ] **SSH:** `ssh-audit`.
  - [ ] **Windows / AD / SMB:** `nxc` (NetExec) for SMB signing, null sessions, shares, LDAP, WinRM, MSSQL, RDP; `enum4linux-ng`; `rpcclient`; Kerberos/DNS checks using discovered AD domain.
  - [ ] **Infra / Network / DB / Misc:** FTP anon, NFS `showmount`, SNMP (`onesixtyone`/`snmpwalk`/`snmp-check`), SMTP (`VRFY`/open-relay), DNS (`dig` AXFR/version), Redis/MongoDB/Elasticsearch/Docker/Kubelet unauth checks, MySQL/PostgreSQL/MSSQL/Oracle unauth/default checks, `ike-scan`.

## Phase 5 — One-Command Pipeline (`lsec auto`)
- [ ] Implement `lsec auto -f targets.txt -w <workspace> --profile standard` to chain `scan` -> (`retrieve`) -> `parse` -> `enum` end-to-end.
- [ ] Add live progress output (`rich`), safe Ctrl+C handling, and seamless resume.

---

> **Out of Scope (Deferred):** Automated triage, findings parsing, and report generation are intentionally deferred for now.
