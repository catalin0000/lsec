# Project Guidelines for `lsec`

These rules apply to all development work on `lsec`.

## 1. Purpose & Scope
- `lsec` is an automated security assessment tool for **external and internal infrastructure** engagements.
- **No deep web application testing:** Do not build authenticated web app flows, CMS exploitation modules, or heavy web directory fuzzing.
- **Unauthenticated web checks are required:** Always support detecting HTTP/HTTPS on all open TCP ports, grabbing status codes, titles, server banners, security headers, tech fingerprinting, unauthenticated `nuclei`/`nikto`, TLS/certificate checks, and optional screenshots.

## 2. Keep Python Code Simple
- Prefer small, flat, readable functions and plain data structures (`dict`, `list`, simple dataclasses) over deep class hierarchies or unnecessary abstractions.
- Keep modules focused, short, and easy to modify.
- Prefer the Python standard library first. Additional third-party packages (e.g., `pyyaml`, `rich`, `pytest`) are allowed when they make the code noticeably simpler and cleaner—always record them in `requirements.txt`.

## 3. Testing (Mandatory)
- Always write automated unit/integration tests using `pytest` under `tests/` for every new feature, module, or bug fix.
- Never run live network scans in automated tests—mock sockets, `subprocess`, SSH/SCP/rsync, and external CLI tools, and use Nmap XML fixtures.
- Always run `pytest` and ensure 100% of tests pass before committing.

## 4. Documentation & README (Mandatory)
- Keep code self-explanatory with concise docstrings for public functions and CLI commands.
- **Always update `README.md`** whenever CLI commands, flags, setup steps, dependencies, or features change.
- Update checkboxes in `PLAN.md` as roadmap items are completed.

## 5. Git Workflow (Mandatory)
- Make clean, atomic commits with clear, descriptive messages.
- Verify tests pass and documentation (`README.md`, `PLAN.md`) is up to date before committing.
- Always commit and push completed work to `origin/main` (unless the user explicitly asks not to).

## 6. Reliability & Safety
- Handle missing external CLI tools and malformed inputs gracefully.
- Never hardcode engagement-specific domains, wordlists, or paths without config or CLI overrides.
