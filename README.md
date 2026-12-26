<div align="center">
  <img src="frontend/assets/img/zega-guard.svg" alt="Zega Guard Logo" width="80" height="80" />
  <h1>Zega Guard</h1>
  <p><strong>Lightweight Linux SOC, Real-Time Log Triage, Zero-Trust Single-IP Firewall &amp; Attack-Path Platform</strong></p>

  <p>
    <a href="https://github.com/M-Owais-Arshad/Zega-Guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/M-Owais-Arshad/Zega-Guard/ci.yml?branch=main&style=flat&label=CI&labelColor=191a1c&color=34c47c" alt="CI Status" /></a>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3a6ce8?style=flat&labelColor=191a1c" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/License-MIT-34c47c?style=flat&labelColor=191a1c" alt="MIT License" />
    <img src="https://img.shields.io/badge/Idle_RAM-%3C_45_MB-3a6ce8?style=flat&labelColor=191a1c" alt="Idle RAM under 45 MB" />
    <img src="https://img.shields.io/badge/Frontend-Zero_npm_%2F_CDN-3a6ce8?style=flat&labelColor=191a1c" alt="Zero npm or CDN" />
  </p>

  <p>
    <a href="#dashboard-preview">Preview</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#capabilities">Capabilities</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#recovery">Recovery</a> ·
    <a href="SECURITY.md">Security</a> ·
    <a href="docs/API_SPEC.md">API Spec</a>
  </p>
</div>

---

Zega Guard delivers real-time security monitoring, automated single-IP firewall lockdown, and CVSS-weighted attack-path analysis for Linux servers without the overhead of heavy SIEM stacks. It runs in an isolated virtualenv under strict `systemd` resource limits (`MemoryMax=128M`, `CPUQuota=15%`, `< 45 MB` idle RAM) with a build-free, zero-CDN web console.

## Dashboard Preview

| Security Overview | Zero-Trust &amp; Telegram Recovery |
| :---: | :---: |
| <img src="docs/screenshots/overview.png" alt="Zega Guard Security Overview" width="100%" /> | <img src="docs/screenshots/zero-trust.png" alt="Zega Guard Zero-Trust and Telegram Recovery" width="100%" /> |
| Real-time incident counters, 24h/7d activity timeline, log collection health, and recent operational alerts. | Per-service or full-server single-IP lockdown, 60s Dead-Man's Switch, and silent admin-only Telegram bot setup. |

---

## Architecture

```mermaid
flowchart LR
  Logs["SSH / UFW / Fail2Ban / Web Logs"] --> Tailer["Inode-Tracked Tailer (5s)"]
  Operator["Admin Browser (SPA)"] -->|"HTTP / HTTPS"| App["FastAPI Worker (unprivileged zega-guard)"]
  Tailer --> DB[("SQLite WAL (0600)")]
  App --> DB
  App --> AI["Attack-Path Engine (BFS / DFS / UCS / A*)"]
  App -->|"Unix Socket + SO_PEERCRED"| Helper["Firewall Helper (CAP_NET_ADMIN)"]
  Helper -->|"iptables / ip6tables --noflush"| Chain["ZEGA_GUARD_LOCK Chain"]
  App -.->|"Outbound HTTPS Only"| TG["Telegram Recovery Bot (Admin Only)"]
```

The web worker runs with an empty `CapabilityBoundingSet`, `NoNewPrivileges=true`, `ProtectSystem=strict`, and `UMask=0077`. Only a short-lived socket-activated helper holds `CAP_NET_ADMIN` to mutate the dedicated `ZEGA_GUARD_LOCK` chain without touching existing host firewall policies.

---

## Capabilities

| Module | What It Does |
| :--- | :--- |
| **Live Log Triage** | Incremental 5s inode-tracked tailing of SSH (`/var/log/auth.log`), UFW, Fail2Ban, `sudo`, and Nginx/Apache logs; `.log`/`.csv`/`.json` uploads; safe server path/folder scanner; exact log-file filtering. |
| **Attack-Path &amp; Containment Engine** | Editable CVSS-weighted network topology supporting **BFS**, **DFS**, **UCS**, and **A\*** (provably admissible heuristic) plus an **Optimal Single-Cut Containment Recommender**. |
| **Zero-Trust Single-IP Lockdown** | Application-layer IP allowlist paired with optional kernel-level `ZEGA_GUARD_LOCK` enforcement for **per-service TCP port lists** or **full server lockdown (`all` ports)** while preserving `ESTABLISHED,RELATED` recovery traffic. |
| **Silent Telegram Recovery** | Outbound long-polling bot with **inline buttons** (`Sign in`, `Status`, `Incidents`, `Allow New IP`, `Confirm Lockdown`, `Full Server Lock`, `Unlock`). Non-admin Chat IDs and group messages are silently ignored. |
| **Hardened Auth &amp; Web UI** | PBKDF2-HMAC-SHA256 (`600,000` iterations), SHA-256 hashed sessions, strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, zero `innerHTML` / DOM-XSS sinks, and zero external CDNs. |
| **Audit &amp; Reporting** | Plain-language operator audit logs, saved firewall remediation playbooks (Linux `iptables`/`ufw`, Windows `netsh`, AWS SG), and downloadable JSON/HTML reports. |

---

## Quick Start

### Linux VPS (One Command)

```bash
git clone https://github.com/M-Owais-Arshad/Zega-Guard.git && cd Zega-Guard && sudo bash install.sh
```

The direct VPS installer binds to **`0.0.0.0:2098`** (`ZEGA_OPEN_UFW=1`, `ZEGA_ENFORCE=1`) for immediate onboarding so you can sign in and activate Zero-Trust Single-IP Lockdown within 60 seconds. It installs dependencies, configures isolated `systemd` units, bootstraps the initial admin (printing the generated password once), and runs a health check.

### Production Behind TLS Reverse Proxy (Recommended)

```bash
sudo ZEGA_HOST=127.0.0.1 ZEGA_OPEN_UFW=0 bash install.sh
```

Copy [deploy/Caddyfile.example](deploy/Caddyfile.example) to Caddy (or configure Nginx) and add the proxy peer address to `ZEGA_GUARD_TRUSTED_PROXIES=127.0.0.1` in `/etc/zega-guard/zega-guard.env`, then restart `zega-guard.service`.

### Local Development

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python run.py --bootstrap-admin admin
python run.py
```

Open `http://127.0.0.1:2098/`.

---

## Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ZEGA_HOST` | `0.0.0.0` (VPS) / `127.0.0.1` (`run.py`) | Bind interface for the FastAPI portal. |
| `ZEGA_PORT` | `2098` | Dedicated TCP port for the web console. |
| `ZEGA_OPEN_UFW` | `1` (VPS) | Automatically allow `ZEGA_PORT/tcp` when UFW is active (`0` to skip). |
| `ZEGA_ENFORCE` | `1` (VPS) | Enables kernel firewall helper (`ZEGA_GUARD_ENFORCE`) on Linux. |
| `ZEGA_GUARD_TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy IPs/CIDRs trusted for `X-Forwarded-For` parsing. |
| `ZEGA_GUARD_LOG_PATHS` | Auto-discovered | Colon-separated log files monitored on Linux (`/var/log/auth.log`, etc.). |
| `ZEGA_GUARD_ALLOWED_LOG_DIRS` | *(empty)* | Optional allowlist restricting parent directories for the in-app log scanner. |

See [.env.example](.env.example) and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for full deployment guidance.

---

## Recovery

Zega Guard includes **3 independent anti-lockout mechanisms** so you never lose access to your server:

1. **60-Second Dead-Man's Switch:** Every lockdown change starts a 60-second confirmation window. If not confirmed from an allowed IP (or via Telegram `/confirm`), the previous policy restores automatically. Authenticated manual rollback also works during the pending window.
2. **Silent Admin-Only Telegram Bot:** Send `/start` (or click **Test connection** in the dashboard) to open the inline-button recovery menu to unlock, confirm lockdown, whitelist a new IP, or inspect recent incidents.
3. **Local Provider-Console CLI:** Run directly on the server when out-of-band:
   ```bash
   sudo -u zega-guard zega-cli status
   sudo -u zega-guard zega-cli allow <NEW_IP>
   sudo -u zega-guard zega-cli unlock
   ```

---

## Repository Structure

```text
Zega-Guard/
├── .github/workflows/ci.yml   # Automated Python/Bash syntax checks & unittest CI
├── backend/                   # FastAPI app, SQLite schema, parsers, AI search, firewall
│   └── schema.sql             # SQLite WAL database schema (10 tables)
├── bin/zega-cli               # Local emergency recovery CLI
├── deploy/                    # VPS installer, systemd units, Caddyfile template
├── docs/                      # API spec, data model, deployment guide, screenshots
├── frontend/                  # Build-free Stealth Carbon HTML/CSS/JS SPA
├── sample_logs/               # RFC 5737 demo/training log fixtures
├── tests/                     # Unit, API, firewall, recovery, and browser tests
├── requirements.txt           # Minimal pinned runtime dependencies
├── run.py                     # Application entry point & admin bootstrap
├── SECURITY.md                # Security architecture & vulnerability disclosure
└── LICENSE                    # MIT License
```

---

## Verification

```bash
python -m unittest discover -s tests -v
```

Syntax and test checks run automatically on every push and pull request via [GitHub Actions CI](.github/workflows/ci.yml). Detailed verification notes are tracked in [docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Documentation

- [Security Policy &amp; Architecture](SECURITY.md)
- [VPS Deployment Guide](docs/DEPLOYMENT.md)
- [REST API Specification](docs/API_SPEC.md)
- [Data Model](docs/DATA_MODEL.md)
- [Threat Model &amp; Verification](docs/VERIFICATION.md)

---

## License

Released under the [MIT License](LICENSE).
