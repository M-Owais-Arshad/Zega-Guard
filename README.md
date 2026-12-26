<div align="center">

<img src="frontend/assets/img/zega-guard.svg" alt="Zega Guard Logo" width="76" height="76">

# Zega Guard

**Enterprise Linux SOC, Real-Time Log Triage, Zero-Trust Single-IP Firewall & AI Attack-Path Platform**

<br>

[![CI](https://img.shields.io/github/actions/workflow/status/M-Owais-Arshad/Zega-Guard/ci.yml?branch=main&style=flat&label=CI&labelColor=191a1c&color=34c47c)](https://github.com/M-Owais-Arshad/Zega-Guard/actions/workflows/ci.yml)&nbsp;
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3a6ce8?style=flat&labelColor=191a1c)&nbsp;
![License: MIT](https://img.shields.io/badge/License-MIT-34c47c?style=flat&labelColor=191a1c)&nbsp;
![Idle RAM](https://img.shields.io/badge/Idle_RAM-%3C_45_MB-3a6ce8?style=flat&labelColor=191a1c)&nbsp;
![Zero npm](https://img.shields.io/badge/Frontend-Zero_npm_%2F_CDN-3a6ce8?style=flat&labelColor=191a1c)

<br>

[Preview](#dashboard-preview) &nbsp;&bull;&nbsp;
[Capabilities](#key-capabilities) &nbsp;&bull;&nbsp;
[Quick Start](#quick-start-linux-vps--one-command) &nbsp;&bull;&nbsp;
[Security](SECURITY.md) &nbsp;&bull;&nbsp;
[API Spec](docs/API_SPEC.md) &nbsp;&bull;&nbsp;
[Verification](#verification)

</div>

---

## Dashboard Preview

| Security Overview | Zero-Trust & Telegram Recovery |
| :---: | :---: |
| ![Zega Guard Security Overview](docs/screenshots/overview.png) | ![Zega Guard Zero-Trust & Telegram Recovery](docs/screenshots/zero-trust.png) |

---

## Key Capabilities

- **Real Production Log Triage:** Incremental 5s inode-tracked tailing of SSH (`/var/log/auth.log`), UFW, Fail2Ban, `sudo`, and Nginx/Apache logs, plus `.log`/`.csv`/`.json` uploads, a safe server path/folder scanner, and exact log-file filtering.
- **CVSS-Weighted Attack-Path & Containment Engine:** Editable CVSS-weighted network topology with **BFS**, **DFS**, **UCS**, and **A\*** (provably admissible heuristic) + **Optimal Single-Cut Containment Recommender**.
- **Zero-Trust Single-IP Lockdown:** FastAPI allowlist middleware + isolated `ZEGA_GUARD_LOCK` Linux firewall chain supporting both **per-service TCP port isolation** and **full server lockdown (`all` ports)** with **60-second Dead-Man's Switch** auto-rollback.
- **Interactive Inline-Button Telegram Recovery:** Configured from the Web Dashboard with PBKDF2-hashed credentials and encrypted `0600` token storage; non-admin `chat_id`s are **silently ignored**.
- **Stealth Carbon UI:** Build-free Vanilla HTML/CSS/JS SPA (zero `npm`, zero external CDNs, strict CSP, `< 45 MB` idle RAM).

---

## Quick Start (Linux VPS — One Command)

```bash
git clone https://github.com/M-Owais-Arshad/Zega-Guard.git && cd Zega-Guard && sudo bash install.sh
```

Direct VPS Installer binds to **`0.0.0.0:2098`** (`ZEGA_OPEN_UFW=1`, `ZEGA_ENFORCE=1`) for immediate onboarding so you can log in and activate Zero-Trust Single-IP Lockdown within 60 seconds.

- For **TLS reverse-proxy deployments** (Caddy/Nginx), install bound to loopback and copy [deploy/Caddyfile.example](deploy/Caddyfile.example):
  ```bash
  sudo ZEGA_HOST=127.0.0.1 ZEGA_OPEN_UFW=0 bash install.sh
  ```
  Then set `ZEGA_GUARD_TRUSTED_PROXIES=127.0.0.1` in `/etc/zega-guard/zega-guard.env`.

---

## Quick Start (Local)

```bash
python -m venv .venv
# Activate .venv, then:
python -m pip install -r requirements.txt
python run.py --bootstrap-admin admin
python run.py
```

Open `http://127.0.0.1:2098/`.

---

## Documentation

- [Security Architecture & Policy](SECURITY.md)
- [VPS Deployment Guide](docs/DEPLOYMENT.md)
- [REST API Specification](docs/API_SPEC.md)
- [Data Model (`backend/schema.sql`)](docs/DATA_MODEL.md)
- [Verification Log](docs/VERIFICATION.md)

---

## Verification

```bash
python -m unittest discover -s tests -v
```
