# Zega Guard — Enterprise SOC & AI Attack-Path Platform

**Zega Guard** is a lightweight, isolated, production-ready Security Operations Center (SOC), Zero-Trust Single-IP Access Controller, and AI Attack-Path Analyzer built for Linux VPS servers and local security operations.

## Key Capabilities
- **Real Production Log Triage:** Incremental 5s seek-offset tailing of SSH (`/var/log/auth.log`) and Nginx/Apache logs plus `.log`, `.csv`, and `.json` uploads.
- **Formal AI Problem Formulation & 4 Search Algorithms:** Editable CVSS-weighted network topology with **BFS**, **DFS**, **UCS**, and **A\*** (provably admissible heuristic) + **Optimal Single-Cut Containment Recommender**.
- **Zero-Trust Single-IP Lockdown:** FastAPI allowlist middleware + isolated `CYBERGUARD_LOCK` Linux firewall chain with **60-second Dead-Man's Switch** auto-rollback.
- **Silent Outbound Telegram Recovery:** Configured from the Web Dashboard with PBKDF2-hashed credentials; non-admin `chat_id`s are **silently ignored**.
- **ZetaVPN Stealth Carbon UI:** Build-free Vanilla HTML/CSS/JS SPA (zero `npm`, zero external CDNs, `< 45 MB` idle RAM).

## Quick Start (Local)
```bash
python -m venv .venv
# Activate .venv, then:
python -m pip install -r requirements.txt
python run.py --bootstrap-admin admin
python run.py
```
Open `http://127.0.0.1:2098/`.

## Verification
```bash
python -m unittest discover -s tests -v
```
