# Zega Guard — Enterprise SOC & AI Attack-Path Platform

**Zega Guard** is a lightweight, isolated, production-ready Security Operations Center (SOC), Zero-Trust Single-IP Access Controller, and AI Attack-Path Analyzer built for Linux VPS servers and local security operations.

## Key Capabilities
- **Real Production Log Triage:** Incremental 5s seek-offset tailing of SSH (`/var/log/auth.log`) and Nginx/Apache logs plus `.log`, `.csv`, and `.json` uploads.
- **Formal AI Problem Formulation & 4 Search Algorithms:** Editable CVSS-weighted network topology with **BFS**, **DFS**, **UCS**, and **A\*** (provably admissible heuristic) + **Optimal Single-Cut Containment Recommender**.
- **Zero-Trust Single-IP Lockdown:** FastAPI allowlist middleware + isolated `ZEGA_GUARD_LOCK` Linux firewall chain with **60-second Dead-Man's Switch** auto-rollback.
- **Silent Outbound Telegram Recovery:** Configured from the Web Dashboard with PBKDF2-hashed credentials; non-admin `chat_id`s are **silently ignored**.
- **Stealth Carbon UI:** Build-free Vanilla HTML/CSS/JS SPA (zero `npm`, zero external CDNs, `< 45 MB` idle RAM).

## Quick Start (Linux VPS — One Command)
```bash
git clone https://github.com/M-Owais-Arshad/Zega-Guard.git && cd Zega-Guard && sudo bash install.sh
```
The installer verifies OS/Python/RAM/ports, installs missing dependencies (`python3-venv`, `iptables`, `rsyslog`), configures `systemd` resource limits (`MemoryMax=128M`, `CPUQuota=15%`), bootstraps the initial admin, verifies health, and binds to **`127.0.0.1:2098`** by default.
- For **HTTPS production access**, copy [deploy/Caddyfile.example](deploy/Caddyfile.example) to Caddy/Nginx and set `ZEGA_GUARD_TRUSTED_PROXIES=127.0.0.1`.
- For **direct HTTP public IP access** (demo/staging), pass `ZEGA_HOST=0.0.0.0`:
  ```bash
  sudo ZEGA_HOST=0.0.0.0 bash install.sh
  ```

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
