# Requirements

1. **Real Production Telemetry:** Parse real SSH (`/var/log/auth.log`), Nginx/Apache access logs, CSV, and JSON logs.
2. **Formal AI Concepts:** Problem Formulation, State Space, BFS, DFS, UCS, A\* (admissible heuristic) + Optimal Containment Cut.
3. **Zero-Trust Single-IP Lockdown:** Middleware + optional kernel `iptables`/`ufw` DROP + 60s Dead-Man's Switch.
4. **Dashboard-Configured Telegram Recovery Bot:** Token, Chat ID, Username, and Password set in Web UI; non-admin Chat IDs **silently ignored**.
5. **Stealth Carbon Theme:** Build-free SPA using the dark Stealth Carbon palette (`frontend/assets/css/zega-guard.css`).
6. **Isolated & Idle-Friendly:** `< 45 MB` RAM idle, `< 0.5%` CPU idle, port `2098`, `systemd` cgroup caps.
