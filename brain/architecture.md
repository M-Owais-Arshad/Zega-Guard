# System Architecture

```text
   [Browser / Admin on Whitelisted VPN IP]
                     │  HTTPS / HTTP (:2098)
                     ▼
   ┌────────────────────────────────────────────────────────┐
   │  CyberGuard FastAPI Process (.venv, <45MB RSS idle)    │
   │  ├── Zero-Trust Middleware (Single-IP + 60s Rollback)  │
   │  ├── REST API + Build-Free ZetaVPN-Theme SPA           │
   │  ├── AI Search Engine (Problem Formulation, BFS/DFS/   │
   │  │                     UCS/A*, Optimal Cut)            │
   │  ├── Real Log Parser (/var/log/auth.log, nginx, CSV)   │
   │  └── Background Daemons (5s Seek Tailer + TG LongPoll) │
   └───────────┬───────────────────────────────┬────────────┘
               │                               │
               ▼                               ▼
     [SQLite WAL DB]             [Kernel Firewall: CYBERGUARD_LOCK]
   (data/cyberguard.db)          [Outbound Telegram API (Admin-Only)]
```
