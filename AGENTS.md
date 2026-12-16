# CyberGuard Enterprise — Master Agentic Control Rules

All AI coding agents operating in `g:\AI Lab Project\AI LAB Project` MUST obey these non-negotiable guardrails:

1. **Read Source-of-Truth First:** Before writing or modifying any code, read `brain/godfather_masterplan.md`, `brain/architecture.md`, `brain/db_schema.sql`, and `docs/API_SPEC.md`.
2. **Production Real-World Scope:** CyberGuard Enterprise is a real-world production SOC, Log Analyzer, Zero-Trust Single-IP Lockdown, Outbound Telegram Recovery, and AI Attack-Path Platform — NOT a random toy simulation.
3. **Strict Tech Stack:**
   - **Backend:** Python 3.10+, FastAPI, Uvicorn, SQLite (`WAL` mode), Python stdlib (`collections.deque`, `heapq`, `urllib.request`, `hashlib`, `hmac`, `re`, `csv`, `json`).
   - **Frontend:** Build-free Vanilla HTML/CSS/JS SPA using the exact **ZetaVPN Stealth Carbon** dark theme (`#0c0d0f`, `#111214`, `#191a1c`, `#8f1d28`, `#34c47c`, `#dba03a`, `#d95862`), zero npm, zero external CDNs.
4. **Idle-Friendly & Isolated Server Discipline:**
   - Must stay `< 45 MB` RAM and `< 0.5%` CPU when idle.
   - Isolated `.venv`, isolated `systemd` cgroups (`MemoryMax=128M`, `CPUQuota=15%`, `Nice=10`), dedicated port `2098` (never clash with ZetaVPN `2096` or `80/443/22`).
   - Never flush or overwrite existing server firewall chains; manage only a dedicated `CYBERGUARD_LOCK` / `ufw` rule set.
5. **Zero-Trust & Silent Telegram Bot Rules:**
   - Single-IP Lockdown must support **Dead-Man's Switch (60s auto-rollback)** + **Outbound Telegram Bot Recovery** + **`cyberguard-cli unlock`**.
   - Telegram Bot token, admin Chat ID, and bot login username/password are configured **from the Web Dashboard**.
   - Non-admin Telegram Chat IDs MUST be **silently ignored** (zero reply to `/start` or any message).
6. **Follow Rules & Roles:** Strictly adhere to `rules/` and `agents/agent_constraints.md`.
7. **Progress Ledger & Phase Closure:** Read and maintain `brain/PROGRESS_LEDGER.md` from the start of each phase. Follow `rules/04-progress-ledger.md` to record partial work, verify every change, reopen skipped or failed items, and run the three ledger checks before phase closure or a final completion claim. Advance only after the active phase is verified and marked complete.
