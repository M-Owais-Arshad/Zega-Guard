# CyberGuard Enterprise — 100/100 Master Plan

**Version:** 1.0 (Finalized & Audited)  
**Target:** Real-World Production VPS Security Platform + AI Course Capstone (Problem Formulation, State Space, BFS, DFS, UCS, A\*)  
**Design Language:** ZetaVPN Stealth Carbon Dark Theme (build-free, zero npm, zero CDN)

---

## 1. Product Vision & Real-World Purpose
CyberGuard Enterprise is a **lightweight, isolated, production-ready Security Operations Center (SOC), Zero-Trust Access Controller, and AI Attack-Path Analyzer** built to run directly on live Linux VPS servers (Debian/Ubuntu) alongside existing services like **ZetaVPN** without interfering with them.

It solves three real-world production problems:
1. **Real Threat Visibility:** Parses live `/var/log/auth.log` (SSH brute-force), `/var/log/nginx/access.log` (SQLi, XSS, path traversal, scanner bursts), and uploaded `.log`/`.csv`/`.json` files into actionable security incidents.
2. **AI-Driven Attack-Path & Containment Intelligence:** Models the server's real editable infrastructure (hosts, subnets, ports, CVSS v3.1 scores) as a formal **State Space** and executes **BFS, DFS, Uniform Cost Search (UCS), and A\*** to identify shortest-hop blast radii, deep lateral-movement chains, lowest-effort attacker paths, and the **optimal single-node/edge containment cut**.
3. **Zero-Trust Single-IP Lockdown with Resilient Outbound Telegram Recovery:** Locks the server/panel down to **one whitelisted IP** (e.g., the admin's ZetaVPN IP), backed by a **60-second Dead-Man's Switch** and an **Outbound Telegram Recovery Bot** (configured from the Web Dashboard with its own Dashboard-set Username & Password) that **silently ignores every non-admin Chat ID**.

---

## 2. Tech Stack & Rationale (Why Every Choice Fits Production + Viva)
| Layer | Technology | Why |
| :--- | :--- | :--- |
| **Backend API** | **Python 3.10+ · FastAPI · Uvicorn** | Matches ZetaVPN's proven stack; async/fast; single-process low memory (`< 45 MB` RSS idle). |
| **Database** | **SQLite (`WAL` mode, `sqlite3` stdlib)** | Zero external DB daemon; crash-safe atomic transactions; `0600` file permissions. |
| **AI Search Engine** | **Pure Python Stdlib (`collections.deque`, `heapq`)** | Zero heavy ML/graph dependencies; deterministic, microsecond-fast, easy to audit line-by-line in viva. |
| **Frontend UI** | **Build-Free Vanilla HTML5 / CSS3 / ES6+ JS SPA** | Zero `npm`, zero `node_modules`, zero build failures, zero CDN calls; instant load on mobile/VPS. |
| **Theme** | **ZetaVPN Stealth Carbon** | Identical dark glass palette (`#0c0d0f`, `#111214`, `#191a1c`, `#8f1d28`, `#34c47c`, `#dba03a`). |
| **Deployment** | **Isolated `.venv` + `systemd` (`cyberguard.service`)** | Strict cgroup caps (`MemoryMax=128M`, `CPUQuota=15%`, `Nice=10`) + port `2098` (no conflict with ZetaVPN `2096`). |

---

## 3. ZetaVPN Stealth Carbon Theme Specification
Directly aligned with `G:\ZetaVPN\frontend\assets\css\zeta.css`:
- **Surfaces:** `--bg-0: #0c0d0f`, `--bg-1: #111214`, `--card-solid: #191a1c`, `--surface: rgba(255,255,255,0.034)`, `--border: rgba(255,255,255,0.085)`
- **Brand & Semantics:** `--red: #8f1d28` (primary CTA), `--red-3: #d95862` (High Risk), `--green: #34c47c` (Normal / Online / Whitelisted), `--warn: #dba03a` (Suspicious / Caution), `--text: #e4e5e8`, `--muted: #93969f`
- **GPU & Mobile Performance Rules:**
  - `backdrop-filter` ONLY on transient modals/toasts/login card — NEVER on the persistent sidebar.
  - Animations ONLY on `transform` and `opacity`.
  - System font stack (`-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif`) + monospace (`Cascadia Code, Consolas, monospace`). Zero external fonts or CDNs.

---

## 4. Isolated & Idle-Friendly Server Architecture
Designed so a production VPS (even a 1 GB RAM box running ZetaVPN) experiences **near-zero overhead**:
1. **Separate Port & Directory:** `/opt/cyberguard` on port `2098` (ZetaVPN stays untouched on `2096`).
2. **Systemd Resource Caps (`deploy/cyberguard.service`):**
   - `MemoryMax=128M`, `MemoryHigh=80M`
   - `CPUQuota=15%`, `Nice=10`, `IOSchedulingClass=idle`
   - `PrivateTmp=true`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `ReadWritePaths=/opt/cyberguard/data`
3. **Idle-First Workers:**
   - **Incremental Log Watcher:** Stores `(inode, byte_offset)` in memory; wakes every `5s` only to read newly appended bytes (handles log rotation automatically).
   - **Outbound Telegram Poller:** Single daemon thread using blocking HTTP long-polling (`timeout=25s` on `api.telegram.org`) — consumes **0% CPU** while waiting for a message.
   - **Dead-Man's Switch:** `threading.Event.wait(60)` — consumes **0% CPU**.
4. **Non-Destructive Firewall Isolation:**
   - Never flushes `iptables` or resets `ufw`.
   - Manages only a dedicated `CYBERGUARD_LOCK` chain (or targeted `ufw` rules) for protected ports.

---

## 5. Formal AI Problem Formulation & State Space (`backend/ai_search.py`)
Every network topology stored in SQLite (`hosts` + `links`) forms a formal 5-tuple AI Search Problem (`SearchProblem`):
1. **State Space ($S$):** All non-quarantined `hosts` in the network (each with `id`, `name`, `ip`, `role`, `cvss_score`, `is_isolated`).
2. **Initial State ($s_0$):** The entry/compromised host mapped from a real log incident's target/source or selected by the analyst.
3. **Actions & Transition Model ($T(s, a)$):** Traversing an active network `link` from host $s$ to neighbor $s'$.
4. **Goal Test ($G(s)$):** `s == goal_host` (e.g., `Primary-DB` or `Backup-Vault`).
5. **Step Cost $c(s, s')$:** Real CVSS-derived attacker effort cost:
   $$\text{effort\_cost}(s') = \max\left(1,\; \text{round}(11.0 - \text{CVSS}(s'))\right) + \text{link\_friction}(s, s')$$
   *(Higher CVSS vulnerability = lower attacker effort = cheaper, more dangerous path!)*
6. **Provably Admissible Heuristic $h(n)$ for A\*:**
   $$h(n) = \text{min\_hops}(n, \text{goal}) \times \text{MIN\_EDGE\_COST}$$
   Since every edge has cost $\ge \text{MIN\_EDGE\_COST}$, $h(n) \le h^*(n)$ is **mathematically guaranteed** for every node in any user-edited topology.

---

## 6. Four AI Search Algorithms & Optimal Containment
1. **Breadth-First Search (BFS):** `deque` FIFO queue — guarantees minimum hop count + computes **N-hop Blast Radius** around any compromised host.
2. **Depth-First Search (DFS):** LIFO stack — explores deep lateral-movement chains and multi-stage pivot paths.
3. **Uniform Cost Search (UCS):** `heapq` min-priority queue ordered by $g(n)$ — guarantees the **lowest-effort (highest-risk) attack path**.
4. **A\* Search:** `heapq` min-priority queue ordered by $f(n) = g(n) + h(n)$ — finds the **same optimal cost as UCS**. Expanded-node counts depend on the topology, heuristic, and queue ordering.
5. **AI Optimal Containment / Minimum-Cut Recommender:** Runs A\* "what-if" isolation across candidate intermediate nodes/links and ranks which **single host/port block** maximizes attacker cost or completely severs all paths to the crown-jewel asset.

---

## 7. Real Production Log Ingestion & Detection (`backend/log_parser.py`)
- **Supported Sources:**
  - Live Linux tailing: `/var/log/auth.log` (SSH), `/var/log/nginx/access.log`
  - Manual upload via Web UI: `.log`, `.csv`, `.json`
- **Real Detection Rules:**
  - **SSH Brute-Force:** `>= 5` failed password/invalid-user events from same IP within `120s` -> `High Risk`
  - **Web SQLi / XSS / Path Traversal:** Regex signatures (`UNION SELECT`, `' OR 1=1`, `<script`, `../etc/passwd`, `cmd=`) -> `High Risk`
  - **Scanner / Recon Burst:** `>= 15` 404/403 hits or `sqlmap`/`nikto`/`nmap` User-Agent -> `Suspicious`
  - **Normal / Low-Risk Traffic:** Logged cleanly as `Normal`
- **Defensive Viva Demonstration:** Replay real-format log fixtures to verify detection and use normal traffic in an authorized test environment to confirm live ingestion.

---

## 8. Zero-Trust Single-IP Lockdown + 4-Layer Anti-Lockout Architecture
### Layer 1: FastAPI Zero-Trust Middleware (`backend/zero_trust.py`)
- Checks every incoming request's client IP against `access_config` in SQLite.
- When `lockdown_enabled = 1`, **ONLY** the configured `whitelist_ip` (plus optional `backup_ip` and loopback `127.0.0.1` for local CLI) is allowed.
- Any other IP gets immediate `403 Forbidden` + automatic `Unauthorized Access` incident logged in SQLite.

### Layer 2: Kernel Firewall Enforcement (`backend/firewall.py`)
- When `CYBERGUARD_ENFORCE=1` on Linux, applies dedicated `CYBERGUARD_LOCK` `iptables`/`ufw` rules so non-whitelisted IPs **cannot even complete a TCP handshake** on protected ports.
- On Windows / Advisory mode, generates exact copyable `ufw`, `iptables`, and `netsh` commands.

### Layer 3: 60-Second Dead-Man's Switch
- Enabling Single-IP Lockdown starts a 60s confirmation timer (`pending_confirm_until`).
- Admin clicks **"Confirm Access"** in the Web Dashboard. If not confirmed within 60s, CyberGuard **automatically rolls back** the lockdown so an accidental typo never locks the server!

### Layer 4: Outbound Telegram Recovery Bot (Web-Dashboard Configured & Strictly Admin-Only)
- **Why it works when 100% inbound TCP is locked:** Outbound HTTPS polling (`api.telegram.org`) still works even when all inbound ports are `DROP`ped!
- **Dashboard Configuration (`Settings -> Telegram Recovery Bot`):**
  - Admin sets **Bot Token**, **Admin Chat ID**, **Bot Login Username**, and **Bot Login Password** (stored PBKDF2-hashed in SQLite) directly from the Web Dashboard — no SSH/file editing needed!
  - Includes a **"Test Bot Connection"** button.
- **Strict Silent-Ignore Security:**
  - Every incoming Telegram update checks `str(chat_id) == str(admin_chat_id)`.
  - If **ANY** other user sends `/start`, `/help`, or anything else -> **ZERO RESPONSE (100% silent drop)**.
- **Authenticated Admin Recovery Flow:**
  1. Admin sends `/login <username> <password>` (rate-limited: 5 attempts / 15 min).
  2. Bot verifies PBKDF2 hash and opens a 15-minute authenticated Telegram session.
  3. Admin can run:
     - `/allow <NEW_IP>` — updates `whitelist_ip` in SQLite + updates kernel `CYBERGUARD_LOCK` firewall!
     - `/unlock` — disables Single-IP Lockdown immediately.
     - `/status` — returns current lockdown state, active whitelist IP, and top incidents.
     - `/logout` — ends Telegram session.
- **Last-Resort Out-of-Band CLI:** `sudo cyberguard-cli unlock` / `sudo cyberguard-cli allow <IP>` via VPS provider Web VNC console.

---

## 9. Database Schema (`brain/db_schema.sql`) & REST API (`docs/API_SPEC.md`)
- **10 SQLite Tables (WAL Mode):** `users`, `sessions`, `hosts`, `links`, `incidents`, `search_runs`, `access_config`, `telegram_config`, `firewall_rules`, `audit_logs`.
- **Clean REST API (`/api/...`):**
  - `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
  - `GET /api/overview`, `GET /api/system/health`
  - `GET /api/incidents`, `POST /api/logs/ingest`, `POST /api/incidents/{id}/respond`
  - `GET/POST/PUT/DELETE /api/topology/hosts`, `GET/POST/DELETE /api/topology/links`, `POST /api/topology/reset`
  - `POST /api/ai/search`, `POST /api/ai/compare`, `POST /api/ai/containment`
  - `GET/PUT /api/access/config`, `POST /api/access/confirm`, `POST /api/access/rollback`
  - `GET/PUT /api/telegram/config`, `POST /api/telegram/test`
  - `GET /api/audit`, `GET /api/reports/export`

---

## 10. 5-Phase Execution Plan (Zero Shortcuts, Full Verification)
- **Phase 1 — Core DB, Auth & Zero-Trust Middleware:** `backend/database.py`, `backend/auth.py`, `backend/zero_trust.py`, `backend/main.py` skeleton + unit tests.
- **Phase 2 — Real Log Parser & 4-Algorithm AI Search Engine:** `backend/log_parser.py`, `backend/ai_search.py` (SearchProblem, BFS, DFS, UCS, A\*, Optimal Cut, SVG) + admissibility & parser tests.
- **Phase 3 — Outbound Telegram Recovery Bot & Firewall Controller:** `backend/telegram_bot.py` (silent-ignore + PBKDF2 `/login` + `/allow` + `/unlock`), `backend/firewall.py`, `backend/remediation.py` + unit tests.
- **Phase 4 — ZetaVPN-Themed Build-Free SPA Frontend:** `frontend/index.html`, `frontend/assets/css/cyberguard.css`, `frontend/assets/js/api.js`, `frontend/assets/js/app.js` (6 clean tabs).
- **Phase 5 — VPS Deployment, Sample Data & Full Verification:** `deploy/install.sh`, `deploy/cyberguard.service`, `bin/cyberguard-cli`, `sample_logs/`, `requirements.txt`, `run.py`, full `unittest` + FastAPI `TestClient` verification.
