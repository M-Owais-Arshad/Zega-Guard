# CyberGuard Enterprise — Complete Project Handoff & Context Guide

> **For Any Incoming AI Agent:** Read this entire file first, then **deep-read every referenced file in Section 1** before writing a single line of code. Do NOT guess schemas, endpoints, CSS tokens, or security rules—everything is explicitly specified in the repository's source-of-truth files.

---

## 1. Mandatory Deep-Read Order for Incoming AI Agents

Before planning or implementing any code, read these files in exact order:
1. [AGENTS.md](AGENTS.md), the [progress ledger](brain/PROGRESS_LEDGER.md), and [Rule 04](rules/04-progress-ledger.md) — Master guardrails, current work, and phase verification.
2. [rules/01-anti-hallucination.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/rules/01-anti-hallucination.md), [rules/02-resource-isolation.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/rules/02-resource-isolation.md), [rules/03-security-and-zero-trust.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/rules/03-security-and-zero-trust.md).
3. [brain/godfather_masterplan.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/brain/godfather_masterplan.md) — The complete 10-section, 100/100 technical & product blueprint.
4. [brain/db_schema.sql](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/brain/db_schema.sql) — Exact 10-table SQLite WAL DDL.
5. [brain/design_system.md](file:///g:/AI%20Lab Project/AI LAB Project/brain/design_system.md) (and reference `G:\ZetaVPN\frontend\assets\css\zeta.css` if accessible) — Exact ZetaVPN Stealth Carbon dark theme tokens and GPU performance rules.
6. [docs/API_SPEC.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/docs/API_SPEC.md) — Exact FastAPI REST contract.
7. [agents/agent_roles.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/agents/agent_roles.md) & [agents/agent_constraints.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/agents/agent_constraints.md) — Module ownership boundaries.
8. [workflows/phase-1-core-db-auth-zerotrust.md](file:///g:/AI%20Lab%20Project/AI%20LAB%20Project/workflows/phase-1-core-db-auth-zerotrust.md) through `phase-5-vps-deploy-and-verification.md`.
9. Project-specific skills in `.agents/skills/cyberguard-ai-search/`, `cyberguard-zero-trust/`, `cyberguard-zeta-ui/`, `cyberguard-vps-ops/`.

---

## 2. Full Chat & Decision Context (A to Z)

Understanding *why* every architectural decision exists prevents drift:

1. **Origin & Archival of v1:**
   - The project started as a classroom-only Streamlit simulation (initially audited at 34/100, then fixed to 100/100).
   - Because the user needs a **real-world commercial production application** (not a toy simulation) for their AI course capstone/viva, the entire v1 simulation project was cleanly archived to **`G:\CyberGuard_Simulation_v1`** (keeping `.agents/` in this workspace).
2. **Professor's Course Rubric (From User's Screenshots):**
   - Must be a **complete commercial working application** (not a toy script).
   - Must explicitly implement **Formal Problem Formulation & State Space** and **4 AI Search Algorithms: BFS, DFS, Uniform Cost Search (UCS), and A\*** to identify routes/paths.
   - Must follow a **controlled agentic repository architecture** (`AGENTS.md`, `agents/`, `brain/`, `docs/`, `docs/adr/`, `rules/`, `workflows/`, `.agents/skills/`) to prevent AI hallucinations.
3. **ZetaVPN Ecosystem Alignment (`G:\ZetaVPN`, v2.2.10):**
   - The user spent 5–6 months building **ZetaVPN** (`FastAPI + SQLite + build-free vanilla HTML/CSS/JS SPA`).
   - CyberGuard Enterprise adopts **ZetaVPN's exact Stealth Carbon dark theme** and **zero-npm, zero-CDN, idle-friendly VPS philosophy** so it looks and feels like an official sister enterprise product and can even run on the **same Linux VPS** as ZetaVPN with **zero conflict** (CyberGuard uses port **`2098`**, isolated `/opt/cyberguard/.venv`, and `systemd` cgroup caps).
4. **Zero-Trust Single-IP Lockdown & The Total-Lockout Paradox:**
   - **Core Security Feature:** The user wants to lock down the VPS/panel so **only a single whitelisted IP** (e.g., their ZetaVPN server IP) can establish a connection; all other IPs are blocked/dropped.
   - **Critical Edge Case Solved:** *"What if the whitelisted VPN server dies or its IP changes while the entire server (both SSH and Web Dashboard) is locked to that IP?"* Because inbound HTTP is blocked, a web-based recovery endpoint cannot be reached!
   - **4-Layer Solution Locked:**
     1. **FastAPI Zero-Trust Middleware** (`backend/zero_trust.py`) + **Kernel Firewall** (`CYBERGUARD_LOCK` chain / `ufw` when `CYBERGUARD_ENFORCE=1`).
     2. **60-Second Dead-Man's Switch:** Lockdown auto-rolls back after 60s unless confirmed via `POST /api/access/confirm`.
     3. **Outbound Telegram Recovery Bot** (`backend/telegram_bot.py`): Uses **outbound** HTTPS long-polling (`api.telegram.org`), which still works even when 100% of inbound TCP ports are `DROP`ped.
        - Bot Token, Admin `chat_id`, Bot Login Username, and Bot Login Password are **configured directly from the Web Dashboard** (stored in SQLite with PBKDF2-HMAC-SHA256 password hashing).
        - **Strict Silent-Ignore Rule:** Any Telegram user whose `chat_id` does not match `admin_chat_id` gets **ZERO response** (completely silent drop on `/start` or any message).
        - Admin authenticates with `/login <username> <password>`, then runs `/allow <NEW_IP>`, `/unlock`, or `/status`.
     4. **Out-of-Band CLI:** `sudo cyberguard-cli unlock` / `sudo cyberguard-cli allow <IP>` via VPS provider VNC console.
5. **Live VPS Viva Demo Plan:**
   - Deploy on a real Ubuntu/Debian VPS.
   - Whitelist ZetaVPN IP -> show dashboard accessible with VPN ON, unreachable/blocked with VPN OFF.
   - Verify live log ingestion with normal test-environment traffic and demonstrate defensive detection by replaying real-format fixtures.
   - Demonstrate Problem Formulation, State Space, and **BFS vs DFS vs UCS vs A\*** + Optimal Containment Cut on the live CVSS-weighted network graph.
   - Demonstrate Telegram Bot recovery when locked out.

---

## 3. Non-Negotiable Technical & Security Constraints

- **Backend:** Python 3.10+, FastAPI, Uvicorn, SQLite (`WAL` mode), Python stdlib only (`collections.deque`, `heapq`, `urllib.request`, `hashlib`, `hmac`, `re`, `csv`, `json`).
- **Frontend:** Build-free Vanilla HTML/CSS/JS SPA. **Zero `npm`, zero React/Next build step, zero external CDNs/fonts.**
- **ZetaVPN Stealth Carbon Palette:**
  - `--bg-0: #0c0d0f`, `--bg-1: #111214`, `--card-solid: #191a1c`
  - `--surface: rgba(255,255,255,0.034)`, `--border: rgba(255,255,255,0.085)`
  - `--text: #e4e5e8`, `--muted: #93969f`
  - `--red: #8f1d28`, `--red-3: #d95862`, `--green: #34c47c`, `--warn: #dba03a`
  - `backdrop-filter` ONLY on transient modals/toasts/login card (never on sidebar); animations ONLY on `transform`/`opacity` (`<= 300ms`).
- **Idle-Friendly & Isolated VPS Limits:**
  - `< 45 MB` RSS RAM and `< 0.5%` CPU when idle.
  - `systemd`: `MemoryMax=128M`, `CPUQuota=15%`, `Nice=10`, `IOSchedulingClass=idle`, `PrivateTmp=true`, `ProtectSystem=strict`.
  - Port `2098`. Never flush global `iptables`/`ufw` chains; never restart `nginx`, `xray`, `sing-box`, or `sshd`.
- **AI Admissibility Guarantee:**
  - Step cost from node $s$ to $s'$: $\text{effort\_cost}(s') = \max(1, \text{round}(11.0 - \text{CVSS}(s'))) + \text{link\_friction}(s, s')$.
  - A\* heuristic: $h(n) = \text{min\_hops}(n, \text{goal}) \times \text{MIN\_EDGE\_COST}$, provably $h(n) \le h^*(n)$ for every node.

---

## 4. Current Workspace File Inventory (Already Created)

| Path | Purpose |
| :--- | :--- |
| `AGENTS.md` | Master anti-hallucination & architecture rules |
| `brain/PROGRESS_LEDGER.md`, `rules/04-progress-ledger.md` | Phase tasks, status, verification evidence, and closure rules |
| `rules/01-anti-hallucination.md` | Symbol, SQL, escaping, and verification rules |
| `rules/02-resource-isolation.md` | `<45MB` idle RAM, cgroups, port `2098`, seek tailer, long-poll |
| `rules/03-security-and-zero-trust.md` | PBKDF2, Single-IP lockdown, 60s rollback, silent TG bot |
| `agents/agent_constraints.md`, `agent_roles.md`, `agent_prompt_template.txt`, `master_execution_prompt.txt` | Orchestration & role boundaries |
| `agents/ai_search_agent.txt`, `backend_agent.txt`, `security_agent.txt`, `ui_agent.txt`, `testing_agent.txt` | Specialized subagent prompts |
| `brain/godfather_masterplan.md` | Complete 10-section 100/100 Master Plan |
| `brain/db_schema.sql` | Exact 10-table SQLite WAL schema |
| `brain/design_system.md`, `architecture.md`, `requirements.md`, `vision.md`, `performance_guidelines.md`, `security.md`, `security_checklist.md`, `threat_model.md`, `testing_strategy.md`, `state_management.md`, `error_handling.md`, `database_design.md`, `decisions_log.md`, `dependency_policy.md`, `feature_roadmap.md`, `code_review_checklist.md`, `release_checklist.md`, `agent_rules.md`, `tasks.json` | Complete project brain & checklists |
| `docs/API_SPEC.md`, `PRD.md`, `ARCHITECTURE.md`, `DATA_MODEL.md`, `DEPLOYMENT.md`, `PHASE_PROMPTS.md`, `PROJECT_STATUS.md`, `RELEASE_GATES.md`, `SECURITY.md`, `UX_SPEC.md`, `USER_MANUAL.md`, `VERIFICATION.md` | Engineering documentation |
| `docs/adr/0001`–`0005` | Architecture Decision Records |
| `workflows/phase-1`–`phase-5` | Step-by-step phase execution workflows |
| `.agents/skills/cyberguard-*` | 4 custom project skills (`ai-search`, `zero-trust`, `zeta-ui`, `vps-ops`) + 3,720 installed community skills |

---

## 5. Application tree

The workspace now contains the application, deployment artifacts, fixtures, and verification suite. Use the [progress ledger](brain/PROGRESS_LEDGER.md) for item-level completion and outstanding staging checks.

```text
g:\AI Lab Project\AI LAB Project\
├── backend/
│   ├── __init__.py
│   ├── database.py        # Phase 1: SQLite WAL + db_schema.sql + default host/link seed
│   ├── auth.py            # Phase 1: PBKDF2-HMAC-SHA256 + bearer session tokens
│   ├── zero_trust.py      # Phase 1: Single-IP middleware + 60s Dead-Man's Switch
│   ├── log_parser.py      # Phase 2: SSH/Nginx/CSV/JSON parser + 5s seek-offset tailer
│   ├── ai_search.py       # Phase 2: SearchProblem, BFS, DFS, UCS, A*, Optimal Cut, SVG
│   ├── soc.py             # Phase 2: Log, incident, topology, and AI API routes
│   ├── telegram_bot.py    # Phase 3: Outbound long-poll + silent-ignore + /login /allow /unlock
│   ├── firewall.py        # Phase 3: CYBERGUARD_LOCK iptables/ufw + advisory rules
│   ├── remediation.py     # Phase 3: Telegram settings, remediation guidance, audit, and reports
│   └── main.py            # Phase 1–3: FastAPI app, lifespan workers, static SPA mount
├── frontend/
│   ├── index.html         # Phase 4: Build-free 6-tab Enterprise SOC SPA
│   └── assets/
│       ├── css/cyberguard.css  # Phase 4: Exact ZetaVPN Stealth Carbon theme
│       └── js/
│           ├── api.js     # Phase 4: Fetch wrapper + bearer token handling
│           └── app.js     # Phase 4: Overview, Triage, Topology, AI Lab, Zero-Trust/TG, Audit
├── deploy/
│   ├── cyberguard.service # Phase 5: systemd unit (MemoryMax=128M, CPUQuota=15%, Nice=10)
│   ├── cyberguard-firewall.socket      # Optional local access to the firewall helper
│   ├── cyberguard-firewall@.service    # Scope kernel capability to the helper
│   └── install.sh         # Phase 5: One-command Debian/Ubuntu VPS installer (port 2098)
├── bin/
│   └── cyberguard-cli     # Phase 5: Out-of-band CLI (`status`, `unlock`, `allow <ip>`)
├── sample_logs/           # Phase 5: Real-format auth.log, nginx_access.log, firewall.csv
├── tests/                 # Phase 1–5: Unit, Admissibility, Silent-Ignore, & TestClient E2E
├── requirements.txt       # Phase 5: fastapi, uvicorn
└── run.py                 # Phase 5: Local launcher (port 2098)
```

---

## 6. Copy-Paste Prompt for Any Incoming AI Agent

> *"Read `PROJECT_HANDOFF_GUIDE.md`, `AGENTS.md`, `brain/PROGRESS_LEDGER.md`, and all files in `rules/`. Read the architecture, master plan, schema, design system, API spec, agent roles, and phase workflows before implementation. Resume the earliest unfinished phase from the ledger. Record each task's progress and verification, repair incomplete or skipped work, and perform all three closure checks before advancing."*
