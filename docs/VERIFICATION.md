# Verification Log

Record results by phase and [ledger](../brain/PROGRESS_LEDGER.md) task ID. Include the date, files or behavior checked, command or method, environment, observed outcome, and exact test counts where applicable. Give each evidence entry a heading the ledger can link to. Record skipped, failed, and pending checks with the remaining action. Add the results of all three closure passes when a phase closes.

## Ledger baseline — 2026-12-17

- Compared the ledger with the handoff, master plan, API route groups, workflows, and release gates.
- A local Python validation checked 45 unique task IDs, five matching phase statuses in `brain/tasks.json`, all five workflow references, and 30 relative document links and applicable heading anchors. All checks passed.
- `python -m unittest discover -s tests -v` exited 1 during discovery because the `tests/` directory is absent. Zero application tests ran. All implementation tasks remain planned and P1 is the current phase.

## Consolidated verification — 2026-12-17

Implementation followed the five-phase order. At the user's direction, the phase acceptance checks were run together after implementation. The closure records in the [ledger](../brain/PROGRESS_LEDGER.md#phase-closure-record) use the final observed results.

- Windows, Python 3.11, FastAPI TestClient, and headless Chrome. `python -m unittest discover -s tests -v` with the browser check enabled ran **30 tests in 31.589 seconds**. Result: **OK**, with no failures or skips.
- `py_compile` passed on **18 Python files**, including the backend, tests, launcher, and console CLI. Both JavaScript modules passed Node's module syntax check. `bash -n deploy/install.sh` passed.
- Coverage review matched **29 API method and route pairs** to the API contract, checked **23 application and deployment artifacts**, and matched **11 Stealth Carbon tokens** to the local ZetaVPN stylesheet reference.
- Final reconciliation verified **45 ledger tasks**, **four phase closure records**, matching phase-summary statuses, and **90 relative documentation links and applicable heading anchors**.
- Browser verification exposed a loading race that could overwrite settings entered before the access-policy fetch completed. The dashboard now waits for the selected view's initial fetch before accepting input. The final browser run passed.

### P1 core evidence

`tests/test_core.py` verifies the ten-table database initialization, WAL, foreign key setting, secure creation mode calls, upgrade from the original DDL, repeat initialization, transaction rollback, and persisted operator changes. API and unit checks cover password hashing and throttling, session token hashing and expiry, login and logout, source IP and trusted proxy behavior, health, request bounds, and denial incident recording. Access tests cover stale confirmations, manual rollback, expired policies across restart, and automatic rollback. A separate real-time run with the default confirmation window restored the prior policy after **60.16 seconds** following an unconfirmed recovery allowlist change. Installed Linux file mode and ownership are covered by P5 staging.

### P2 telemetry and AI evidence

`tests/test_soc.py` verifies real-format SSH, web, and firewall CSV ingestion, JSON validation, deduplication, detector thresholds, incremental reads, partial lines, rotation, and truncation. API checks cover topology CRUD, dependent-link updates, incident filtering, comparisons, and reset. Graph checks cover BFS hop count, DFS reachability, UCS and A* optimal cost agreement, the admissible lower bound for all reachable fixture pairs, unreachable routes, containment without saved changes, and SVG escaping. The browser suite also observed a newly appended local web log entry.

### P3 recovery and response evidence

`tests/test_recovery.py` verifies masked Telegram settings, authenticated recovery commands, strict silence for unauthorized or non-private chats, outbound poll offset handling, and the confirmation window on Telegram IP changes. A simulated firewall runner verifies scoped IPv4/IPv6 commands, preservation of unmanaged rules, refusal of foreign chain references, and compensation when the second family fails. API checks verify configuration rollback when the firewall is unavailable. `tests/test_soc.py` verifies incident response, audit events, authorized export, and escaping. The transport and kernel commands used test doubles. Live Telegram and kernel enforcement are P5 acceptance checks.

### P4 dashboard evidence

`tests/test_browser.py` runs the application on port 2098 with a temporary SQLite database. The desktop and mobile journey covers login, empty states, live triage, file import, incident response, topology, algorithm comparison, containment, access rollback, Telegram masking, report download, keyboard skip navigation, and logout. It also checks for uncaught JavaScript errors, mobile overflow, and external asset requests. Theme tokens matched the specified reference.

### P5 local deployment evidence

- A fresh Windows virtual environment installed the runtime requirements and successfully launched on `127.0.0.1:2098`. Its resolver selected FastAPI 0.168.1 and Uvicorn 0.58.0.
- `tests/test_deploy.py` verifies the service resource limits and capability separation in the unit files. Bash syntax and the presence of installer, units, CLI, launcher, and fixtures were verified. The installer and units still need execution on Linux.
- `tests/test_recovery.py` ran the real console CLI against a temporary database and verified status, allow, unlock, and audit entries. Authenticated providers and the installed Unix socket remain staging checks.
- The fixture imports and live local tailer passed. The local and Linux setup, configuration, and recovery instructions were reviewed against the supplied paths and command interfaces.
- The clean Windows process was sampled once per second for 15 seconds after startup and a health request. Peak RSS was **50.03 MB** and mean CPU was **0.213%**. The Windows RSS sample exceeds the 45 MB target. The Linux VPS resource gate remains open.

### Open Linux staging gates

P5-02, P5-06, and P5-07 remain open. Completing them requires an authorized Debian/Ubuntu staging VPS and configured private Telegram recovery credentials. Verify installation and data permissions, systemd isolation, real IPv4 and IPv6 firewall behavior, coexistence with existing services, provider-console recovery, Telegram round-trip, and measured Linux idle RSS and CPU. Release acceptance stays open until those results are recorded.
