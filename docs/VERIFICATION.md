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

## Product workflow revision

On 2026-12-19, the P2 acceptance run executed 31 passing backend tests with one browser test deferred to P4. The new checks cover scope separation, read-only triage, analyst notes, and log files created after startup.

The final run of `python -B -m unittest discover -s tests -v` with Chrome enabled ran **32 tests in 33.242 seconds**. All passed with no skips. It covered SQLite migration, sample separation, late log creation, web service errors and firewall denials, then exercised the dashboard's investigation notes, history, recommendations, topology pivot, search, containment, recovery controls, and export. Browser checks also covered a 375px viewport and keyboard navigation. The desktop overview was reviewed visually. Python and both JavaScript modules passed syntax checks. The markup check verified 61 unique IDs and the stylesheet retained the seven required Stealth Carbon colors.

Previously recorded incidents without reliable provenance are labeled historical. The migration preserves them. The staging firewall, live Telegram recovery, and Linux idle resource gates remain open.

## Interactive topology verification

On 2026-12-19, `python -B -m unittest discover -s tests -v` with Chrome enabled ran **32 tests in 34.371 seconds**, with no failures or skips. The browser exercised keyboard asset selection, configured service ports, matching incident evidence, zoom, fit, background pan, the asset picker, inventory disclosure, the Route Lab handoff, and a 375px viewport with asset focus. A separate Chrome run visually checked desktop and mobile layouts using a temporary inventory and a recorded HTTP service-error fixture. All three JavaScript modules passed syntax checks. The user's running loopback service returned HTTP 200 for the revised dashboard and topology module.

## Console redesign verification

On 2026-12-19, the requested Impeccable skill, version 4.13.16 at commit `46fe6de8d5e75961bf8c950f2b6126ca9044c7a6`, was installed in the global Codex skills directory and the project skills directory. SHA-256 manifests matched for all 68 files.

The final Chrome-enabled `python -B -m unittest discover -s tests -v` passed **32 tests in 33.587 seconds** with no skips. Browser coverage includes sign-in, chart periods and selection, opening the latest incident from an activity bucket, keyboard navigation, mobile menu, mapped evidence, interactive topology, route selection, access confirmation controls, audit filtering, exporting, and sign-out. Desktop and 375px browser captures were visually reviewed with isolated data. A mobile fixture confirmed the recent-incidents table fit its container. The final Impeccable changed-file detector returned an empty findings list. The running local service returned a passing health check and HTTP 200 for the redesigned dashboard on port 2098. Linux staging remains open.

## Screenshot-driven frontend audit

On 2026-12-19, the Chrome-enabled `python -B -m unittest discover -s tests -v` passed **32 tests in 37.101 seconds** with no skips. The [audit ledger](FRONTEND_AUDIT.md) records the seven findings and their observed results under P4-16 through P4-18. Browser coverage includes initial focus, inventory spacing and keyboard dismissal, mobile layout, a three-host route, reduced motion, comparison and containment, training scope, the weekly calendar boundary, collection details, and opening a recorded incident from activity.

Chrome captures at 1920px, 1440px, and 375px were reviewed using isolated fixture data. The final 1920px capture measured a 15px gap between the host form and its table. JavaScript syntax and 98 unique markup IDs passed checks. The seven required theme tokens are present. Six sampled contrast ratios measured 7.29:1 or higher. Impeccable reported zero changed-file findings. The live loopback service on port 2098 served the updated HTML and JS with HTTP 200.

## Frontend motion verification

On 2026-12-19, the final Chrome-enabled `python -B -m unittest discover -s tests -v` passed **32 tests in 39.927 seconds** with no skips. The suite verified view entrance motion, route motion in both preferences, dialog dismissal and focus restoration, the access countdown, download feedback, and the 375px dashboard. A separate 375px touch run opened the animated menu, loaded five training records, confirmed that an unchanged background response reused the table, and found zero animations running after settling.

Direct Playwright captures in isolated Chrome sampled a four-host route and inventory entrance and exit in both preferences. Route steps finished within 405 ms in normal motion and appeared immediately in reduced motion. The first review identified that the backdrop disappeared abruptly on close. After the fix, editor and backdrop faded out together over 130 ms. The reviewer confirmed the recaptured exit in both modes, and all six final captures reported zero active animations after settling. The sampled frames verify visual states and CSS timing. They do not measure live frame pacing.

JavaScript syntax and the Impeccable changed-file detector passed. The running local service returned HTTP 200 for the final stylesheet. The motion uses the existing build-free stack, limits animated properties to transform and opacity, and adds no periodic animation work.

## Route Lab explanation and layout

On 2026-12-19, the final Chrome-enabled `python -B -m unittest discover -s tests -v` passed **32 tests in 39.989 seconds** with no skips. The browser verified that Edge Gateway to Web Server returns a direct BFS route while the search order includes Admin Gateway. Switching to DFS and A* updated the expanded trace. The browser also checked keyboard focus and both formula explanations.

Reviewed screenshots at 1440px and 375px with both detail panels open. The first mobile capture exposed page overflow from the comparison grid. The revised grid kept the document at 375px with horizontal scrolling contained in the table. Impeccable and JavaScript syntax checks passed, and the live service served the revised script and stylesheet on port 2098.

## 3-Audit Remediation Verification — 2026-12-19

Consolidated remediation tracked in [brain/AUDIT_REMEDIATION_LEDGER.md](../brain/AUDIT_REMEDIATION_LEDGER.md) across all 3 independent cold-start audits (BLOCKER, CRITICAL, HIGH, MEDIUM, and LOW code findings).

- **Syntax & Hygiene:** `py_compile` passed across `run.py`, `backend/*.py`, `tests/*.py`; `node --check` passed on `api.js`, `app.js`, `topology.js`; LF check passed on `install.sh`, `deploy/install.sh`, `zega-guard.service`, `zega-guard-firewall@.service`, `bin/zega-cli`; `bash -n` passed on `install.sh` and `deploy/install.sh`.
- **Full Chrome-Enabled Test Suite:** `python -B -m unittest discover -s tests -v` (`ZEGA_GUARD_BROWSER_TEST=1`) ran **35 tests in 47.420 seconds**. Result: **OK** (**0 failures, 0 errors, 0 skips**).
- **New Regression Coverage:** Installer contextmanager/PYTHONPATH/stdin-JSON safety, firewall helper `ZEGA_GUARD_ENFORCE=1` and unmatched-quote `shlex` resilience, SSH IP-spoofing defense, double-URL-encoding bypass fix, Feb 29 leap-year syslog parsing, Telegram token authenticated encryption at rest, forward clock-skew `-15s` tolerance, `bool` timestamp rejection, multi-hop XFF parsing, and security headers on `403`/`413`.
- **Remaining Open Gates:** Live Linux VPS staging gates (`P5-02`, `P5-06`, `P5-07`) require an authorized Debian/Ubuntu VPS and configured Telegram bot.

## v2 Audit Remediation Verification — 2026-12-19

Follow-up remediation tracked in [brain/AUDIT_REMEDIATION_LEDGER.md](../brain/AUDIT_REMEDIATION_LEDGER.md) (`AUD-V2-1` through `AUD-V2-9`) across all 3 second-round independent cold-start audits (88/100, 81/100, 85/100).

- **Verified v2 Fixes:**
  - `backend/firewall.py`: Replaced `_check_peer_credentials()` with `_read_policy_line()` using `with sock:`, `SO_PEERCRED`, `sock.makefile("rb")`, and `sock.settimeout(None)` cleanup; `serve()` invokes `Firewall(enabled=True).apply(policy)`.
  - `deploy/zega-guard-firewall@.service`: Removed overridden `Environment=ZEGA_GUARD_ENFORCE=1` line (`EnvironmentFile=` takes precedence in `systemd.exec(5)`).
  - `.github/workflows/ci.yml`: Moved `bin/zega-cli` from `bash -n` to `python -m py_compile`.
  - `deploy/install.sh`: Passes `ZEGA_U`/`ZEGA_P` via subshell environment variables into stdin JSON (no `sys.argv[2]` exposure), brackets IPv6 literals for health check and portal URLs, and removes redundant `pip install --upgrade pip`.
  - `backend/telegram_bot.py`: Added `_KEY_LOCK`, atomic `O_CREAT | O_EXCL | O_WRONLY | O_BINARY` key creation (`O_BINARY` fixes Windows `\n`→`\r\n` 33-byte key bug), optional `ZEGA_GUARD_KEY_FILE`, and HMAC-SHA256 domain-separated `enc_key`/`mac_key` subkeys.
  - `backend/zero_trust.py`: Added `self._policy_lock` serializing `set()`/`rollback()` and `access.firewall_rollback` audit logging on firewall apply failure.
  - `backend/auth.py`, `backend/log_parser.py`, `backend/soc.py`, `PROJECT_HANDOFF_GUIDE.md`, `AGENTS.md`: Raised PBKDF2 `ITERATIONS = 600_000`, split `Detector` burst dicts into `ssh_windows`/`web_windows` (4096 cap each), highlighted optimal A\* path in `/api/ai/compare` SVG, and replaced local `file:///g:/...` links with relative paths.
- **Syntax & Hygiene:** `py_compile` passed on **18 files** (`run.py`, `bin/zega-cli`, `backend/*.py`, `tests/*.py`); `node --check` passed on `api.js`, `app.js`, `topology.js`; LF check passed on `install.sh`, `deploy/install.sh`, `zega-guard.service`, `zega-guard-firewall@.service`, `bin/zega-cli`; `bash -n` passed on `install.sh` and `deploy/install.sh`.
- **Full Chrome-Enabled Test Suite:** `python -B -m unittest discover -s tests -v` (`ZEGA_GUARD_BROWSER_TEST=1`) ran **38 tests in 63.128 seconds**. Result: **OK** (**0 failures, 0 errors, 0 skips**).
- **New Regression Coverage:** CI check assertion (`test_ci_checks_cli_with_python_not_bash`), installer env-var/IPv6-bracket assertions, 10-route unauthenticated `401` sweep (`test_protected_routes_require_auth`), `access.firewall_rollback` audit logging + `serve()` invalid JSON handling (`test_access_firewall_rollback_audit_and_serve_invalid_json`).
- **Remaining Open Gates:** Live Linux VPS staging gates (`P5-02`, `P5-06`, `P5-07`) remain open pending an authorized Debian/Ubuntu VPS and live Telegram bot.

## v3 Frontend & UI Audit Remediation Verification — 2026-12-19

Follow-up remediation tracked in [brain/AUDIT_REMEDIATION_LEDGER.md](../brain/AUDIT_REMEDIATION_LEDGER.md) (`AUD-UI-1` through `AUD-UI-17`) across all 3 independent frontend & UI audits (79/100, 68/100, 72/100).

- **Verified v3 Fixes:**
  - `backend/main.py` & `backend/remediation.py`: Added `X-Frame-Options: DENY`, `form-action 'self'`, `public, max-age=300` for `/assets/*` (keeping `no-store` for API/HTML), `/favicon.ico` `204` route, `<meta Content-Security-Policy>` in HTML exports, and renamed export attachments to `zega-guard-report.*`.
  - `frontend/assets/js/api.js`: Renamed session key/message to Zega Guard, added `signal` cancellation, distinguished timeout vs offline, handled `204`/non-JSON responses safely, and guarded stale `401` token wipes.
  - `frontend/index.html`: Added `color-scheme`, `theme-color`, `description`, inline SVG favicon, `<noscript>`, `<header class="topbar">`, `role="status"` on `#topbar-lockdown`, `#topology-message` inside `#topology-editor`, `#clear-telegram-token`, `#copy-raw`, styled `#confirm-dialog`, and `#toast-stack` (`aria-hidden="true"` to prevent screen-reader double announcements).
  - `frontend/assets/css/zega-guard.css`: Fixed Row-1 table divider (`thead, tbody tr`), raised WCAG 1.4.11 non-text border/track contrast (>= 3:1), kept `#topbar-lockdown` visible at `<= 730px`, fixed mobile sticky action column (`z-index: 1`, `border-left`, `heading-surface`), used dynamic `--topbar-h`, removed dead selectors (`#source-count`, `.graph-legend`), and added `@media print` + `@media (forced-colors: active)`.
  - `frontend/assets/js/topology.js`: Raised edge contrast, added cursor-centered wheel zoom and 2-finger pinch-zoom, curved offset bidirectional edges (`quadraticCurveTo`), improved overlap placement without per-iteration array spreading, included isolated state in `aria-label`, handled `dpr` changes, added `destroy()`, and read `--mono` for canvas badges.
  - `frontend/assets/js/app.js`: Added request-sequence guards & `AbortController`s across `show()`, `overview()`, `openIncident()`, `audit()`, and `loadAssetEvidence()`; cleared all state/forms/timers/toasts on logout; fixed Dead-Man's Switch expiry/polling/backoff; added `confirmAction()` dialog for host/link delete & reset; enforced `section.inert` when mobile nav is open; fixed off-by-one pagination (`limit=pageSize+1`); wired `#clear-telegram-token`, `#copy-raw`, `row.details` filter, `backup_ip`, `webhook_active`, `zega-guard-report.*`, and `#view` URL hash routing.
- **Syntax & Hygiene:** `py_compile` passed on **18 files**; `node --check` passed on `api.js`, `app.js`, `topology.js`; LF check passed on `install.sh`, `deploy/install.sh`, `zega-guard.service`, `zega-guard-firewall@.service`, `bin/zega-cli`; `bash -n` passed on `install.sh` and `deploy/install.sh`.
- **Full Test Suite:** 37/37 non-browser tests passed in `task-897`, and Chrome-enabled `tests/test_browser.py` passed (`1 test in 30.344s — OK`) after scoping duplicate `#message`/`#toast-stack` locators (**38/38 total, 0 failures, 0 errors, 0 skips**).
- **New Browser E2E Coverage:** Zero 404s on load, XSS payload plain-text safety (`window.__xss` undefined), `#topbar-lockdown` visible at 375px, 375px no-overflow across all 6 views, `#topology-message` attached inside `#topology-editor`, and `zega-guard-report.json` download filename.
- **Remaining Open Gates:** Live Linux VPS staging gates (`P5-02`, `P5-06`, `P5-07`) remain open pending an authorized Debian/Ubuntu VPS and live Telegram bot.

## Product Oddities, Gaps & Hygiene Remediation — 2026-12-20

Addressed all 5 categories from the deep product & repo audit (UX oddities, unused backend features, docs/dependency drift, repo hygiene, and long-term production gaps).

- **Implemented Changes:**
  - `backend/database.py` & `backend/main.py`: Added `Database.prune()` (cleans expired `sessions` and trims `incidents`, `audit_logs`, `search_runs`, `firewall_rules` on startup), `POST /api/auth/password` (`Auth.change_password()` revoking all other sessions), and `client_ip` / `kernel_enforce_available` on `GET /api/access/config`.
  - `backend/ai_search.py`, `backend/soc.py`, `backend/remediation.py`: Added human-readable `label` to containment link options, `GET /api/ai/history`, `GET /api/overview/activity?hours=24|168` (up to 2,000 operational events), and `GET /api/remediation/rules`.
  - `frontend/index.html`, `zega-guard.css`, `app.js`: Added Change password dialog, `"Use my IP"` button and `#kernel-hint` status explanation, `Recent search runs` history drawer in AI Route Lab, `Saved remediation playbooks` table with Copy buttons in Playbooks & Audit, `Friction` column in Links table, `Advisory` column in incident history, `sample_count` badge on Training samples toggle, and window-scoped activity chart loading.
  - `requirements.txt`, `deploy/Caddyfile.example`, `README.md`, `docs/DEPLOYMENT.md`, `docs/API_SPEC.md`, `brain/security_checklist.md`, `PROJECT_HANDOFF_GUIDE.md`: Pinned compatible ranges for direct dependencies, added HTTPS Caddy reverse proxy template, synced loopback-default vs `ZEGA_HOST=0.0.0.0` docs, updated PBKDF2 count to `600,000`, and removed local `G:\` paths and ZetaVPN references from docs.
- **Syntax & Hygiene:** `py_compile` passed on **18 files**; `node --check` passed on `api.js`, `app.js`, `topology.js`; LF check passed; `bash -n install.sh deploy/install.sh` passed.
- **Full Chrome-Enabled Test Suite:** `ZEGA_GUARD_BROWSER_TEST=1 python -B -m unittest discover -s tests -v` ran **42 tests in 71.621s — OK (0 failures, 0 errors, 0 skips)**.
- **New Tests:** `test_password_change_invalidates_other_sessions`, `test_database_prune_enforces_caps`, `test_ai_history_activity_and_containment_labels`, `test_access_metadata_and_remediation_rules_endpoint`, and browser assertions for `#search-history-box`, `#saved-playbooks`, `#use-my-ip`, and `#open-password` dialog.

## Final Full-Stack Audit Verification — 2026-12-20

Re-audited HTML/JS IDs (0 duplicates, 0 missing), XSS sinks (0), CyberGuard hits (0), modal stack/logout cleanup, rate limits, retention scheduling, and local path hygiene.

- **Fixes Applied:**
  - `frontend/assets/js/app.js`: Closed/reset `#password-dialog` and `#password-form` in `showLogin()` and guarded `openCommands()` / `Ctrl+K` against `#password-dialog` and `#confirm-dialog`.
  - `backend/main.py`: Added per-`(user, ip)` rate limit (`5 / 900s`, HTTP `429`) on `POST /api/auth/password`.
  - `backend/zero_trust.py`: Scheduled periodic `self.db.prune()` every 6 hours inside `Access.watch()`.
  - `brain/godfather_masterplan.md` & `brain/requirements.md`: Removed remaining local `G:\ZetaVPN\...` stylesheet paths.
  - `tests/test_core.py`: Expanded `test_protected_routes_require_auth` to **14 routes** (adding `/api/auth/password`, `/api/overview/activity`, `/api/ai/history`, `/api/remediation/rules`) and verified `429` throttling on password change.
- **Verification:** `py_compile` (18 files), `node --check` (3 JS files), LF check, `bash -n install.sh deploy/install.sh` — **OK**. Full Chrome-enabled test suite (`ZEGA_GUARD_BROWSER_TEST=1 python -B -m unittest discover -s tests -v`): **42 tests in 73.185s — OK (0 failures, 0 errors, 0 skips)**.

## Per-Service Zero-Trust Port Isolation & Local Server Discovery — 2026-12-20

- **Per-Service Ports (`protected_ports`):** Added `protected_ports` column and auto-migration to `access_config` (`brain/db_schema.sql`, `backend/database.py`), validated 1–15 unique TCP ports in `Access.policy()` (`backend/zero_trust.py`), passed dynamic ports through `Firewall._desired()` / `_remote_apply()` / `serve()` (`backend/firewall.py`), and added editable input + preset buttons (`2098`, `22`, `5432`, `3306`, `6379`) on Zero-Trust & Telegram (`frontend/index.html`, `zega-guard.css`, `app.js`).
- **Local Server Auto-Detect (`POST /api/topology/discover-local`):** Added `_detect_local_server()` (hostname, local IP route probe, best-effort `ss -tlnH` listening TCP ports) and upsert endpoint (`backend/soc.py`) wired to **Auto-detect this server** in **Edit inventory**.
- **Verification:** `py_compile` (18 files), `node --check` (3 JS files), LF check, `bash -n install.sh deploy/install.sh` — **OK**. Full Chrome-enabled test suite (`ZEGA_GUARD_BROWSER_TEST=1 python -B -m unittest discover -s tests -v`): **44 tests in 76.903s — OK (0 failures, 0 errors, 0 skips)**.
- **New Tests:** `test_per_service_protected_ports_in_firewall_and_access`, `test_discover_local_server_upserts_host`, updated 15-route `401` sweep, and browser checks for `#discover-local` and port preset toggle.

## Extra Log Parsers, Auto-Discovery & Custom Path Scanner — 2026-12-21

- **Parsers & Tailer (`backend/log_parser.py`):** Added UFW/iptables (`[UFW BLOCK]` / `ZEGA_GUARD_LOCK`), Fail2Ban (`Ban <IP>`), and `sudo` auth failure parsers; made `Tailer` thread-safe with dynamic `add_paths()` / `remove_path()` methods.
- **Persistence & Safe Scanner (`brain/db_schema.sql`, `backend/main.py`, `backend/soc.py`):** Added `monitored_paths` table merged with `ZEGA_GUARD_LOG_PATHS` on startup, plus `GET /api/logs/sources`, `POST /api/logs/sources/scan` (rejects relative paths, `/proc`/`/sys`/`/dev`, non-`.log` files, symlinks; bounded to max depth 2 and 25 files), and `DELETE /api/logs/sources`.
- **Installer & UI (`deploy/install.sh`, `frontend/index.html`, `frontend/assets/js/app.js`):** Auto-discovers existing Linux security logs on install; added **Monitor server log path** panel in Live Log Triage with a confirmation warning dialog showing the exact path before scanning.
- **Verification:** `py_compile` (18 files), `node --check` (3 JS files), LF check, `bash -n install.sh deploy/install.sh` — **OK**. Full Chrome-enabled test suite (`ZEGA_GUARD_BROWSER_TEST=1 python -B -m unittest discover -s tests -v`): **46 tests in 108.704s — OK (0 failures, 0 errors, 0 skips)**.
