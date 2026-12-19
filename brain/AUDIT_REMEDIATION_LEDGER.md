# Zega Guard — 3-Audit Consolidated Remediation Ledger

**Date:** 2026-12-19  
**Source Audits:** Consolidated from 3 independent 16-lens cold-start audits (baseline scores: 61/100, 73/100, 59/100)  
**Verification:** See [docs/VERIFICATION.md](../docs/VERIFICATION.md)

| ID | Severity | Finding | File(s) | Status | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| AUD-B1 | BLOCKER | `db.connect().execute(...)` AttributeError on fresh/repeat VPS install | `deploy/install.sh` | FIXED | Fixed to `with db.connect() as conn:` + tested in `test_deploy.py` |
| AUD-B2 | BLOCKER | Missing `cd "$TARGET_DIR"` / `PYTHONPATH` in `su -s /bin/sh cyberguard -c` | `deploy/install.sh` | FIXED | Added `cd` + `PYTHONPATH` + tested in `test_deploy.py` |
| AUD-C1 | CRITICAL | Shell injection & `/proc` argv password leak in `su -c` bootstrap | `deploy/install.sh` | FIXED | Credentials piped via stdin JSON + tested in `test_deploy.py` |
| AUD-H1 | HIGH | Plaintext `bot_token` stored in SQLite | `backend/telegram_bot.py`, `backend/remediation.py` | FIXED | Authenticated HMAC-SHA256 stream cipher (`enc:v1:...`, `data/.secret.key` `0600`) |
| AUD-H2 | HIGH | Global 150-attempt login rate-limit DoS | `backend/auth.py` | FIXED | Removed global ceiling; per-IP window (`max_keys=2048`) |
| AUD-H3 | HIGH | `Access.watch()` thread could die on `ValueError`/`JSONDecodeError` | `backend/zero_trust.py` | FIXED | Broadened `except Exception:` with retry backoff |
| AUD-H4 | HIGH | Multi-hop `X-Forwarded-For` lockout + CIDR crash in `CYBERGUARD_TRUSTED_PROXIES` | `backend/zero_trust.py`, `backend/main.py` | FIXED | Right-to-left untrusted hop parser + `ip_network` parsing |
| AUD-H5 | HIGH | `Firewall` helper disabled by shared `CYBERGUARD_ENFORCE=0` env | `deploy/cyberguard-firewall@.service` | FIXED | Added `Environment=CYBERGUARD_ENFORCE=1` after `EnvironmentFile` |
| AUD-H6 | HIGH | `SO_PEERCRED` defense-in-depth & socket timeout in `firewall.serve()` | `backend/firewall.py` | FIXED | Added Linux `SO_PEERCRED` check + `5s` socket timeout |
| AUD-H7 | HIGH | Brittle `shlex.split` on unrelated host `iptables` rules + stderr drop | `backend/firewall.py` | FIXED | Guarded `shlex.split`, safe `-j` lookup, stderr warning |
| AUD-H8 | HIGH | SQLite `BEGIN IMMEDIATE` held across 35s firewall socket I/O | `backend/zero_trust.py`, `backend/firewall.py` | FIXED | Commit DB first, apply firewall outside lock, fast compensating rollback |
| AUD-H9 | HIGH | Unbounded `time.time_ns()` auth incident DB flood + raw username | `backend/main.py` | FIXED | Per-minute `(event_type, ip, bucket)` dedup; dropped raw username |
| AUD-H10 | HIGH | Double-URL-encoding bypass (`%252e%252e%252f`) & thread-unsafe `_burst()` | `backend/log_parser.py` | FIXED | `_unquote_deep()` (3 rounds) + `threading.Lock` + 4096 LRU cap |
| AUD-H11 | HIGH | SSH regex IP/event spoofing via crafted username | `backend/log_parser.py` | FIXED | Greedy `.* from (?P<ip>\S+) port \d+` + `SSH_ACCEPTED` priority |
| AUD-H12 | HIGH | Ephemeral `Detector()` per upload broke cross-upload burst detection | `backend/main.py`, `backend/soc.py` | FIXED | Shared `app.state.detector` |
| AUD-H13 | HIGH | Plaintext `0.0.0.0` default, unvalidated env vars, auto UFW open, root CLI hint | `deploy/install.sh` | FIXED | Default `127.0.0.1`, IP/port validator, opt-in `ZEGA_OPEN_UFW=1`, `sudo -u cyberguard` |
| AUD-H14 | HIGH | Telegram `bot_token` leaked in `__cause__` & killable `run()` thread | `backend/telegram_bot.py` | FIXED | `from None` + `self.config()` inside `try` catching `sqlite3.Error`/`AttributeError` |
| AUD-H15 | HIGH | Telegram clock-skew drop (`0 <= delta <= 120`) & `bool` timestamp & sample leak | `backend/telegram_bot.py` | FIXED | `-15 <= delta <= 120`, `type(timestamp) is int`, `hmac.compare_digest`, `source_kind<>'sample'` |
| AUD-M1 | MEDIUM | Missing `role == "admin"` check & PBKDF2 below baseline | `backend/auth.py` | FIXED | Role check + `ITERATIONS = 310_000` + bounded `verify_password()` |
| AUD-M2 | MEDIUM | Missing security headers on 403/413/422/503 responses | `backend/main.py` | FIXED | `_security_headers()` applied across all middleware & exception paths |
| AUD-M3 | MEDIUM | Lifespan only caught `RuntimeError`; DB handler only `OperationalError` | `backend/main.py` | FIXED | Catch `(RuntimeError, OSError, sqlite3.Error)` & `sqlite3.Error` |
| AUD-M4 | MEDIUM | Feb 29 leap-year crash in syslog `_timestamp()` | `backend/log_parser.py` | FIXED | Leap-year fallback parsing |
| AUD-M5 | MEDIUM | Hardcoded port `2098` in UFW advisory | `backend/remediation.py` | FIXED | Reads `CYBERGUARD_PORT` / first `CYBERGUARD_PORTS` |
| AUD-M6 | MEDIUM | Missing secondary SQLite indexes & POSIX sidecar/parent modes | `brain/db_schema.sql`, `backend/database.py` | FIXED | 5 indexes + `0700` parent + `0600` `-wal`/`-shm` |
| AUD-M7 | MEDIUM | A\* dead-end pruning (`h=0`) & duplicate `self.reverse` entries | `backend/ai_search.py` | FIXED | Skip unreachable neighbors + deduplicate reverse list |
| AUD-M8 | MEDIUM | Empty `CYBERGUARD_PORTS=""` import crash | `backend/firewall.py` | FIXED | Safe default `"2098"` |
| AUD-M9 | MEDIUM | CLI overwrites caller env vars & `db.path.is_file()` outside `try` | `bin/cyberguard-cli` | FIXED | `os.environ.setdefault` + moved inside `try/except` |
| AUD-L1 | LOW | Logout fails to clear local token on unreachable server | `frontend/assets/js/app.js` | FIXED | `try/finally` clears token |
| AUD-L2 | LOW | `topology.js` unclamped `fit()` scale & `exitPoint()` div-by-zero | `frontend/assets/js/topology.js` | FIXED | `Math.max(0.12, ...)` + zero-denom guard |
| AUD-L3 | LOW | Missing `LICENSE`, `.env.example`, GitHub Actions CI | Repo root, `.github/workflows/ci.yml` | FIXED | MIT `LICENSE`, `.env.example`, `ci.yml` |
| AUD-L4 | LOW | False-green `test_deploy.py` & missing regression tests | `tests/*.py` | FIXED | Added installer, spoof, encoding, skew, encryption, headers tests |
| AUD-V2-1 | CRITICAL | `_check_peer_credentials()` `O_NONBLOCK`/fd leak regression on Unix sockets | `backend/firewall.py` | FIXED | Replaced with `_read_policy_line()` using `with sock:` + `sock.makefile("rb")` + `settimeout(None)` + `Firewall(enabled=True)` |
| AUD-V2-2 | HIGH | `EnvironmentFile=` overrides `Environment=CYBERGUARD_ENFORCE=1` in systemd | `deploy/cyberguard-firewall@.service` | FIXED | Removed `Environment=CYBERGUARD_ENFORCE=1`; `serve()` enforces `enabled=True` directly |
| AUD-V2-3 | HIGH | CI ran `bash -n` on Python script `bin/cyberguard-cli` | `.github/workflows/ci.yml` | FIXED | Moved `bin/cyberguard-cli` to `python -m py_compile` |
| AUD-V2-4 | MEDIUM | Installer passed admin password in `sys.argv[2]` + unbracketed IPv6 URLs + redundant pip upgrade | `deploy/install.sh` | FIXED | Uses subshell env vars into stdin JSON, brackets IPv6 literals, drops `pip install --upgrade pip` |
| AUD-V2-5 | MEDIUM | Telegram `.secret.key` non-atomic creation & shared enc/mac key | `backend/telegram_bot.py` | FIXED | `_KEY_LOCK`, `O_CREAT \| O_EXCL`, optional `CYBERGUARD_KEY_FILE`, HMAC-SHA256 domain-separated subkeys |
| AUD-V2-6 | MEDIUM | `Access.set()`/`rollback()` concurrent apply race & missing rollback audit row | `backend/zero_trust.py` | FIXED | Added `self._policy_lock` + `access.firewall_rollback` audit event |
| AUD-V2-7 | LOW | PBKDF2 below OWASP 600k baseline | `backend/auth.py` | FIXED | Raised `ITERATIONS = 600_000` |
| AUD-V2-8 | LOW | Shared burst LRU evicted SSH tracking during web scans | `backend/log_parser.py` | FIXED | Split into `ssh_windows` and `web_windows` (4096 cap each) |
| AUD-V2-9 | LOW | `/api/ai/compare` SVG highlighted BFS instead of A\* & local `file:///g:/...` links | `backend/soc.py`, `PROJECT_HANDOFF_GUIDE.md`, `AGENTS.md` | FIXED | Highlights optimal A\* path when found; converted links to relative paths |
| AUD-UI-1 | HIGH | Invisible `#topology-editor` modal feedback behind top layer | `frontend/index.html`, `frontend/assets/js/app.js`, `cyberguard.css` | FIXED | Added `#topology-message` inside `#topology-editor` and wired all modal forms/actions to it |
| AUD-UI-2 | HIGH | Missing Row-1 divider in every table (`tr + tr, thead`) | `frontend/assets/css/cyberguard.css` | FIXED | Changed to `thead, tbody tr { border-bottom: 1px solid var(--line); }` |
| AUD-UI-3 | HIGH | Stale 401 token wipe & timeout misreported as offline in `api()` | `frontend/assets/js/api.js` | FIXED | Added `signal` support, timeout vs offline distinction, `204`/non-JSON guard, and stale-401 check |
| AUD-UI-4 | HIGH | Async race conditions in `show()`, `overview()`, `openIncident()`, `audit()`, `loadAssetEvidence()` | `frontend/assets/js/app.js` | FIXED | Added request-sequence guards + `AbortController` cancellation + parallel `overview()`/`loadActivity()` |
| AUD-UI-5 | HIGH | Logout/`showLogin()` leaked in-memory state & unsaved `#telegram-form` secrets | `frontend/assets/js/app.js` | FIXED | Clears state, resets forms/placeholders, clears toasts/timers, resets `.skip` href |
| AUD-UI-6 | HIGH | Dead-Man's Switch re-enabled `#confirm-access` at `0s` & stopped polling off-view | `frontend/assets/js/app.js` | FIXED | `listen()` re-runs `countdown()`, polls across all views when `state.pending`, 3s expiry backoff |
| AUD-UI-7 | HIGH | WCAG 1.4.11 non-text border contrast failures (<3:1) | `frontend/assets/css/cyberguard.css`, `topology.js` | FIXED | Raised `--line`, control/card/dialog/track/edge contrast above 3:1 |
| AUD-UI-8 | HIGH | Mobile drawer focus escape & polite error announcements | `frontend/assets/js/app.js` | FIXED | `section.inert = open`, dynamic `--topbar-h`, `role="alert"` on errors |
| AUD-UI-9 | MEDIUM | `#topbar-lockdown` hidden on mobile (`<= 730px`) & sticky action column mismatch | `frontend/assets/css/cyberguard.css` | FIXED | Kept `#topbar-lockdown` visible; added `z-index: 1`, separator, and `heading-surface` on `th:last-child` |
| AUD-UI-10 | MEDIUM | Legacy `CyberGuard` brand strings & missing favicon (404) | `api.js`, `app.js`, `remediation.py`, `main.py`, `index.html` | FIXED | Renamed to `Zega Guard` / `zega-guard-report.*`, inline SVG favicon + `/favicon.ico` 204 |
| AUD-UI-11 | MEDIUM | Unconfirmed link delete & native `window.confirm()` dialogs | `frontend/index.html`, `frontend/assets/js/app.js` | FIXED | Added styled `#confirm-dialog` for host delete, link delete, and topology reset |
| AUD-UI-12 | MEDIUM | Missing Telegram clear-token button & raw log copy button | `frontend/index.html`, `frontend/assets/js/app.js` | FIXED | Added `#clear-telegram-token`, `#copy-raw`, `backup_ip`, `webhook_active`, `row.details` filter |
| AUD-UI-13 | MEDIUM | Topology wheel/pinch zoom, bidirectional edge overlap, `dpr` resize, `O(N³)` alloc | `frontend/assets/js/topology.js` | FIXED | Added wheel/pinch zoom, curved `bidi` edges, `dpr` check, `destroy()`, `--mono` badge font |
| AUD-UI-14 | LOW | Off-by-one pagination, pre-login intervals, no URL hash routing | `frontend/assets/js/app.js` | FIXED | `limit=pageSize+1` pagination, timers started in `enter()`, `#view` hash routing |
| AUD-UI-15 | LOW | Missing `X-Frame-Options`, `form-action 'self'`, static asset caching, HTML report CSP | `backend/main.py`, `backend/remediation.py` | FIXED | Added headers + `public, max-age=300` for `/assets/*` + `<meta CSP>` in HTML exports |
| AUD-UI-16 | LOW | Missing `<noscript>`, `<header class="topbar">`, toast stack, print/forced-colors CSS | `frontend/index.html`, `cyberguard.css`, `app.js` | FIXED | Added all four and removed dead CSS selectors (`#source-count`, `.graph-legend`) |
| AUD-UI-17 | LOW | E2E blind spots (404 check, XSS payload, mobile all-views, modal message) | `tests/test_browser.py` | FIXED | Added 404, XSS, `#topbar-lockdown`, `#topology-message`, and 375px all-view assertions |
| AUD-O1 | OPEN | Linux VPS staging gates (`P5-02`, `P5-06`, `P5-07`) | Live VPS | OPEN | Requires authorized Debian/Ubuntu VPS + live Telegram bot |
