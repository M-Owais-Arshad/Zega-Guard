# REST API Specification

The service exposes same-origin JSON endpoints under `/api`. Send a bearer token with every route except health and login. Sessions are bound to the normalized client IP and expire after eight hours. A Linux reverse proxy must be explicitly trusted and replace `X-Forwarded-For` with one verified address.

Errors return `{"detail":"message"}`. Request validation returns 422 with input field locations and validation types. Typical errors use 400 for invalid values, 401 for credentials or sessions, 403 for access policy, 404 for missing records, 409 for conflicts, 413 for request size, 429 for throttling, and 502 or 503 for failed integrations. JSON request bodies are limited to 2 MB.

| Method and route | Request | Successful result |
| --- | --- | --- |
| GET `/api/system/health` | None | Status |
| POST `/api/auth/login` | `username`, `password` | `token`, `expires_at`, `username`, `role` |
| POST `/api/auth/logout` | None | `ok` |
| POST `/api/auth/password` | `current_password`, `new_password` (12–256 chars) | `ok` (revokes other sessions) |
| GET `/api/auth/me` | None | `username`, `role` |
| GET `/api/access/config` | None | Access fields, `pending_confirm_until`, `updated_at`, `client_ip`, `kernel_enforce_available` |
| PUT `/api/access/config` | `lockdown_enabled`, optional `whitelist_ip`, `backup_ip`, `enforce_kernel`, `protected_ports` | Updated policy and confirmation version |
| POST `/api/access/confirm` | Current `updated_at` from an allowed IP | Confirmed policy |
| POST `/api/access/rollback` | None | Restored previous policy |
| GET `/api/overview` | None | Operational incident and open counts, separate sample count, host and link counts, recent incidents, access status, monitored logs |
| GET `/api/overview/activity` | Optional `hours` (`24` or `168`) | Up to 2,000 operational incident timestamps & severities for the selected window |
| GET `/api/incidents` | Optional `severity`, `status`, `scope`, `q`, `limit`, `offset` | Array of incidents, newest ID first |
| GET `/api/incidents/{id}` | None | Incident, matched target host if unique and active, and recent response history |
| POST `/api/logs/ingest` | `filename`, `content` as JSON text | Counts for `inserted`, `skipped`, and `duplicates` |
| GET `/api/logs/sources` | None | Current monitored log `sources` (with live status/offset) and persisted `custom_paths` |
| POST `/api/logs/sources/scan` | `path` (absolute `.log` file or folder) | Safely discovers readable `.log` files (max depth 2, cap 25) and attaches them to live tailing |
| DELETE `/api/logs/sources` | `path` query parameter | Removes a custom monitored path from persistence and live tailing |
| POST `/api/logs/sample/{name}` | Bundled fixture name | Sample import counts |
| POST `/api/ai/auto-triage` | Optional `scope` query parameter | Read-only recommendations for up to 50 new incidents, with rationale and target mapping |
| POST `/api/incidents/{id}/respond` | `status`, optional `advisory` and `note` | Incident ID, status, and optional advisory guidance |
| GET `/api/topology/hosts` | None | `hosts` and escaped `svg` |
| POST `/api/topology/hosts` | Host fields | Created host (201) |
| PUT / DELETE `/api/topology/hosts/{id}` | Host fields for PUT | Updated host or `ok` |
| GET `/api/topology/links` | None | Array of links |
| POST `/api/topology/links` | Link fields | Created link (201) |
| PUT / DELETE `/api/topology/links/{id}` | Link fields for PUT | Updated link or `ok` |
| POST `/api/topology/reset` | None | `ok` |
| POST `/api/topology/discover-local` | None | Upserts the local server host with hostname, detected IP, and listening TCP ports |
| POST `/api/ai/search` | `start_host`, `goal_host`, `algorithm`, optional `radius` | Single result in `results`, `blast_radius`, and `svg` |
| POST `/api/ai/compare` | `start_host`, `goal_host`, optional `radius` | Four algorithm results, blast radius, and SVG |
| GET `/api/ai/history` | None | Latest 20 persisted `search_runs` rows |
| POST `/api/ai/containment` | `start_host`, `goal_host` | Baseline effort and ranked single-host or single-link isolation options (with readable `label`) |
| GET `/api/telegram/config` | None | Public settings with `bot_token_masked` and `password_set` |
| PUT `/api/telegram/config` | `enabled`, `admin_chat_id`, `bot_username`, optional `token`, `password`, and `session_ttl_minutes` | Public settings |
| POST `/api/telegram/test` | None | `ok`, `bot_username`, and `webhook_active` |
| GET `/api/audit` | Optional `limit`, `offset` | Audit records, newest ID first |
| GET `/api/remediation/rules` | None | Latest 50 saved `firewall_rules` entries |
| GET `/api/reports/export` | `format=json` or `format=html` | Download containing up to 200 incidents and 200 guidance entries |

## Field conventions

- The interactive topology client in `frontend/assets/js/topology.js` uses the saved host and link records. The inspector queries existing incident records by asset name and IP, then checks exact matches in the returned fields.
- Hosts use `name`, `ip`, `role`, `cvss_score` (0–10), `x`, `y`, and `is_isolated`. Host renames update dependent links. Host deletion removes dependent links.
- Links use `source_host`, `target_host`, `port`, `protocol` (`TCP` or `UDP`), `friction` (0–1000), and `is_blocked`. Each directed host pair supports one link. The saved topology is capped at 120 hosts and 400 links.
- Search algorithms are `bfs`, `dfs`, `ucs`, and `astar`. Results include `found`, `path`, `hops`, `total_cost`, `nodes_expanded`, `traversal_order`, and `execution_time_ms`. Unreachable routes have an empty path and null hop count and cost.
- Incident status values are `New`, `Investigating`, and `Resolved`. Severity values are `Normal`, `Suspicious`, and `High Risk`. Advisory values are `iptables`, `ufw`, `netsh`, and `aws`. Listing limits range from 1 to 200 and default to 50.
- Ingest supports `.log`, `.csv`, and `.json`. Structured rows require `source_ip`. Supported optional fields are `timestamp`, `event_type`, `target_host`, `path`, `status`, and `user_agent`.
- Incident source types are `live`, `upload`, `system`, `sample`, and `legacy`. The incident list defaults to `scope=all` for existing clients. `scope=operations` excludes samples and `scope=sample` selects training data. Overview and reports use operational data. Use `q` for a literal substring of the event type, IP, target host, or log name.
- Access timestamps and search timestamps use ISO 8601. A protected change starts a 60-second confirmation window. A primary IP is required with lockdown. An optional backup IP is an explicit second allowed address. Kernel enforcement requires the Linux service to be provisioned and enabled for it.
- Telegram blank credentials should be omitted on normal updates so stored values are retained. An empty token explicitly clears a stored token when disabling the integration. The recovery session TTL defaults to 15 minutes and is capped at 15.
