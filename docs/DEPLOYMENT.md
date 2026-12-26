# Deployment Guide (Linux VPS)

## Install and sign in

1. On Debian or Ubuntu, make Python 3.10+, its venv package, and systemd available. Run `sudo bash install.sh` from the project checkout. The installer creates the `zega-guard` user, installs under `/opt/zega-guard`, and bootstraps the initial administrator automatically (printing the generated password once if none exists).
2. Connect to the printed VPS portal URL. The direct VPS installer binds to `0.0.0.0:2098` (`ZEGA_OPEN_UFW=1`) for immediate onboarding so you can log in and activate Zero-Trust Single-IP Lockdown within 60 seconds. For TLS reverse-proxy deployments (see [deploy/Caddyfile.example](../deploy/Caddyfile.example)), run `sudo ZEGA_HOST=127.0.0.1 ZEGA_OPEN_UFW=0 bash install.sh`.
3. For a reverse proxy, add its exact peer address to `ZEGA_GUARD_TRUSTED_PROXIES` in `/etc/zega-guard/zega-guard.env`. Configure that proxy to overwrite `X-Forwarded-For` with one verified client address. Restart only `zega-guard.service` after changing Zega Guard settings. The installer leaves existing proxy and firewall policies in place.
4. `ZEGA_GUARD_LOG_PATHS` lists colon-separated files on Linux. Grant the service user read access only to the intended logs, including after rotation. The watcher starts at the existing end of each file. Upload archived logs through triage to process earlier entries.

## Optional kernel enforcement

- Establish provider-console access and verify the app-only confirmation and rollback flow first.
- The direct VPS installer sets `ZEGA_GUARD_ENFORCE=1` by default (override with `ZEGA_ENFORCE=0` if you want app-only mode). To manage kernel enforcement manually, provide both IPv4 and IPv6 iptables tools, ensure `zega-guard-firewall.socket` is active, restart `zega-guard.service`, and select Linux firewall enforcement on the access screen.
- The web service runs without Linux capabilities. The socket is restricted to root and the Zega Guard service group. Its short-lived helper uses `CAP_NET_ADMIN` to manage one marked INPUT jump and the dedicated `ZEGA_GUARD_LOCK` chain for each IP family. It leaves existing firewall policy in effect for allowed traffic.
- `ZEGA_GUARD_PORTS` defaults to `2098`. A loopback reverse proxy must rely on the application allowlist for remote client IP enforcement. Add a port only when it is dedicated to or explicitly reserved for the intended policy.
- Run CLI recovery from the provider console as the service user so SQLite sidecar files retain the normal owner. Use `sudo -u zega-guard zega-cli status`, `sudo -u zega-guard zega-cli unlock`, or `sudo -u zega-guard zega-cli allow <IP>`. The service user can read the root-owned settings file.
- If the firewall helper socket is unavailable, run `sudo zega-cli unlock` from the provider console. The root invocation can reach the dedicated firewall chain directly.

## Staging acceptance

Verify application access from an allowed address and rejection from a second address. Check confirmation, timeout rollback, Telegram recovery with a private admin chat, and console recovery. Inspect existing services and firewall rules before and after the run. Measure idle process RSS and CPU after activity settles and record the environment and observation period. The targets are below 45 MB RSS and below 0.5% CPU. The unit independently caps memory at 128 MB and CPU at 15%.
