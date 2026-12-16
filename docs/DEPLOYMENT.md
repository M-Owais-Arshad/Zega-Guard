# Deployment Guide (Linux VPS)

## Install and sign in

1. On Debian or Ubuntu, make Python 3.10+, its venv package, and systemd available. Run `sudo bash deploy/install.sh` from the project checkout. The installer creates the `cyberguard` user and installs under `/opt/cyberguard`.
2. Create the first administrator with `sudo -u cyberguard /opt/cyberguard/.venv/bin/python /opt/cyberguard/run.py --bootstrap-admin admin`. Enter the password at the prompt.
3. Connect through an existing private management path. The service binds to `127.0.0.1:2098` by default. Use a loopback tunnel or an existing HTTPS reverse proxy for remote access.
4. For a reverse proxy, add its exact peer address to `CYBERGUARD_TRUSTED_PROXIES` in `/etc/cyberguard/cyberguard.env`. Configure that proxy to overwrite `X-Forwarded-For` with one verified client address. Restart only `cyberguard.service` after changing CyberGuard settings. The installer leaves existing proxy and firewall policies in place.
5. `CYBERGUARD_LOG_PATHS` lists colon-separated files on Linux. Grant the service user read access only to the intended logs, including after rotation. The watcher starts at the existing end of each file. Upload archived logs through triage to process earlier entries.

## Optional kernel enforcement

- Establish provider-console access and verify the app-only confirmation and rollback flow first.
- The installation starts with `CYBERGUARD_ENFORCE=0`. To enable kernel enforcement in staging, provide both IPv4 and IPv6 iptables tools, set `CYBERGUARD_ENFORCE=1`, and start `cyberguard-firewall.socket`. Restart `cyberguard.service` and select Linux firewall enforcement on the access screen.
- The web service runs without Linux capabilities. The socket is restricted to root and the CyberGuard service group. Its short-lived helper uses `CAP_NET_ADMIN` to manage one marked INPUT jump and the dedicated `CYBERGUARD_LOCK` chain for each IP family. It leaves existing firewall policy in effect for allowed traffic.
- `CYBERGUARD_PORTS` defaults to `2098`. A loopback reverse proxy must rely on the application allowlist for remote client IP enforcement. Add a port only when it is dedicated to or explicitly reserved for the intended policy.
- Run CLI recovery from the provider console as the service user so SQLite sidecar files retain the normal owner. Use `sudo -u cyberguard cyberguard-cli status`, `sudo -u cyberguard cyberguard-cli unlock`, or `sudo -u cyberguard cyberguard-cli allow <IP>`. The service user can read the root-owned settings file.
- If the firewall helper socket is unavailable, run `sudo cyberguard-cli unlock` from the provider console. The root invocation can reach the dedicated firewall chain directly.

## Staging acceptance

Verify application access from an allowed address and rejection from a second address. Check confirmation, timeout rollback, Telegram recovery with a private admin chat, and console recovery. Inspect existing services and firewall rules before and after the run. Measure idle process RSS and CPU after activity settles and record the environment and observation period. The targets are below 45 MB RSS and below 0.5% CPU. The unit independently caps memory at 128 MB and CPU at 15%.
