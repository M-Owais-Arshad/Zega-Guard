# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `v1.x` (`main`) | Yes |

## Security Architecture

Zega Guard is designed around defense-in-depth and minimal runtime privilege:

- **Authentication & Password Storage:** PBKDF2-HMAC-SHA256 with `600,000` iterations, unique 16-byte random salt per user, dummy-hash constant-time verification for unknown usernames, and per-IP login rate limiting (automatically reset after valid authentication).
- **Session Management:** Random 256-bit Bearer tokens stored exclusively as SHA-256 hashes in SQLite (`WAL` mode, `0600` permissions, `busy_timeout = 5000`). Sessions expire after 8 hours and are bound to `client_ip` (except explicit authenticated manual rollback during an active 60-second pending confirmation window).
- **Privilege Separation:** The FastAPI web worker runs as the unprivileged `zega-guard` system user with an empty `CapabilityBoundingSet`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `UMask=0077`, and strict cgroup limits (`MemoryMax=128M`, `CPUQuota=15%`). Kernel firewall mutations run through a separate short-lived systemd socket helper (`CAP_NET_ADMIN` only) verified via Linux `SO_PEERCRED` UID/GID checks.
- **Zero-Trust Single-IP Lockdown:** Dedicated `ZEGA_GUARD_LOCK` chain per IP family (`iptables` / `ip6tables`) applied via `iptables-restore --noflush` with dual-stack failure rollback. Supports both per-service TCP port lists and full server lockdown (`all` ports) while preserving loopback, `ESTABLISHED,RELATED`, and IPv6 `ipv6-icmp` recovery paths.
- **Proxy Verification (Fail-Closed):** Reverse-proxy forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) are ignored from untrusted peers; loopback requests carrying proxy headers without an explicit `ZEGA_GUARD_TRUSTED_PROXIES` allowlist fail closed (`403`) to prevent silent lockdown bypass.
- **Dead-Man's Switch & Silent Telegram Recovery:** Every lockdown change starts a 60-second confirmation window with automatic rollback. Telegram bot tokens are encrypted at rest (`0600` key created with `O_CREAT | O_EXCL`) using domain-separated HMAC subkeys (`enc:v1` / `mac:v1`). Non-admin Telegram Chat IDs and group messages are silently ignored, and login/password messages are deleted best-effort from Telegram chat history.
- **Web & Log Parsing Hardening:** Strict Content Security Policy (`default-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, zero `innerHTML`/DOM-XSS sinks in the vanilla JS SPA, recursive `unquote_plus` + SQL comment normalization against payload obfuscation, and bounded inode-tracked log tailing (`16 KB` max line, `256 KB` chunk cap).

## Reporting a Vulnerability

If you discover a security vulnerability in Zega Guard, please open a private security advisory on GitHub (`Security -> Advisories -> Report a vulnerability`) rather than posting exploit details in a public issue. Include reproduction steps, affected version/commit, and expected vs. observed behavior.
