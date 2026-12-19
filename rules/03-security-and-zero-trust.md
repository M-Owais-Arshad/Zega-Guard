# Rule 03: Security, Zero-Trust Lockdown & Silent Telegram Bot

1. **Password & Credential Storage:**
   - Admin dashboard passwords and Telegram Bot login passwords MUST be hashed with PBKDF2-HMAC-SHA256 (`>= 200,000` iterations) + random 16-byte salt. Never store plaintext passwords.
   - Telegram Bot token is stored encrypted/protected in SQLite with `0600` DB file permissions; API responses mask the token (`***1234`).
2. **Zero-Trust Single-IP Lockdown:**
   - Application-layer FastAPI middleware blocks any non-whitelisted IP (except loopback `127.0.0.1`/`::1` for local CLI/health) with HTTP `403` and logs an `Unauthorized Access` incident.
   - Kernel-layer (`ZEGA_GUARD_ENFORCE=1` on Linux) manages `ZEGA_GUARD_LOCK` chain / `ufw` allowlist for the whitelisted IP(s) on protected ports.
   - Every lockdown activation triggers a **60-second Dead-Man's Switch** auto-rollback unless confirmed via `POST /api/access/confirm`.
3. **Telegram Bot Strict Admin-Only Silent Mode:**
   - Only `str(msg["chat"]["id"]) == str(admin_chat_id)` is processed.
   - Any other `chat_id` sending `/start`, `/help`, or any text MUST receive **zero response** (no error message, no reply, silent drop).
   - Admin must authenticate with their **Dashboard-configured Bot Username + Password** (`/login <user> <pass>`) before `/allow <ip>`, `/unlock`, `/status`, or `/incidents` execute.
