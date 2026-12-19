# Security Architecture

- PBKDF2-HMAC-SHA256 (`>= 200,000` iterations) for Dashboard Admin & Telegram Bot passwords.
- Zero-Trust Single-IP Lockdown middleware + optional `ZEGA_GUARD_LOCK` kernel firewall.
- 60s Dead-Man's Switch auto-rollback on lockdown activation.
- Outbound Telegram Bot strictly ignores non-admin `chat_id`s silently.
