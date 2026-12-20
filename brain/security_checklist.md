# Security Checklist

- [x] PBKDF2-HMAC-SHA256 hashing (`600,000` iterations, bounded verify) on all stored passwords
- [x] Authenticated encryption (`enc:v1:...`, `data/.secret.key` `0600`) for Telegram `bot_token` at rest
- [x] Masked Telegram token in `GET /api/telegram/config` and `from None` exception scrubbing
- [x] Silent drop on non-admin / non-private Telegram `chat_id` + `-15s` clock-skew tolerance
- [x] Per-IP rate limiting on `/api/auth/login` and Telegram `/login` (no global DoS ceiling)
- [x] Parameterized SQL queries only + secondary indexes + `0600` DB/WAL/SHM permissions
- [x] HTML/SVG output escaping + CSP & security headers on 403/413/422/503 responses
- [x] Safe stdin JSON admin bootstrap in `deploy/install.sh` (zero shell injection)
