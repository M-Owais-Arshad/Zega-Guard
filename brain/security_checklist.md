# Security Checklist

- [ ] PBKDF2 hashing on all stored passwords
- [ ] Masked Telegram token in `GET /api/telegram/config`
- [ ] Silent drop on non-admin Telegram `chat_id`
- [ ] Rate limiting on `/api/auth/login` and Telegram `/login`
- [ ] Parameterized SQL queries only
- [ ] HTML/SVG output escaping
