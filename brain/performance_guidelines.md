# Performance & Idle Resource Guidelines

- **Memory Target:** `< 45 MB` RSS idle (`MemoryMax=128M` in systemd).
- **CPU Target:** `< 0.5%` idle (`CPUQuota=15%`, `Nice=10`).
- **Log Tailing:** Incremental byte-offset seek every `5s` (never re-read whole logs).
- **Telegram Polling:** Blocking HTTP long-poll (`timeout=25s`) so thread sleeps in kernel `recv()`.
- **Frontend:** Zero `npm`, zero `backdrop-filter` on permanent surfaces, zero CDN fetches.
