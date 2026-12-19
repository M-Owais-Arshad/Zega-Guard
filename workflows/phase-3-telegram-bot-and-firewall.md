# Phase 3: Outbound Silent Telegram Bot & Firewall Controller

Track acceptance and closure in the [P3 ledger](../brain/PROGRESS_LEDGER.md#p3--telegram-recovery-firewall-remediation-and-reports) under [Rule 04](../rules/04-progress-ledger.md).

1. Implement `backend/telegram_bot.py` (blocking long-poll daemon, strict silent-ignore for non-admin `chat_id`, Dashboard-configured username/password `/login`, `/allow <ip>`, `/unlock`, `/status`).
2. Implement `backend/firewall.py` (isolated `ZEGA_GUARD_LOCK` chain / `ufw` enforcer + advisory command generator) and `backend/remediation.py` (iptables/netsh/AWS SG + HTML/JSON report export).
3. Wire `/api/telegram/*`, `/api/audit`, `/api/reports/export` and verify silent-ignore & rollback tests.
