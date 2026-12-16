# Threat Model

- **Brute-Force / Scanner Floods:** Detected by `log_parser.py` sliding window & signature matching.
- **Total Inbound Lockout:** Mitigated by 60s Dead-Man's Switch + Outbound Telegram Recovery Bot + `cyberguard-cli unlock`.
- **Unauthorized Telegram Commands:** Mitigated by exact `admin_chat_id` silent-ignore + Dashboard-set Username/Password `/login`.
- **Host Service Interference:** Mitigated by port `2098`, `.venv`, `systemd` cgroup limits, and isolated `CYBERGUARD_LOCK` chain.
