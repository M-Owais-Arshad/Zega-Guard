# Rule 02: Resource Isolation & Idle-Friendly VPS Execution

1. **Idle Footprint Target:** `< 45 MB` RSS memory, `< 0.5%` CPU when idle.
2. **Process Isolation:**
   - Dedicated Python virtualenv (`/opt/zega-guard/.venv`).
   - Dedicated `systemd` service (`zega-guard.service`) with `MemoryMax=128M`, `CPUQuota=15%`, `Nice=10`, `IOSchedulingClass=idle`, `PrivateTmp=true`, `ProtectSystem=strict`.
   - Dedicated port `2098` (avoids ZetaVPN `2096`, nginx `80/443`, SSH `22`).
3. **Non-Intrusive Background Workers:**
   - **Log Watcher:** Seek-offset incremental tailing every 5 seconds (never re-read entire log files).
   - **Telegram Poller:** Blocking HTTPS long-polling (`timeout=25`) using `urllib.request` in a single daemon thread (0% CPU while waiting).
   - **Dead-Man's Switch:** Sleeps on `threading.Event.wait(60)` (0% CPU).
4. **Host Coexistence:** Never restart `nginx`, `xray`, `sing-box`, or `sshd`, and never run `iptables -F` or `ufw --force reset`. Manage only Zega Guard's dedicated firewall rules/chain.
