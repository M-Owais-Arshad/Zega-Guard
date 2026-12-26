# ADR 0001: Stack & Idle-Friendly Isolation
**Decision:** FastAPI + SQLite WAL + Build-Free Stealth Carbon SPA in `/opt/zega-guard` on port `2098`, capped by systemd (`MemoryMax=128M`, `CPUQuota=15%`, `Nice=10`).
