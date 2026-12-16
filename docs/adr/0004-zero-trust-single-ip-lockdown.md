# ADR 0004: Zero-Trust Single-IP Lockdown
**Decision:** Enforce Single-IP allowlisting at both FastAPI middleware and isolated `CYBERGUARD_LOCK` kernel firewall layers, protected by a 60-second Dead-Man's Switch auto-rollback.
