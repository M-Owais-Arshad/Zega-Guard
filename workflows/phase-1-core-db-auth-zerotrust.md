# Phase 1: Core DB, Auth & Zero-Trust Middleware

Track acceptance and closure in the [P1 ledger](../brain/PROGRESS_LEDGER.md#p1--core-database-authentication-and-access-middleware) under [Rule 04](../rules/04-progress-ledger.md).

1. Implement `backend/database.py` (SQLite WAL + `brain/db_schema.sql` + default enterprise topology seed).
2. Implement `backend/auth.py` (PBKDF2-HMAC-SHA256 admin login + bearer session tokens).
3. Implement `backend/zero_trust.py` (Single-IP allowlist middleware + 60s Dead-Man's Switch auto-rollback).
4. Implement `backend/main.py` core app + auth/access routes and verify with unit tests.
