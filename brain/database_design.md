# Database Design

- Engine: SQLite 3 with `PRAGMA journal_mode = WAL` and `PRAGMA foreign_keys = ON`.
- File path: `data/cyberguard.db` (created with `0600` permissions on Linux).
- Full DDL: `brain/db_schema.sql`.
