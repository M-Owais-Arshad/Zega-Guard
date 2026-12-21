-- Zega Guard Enterprise SQLite Schema (WAL Mode)

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    client_ip TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    ip TEXT NOT NULL,
    role TEXT NOT NULL,
    cvss_score REAL NOT NULL DEFAULT 5.0,
    x INTEGER NOT NULL DEFAULT 100,
    y INTEGER NOT NULL DEFAULT 100,
    is_isolated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_host TEXT NOT NULL,
    target_host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    friction INTEGER NOT NULL DEFAULT 1,
    is_blocked INTEGER NOT NULL DEFAULT 0,
    UNIQUE(source_host, target_host)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uid TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    target_host TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'New',
    source_log TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'legacy',
    raw_line TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS search_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    start_host TEXT NOT NULL,
    goal_host TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    path_json TEXT NOT NULL,
    hops INTEGER NOT NULL,
    total_cost REAL NOT NULL,
    nodes_expanded INTEGER NOT NULL,
    execution_time_ms REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS access_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    lockdown_enabled INTEGER NOT NULL DEFAULT 0,
    whitelist_ip TEXT NOT NULL DEFAULT '',
    backup_ip TEXT NOT NULL DEFAULT '',
    enforce_kernel INTEGER NOT NULL DEFAULT 0,
    protected_ports TEXT NOT NULL DEFAULT '2098',
    pending_confirm_until TEXT DEFAULT NULL,
    pending_previous_json TEXT DEFAULT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telegram_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    bot_token TEXT NOT NULL DEFAULT '',
    admin_chat_id TEXT NOT NULL DEFAULT '',
    bot_username TEXT NOT NULL DEFAULT '',
    bot_password_hash TEXT NOT NULL DEFAULT '',
    session_ttl_minutes INTEGER NOT NULL DEFAULT 15,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ip TEXT NOT NULL,
    action TEXT NOT NULL,
    backend TEXT NOT NULL,
    command_text TEXT NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    event_action TEXT NOT NULL,
    details TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitored_paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    added_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_links_hosts ON links(source_host, target_host);
