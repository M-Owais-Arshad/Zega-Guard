import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HOSTS = (
    ("Edge Gateway", "192.0.2.10", "Gateway", 5, 100, 220),
    ("Web Server", "192.0.2.20", "Application", 8, 300, 110),
    ("Admin Gateway", "192.0.2.30", "Management", 4, 300, 320),
    ("Primary Database", "192.0.2.40", "Database", 7, 600, 110),
    ("Backup Vault", "192.0.2.50", "Backup", 3, 600, 320),
)
DEFAULT_LINKS = (
    ("Edge Gateway", "Web Server", 443),
    ("Edge Gateway", "Admin Gateway", 443),
    ("Web Server", "Primary Database", 5432),
    ("Admin Gateway", "Primary Database", 5432),
    ("Primary Database", "Backup Vault", 443),
)


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def seed_topology(conn):
    conn.executemany("INSERT INTO hosts(name,ip,role,cvss_score,x,y) VALUES (?,?,?,?,?,?)", DEFAULT_HOSTS)
    conn.executemany("INSERT INTO links(source_host,target_host,port) VALUES (?,?,?)", DEFAULT_LINKS)


def audit(conn, actor, source_ip, action, details):
    conn.execute(
        "INSERT INTO audit_logs(timestamp,actor,source_ip,event_action,details) VALUES (?,?,?,?,?)",
        (utcnow(), actor, source_ip, action, json.dumps(details, ensure_ascii=False)),
    )


class Database:
    def __init__(self, path=None):
        self.path = Path(path or os.environ.get("ZEGA_GUARD_DB", ROOT / "data" / "zega-guard.db"))

    @contextmanager
    def connect(self, *, write=False):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            self.path.parent.chmod(0o700)
        descriptor = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
        if os.name == "posix":
            self.path.chmod(0o600)
        conn = sqlite3.connect(self.path, timeout=5)
        try:
            conn.executescript((ROOT / "brain" / "db_schema.sql").read_text(encoding="utf-8"))
            conn.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(access_config)")}
            if "pending_previous_json" not in columns:
                conn.execute("ALTER TABLE access_config ADD COLUMN pending_previous_json TEXT")
            if "protected_ports" not in columns:
                conn.execute("ALTER TABLE access_config ADD COLUMN protected_ports TEXT NOT NULL DEFAULT '2098'")
            incident_columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}
            if "source_kind" not in incident_columns:
                conn.execute("ALTER TABLE incidents ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'legacy'")
                conn.execute("UPDATE incidents SET source_kind='system' WHERE source_log IN ('access','auth')")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_scope_id ON incidents(source_kind, id DESC)")
            new = conn.execute("INSERT OR IGNORE INTO access_config(id,updated_at) VALUES (1,?)", (utcnow(),))
            conn.execute("INSERT OR IGNORE INTO telegram_config(id,updated_at) VALUES (1,?)", (utcnow(),))
            if new.rowcount and not conn.execute("SELECT 1 FROM hosts LIMIT 1").fetchone():
                seed_topology(conn)
            conn.commit()
            if os.name == "posix":
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(f"{self.path}{suffix}")
                    if sidecar.exists():
                        sidecar.chmod(0o600)
        finally:
            conn.close()

    def prune(self, *, max_incidents=10_000, max_audit=10_000, max_runs=1_000, max_rules=1_000):
        """Remove expired sessions and trim unbounded operational tables to fixed row caps."""
        now = utcnow()
        limits = (
            ("incidents", int(max_incidents)),
            ("audit_logs", int(max_audit)),
            ("search_runs", int(max_runs)),
            ("firewall_rules", int(max_rules)),
        )
        with self.connect(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            for table, cap in limits:
                if cap >= 1:
                    conn.execute(
                        f"DELETE FROM {table} WHERE id NOT IN (SELECT id FROM {table} ORDER BY id DESC LIMIT ?)",
                        (cap,),
                    )
