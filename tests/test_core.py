import hashlib
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from backend.auth import RateLimit, hash_password, verify_password
from backend.database import Database, ROOT
from backend.main import create_app
from backend.zero_trust import Access

ADMIN = ("analyst", "sample-admin-password")


class StorageTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Database(Path(folder.name) / "test.db")
        self.db.initialize()

    def test_wal_constraints_rollback_and_idempotency(self):
        self.db.initialize()
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 5)
        with self.assertRaises(RuntimeError):
            with self.db.connect(write=True) as conn:
                conn.execute("UPDATE hosts SET role='changed'")
                raise RuntimeError()
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM hosts WHERE role='changed'").fetchone()[0], 0)
        if os.name == "posix":
            self.assertEqual(self.db.path.stat().st_mode & 0o777, 0o600)

    def test_restart_restores_prior_policy_after_deadline(self):
        access = Access(self.db)
        first = access.set(access.policy(True, "198.51.100.10"), "operator", "")
        access.confirm(first["updated_at"], "operator", "198.51.100.10")
        access.window = 0.02
        access.set(access.policy(True, "198.51.100.20"), "operator", "")
        access.set(access.policy(True, "198.51.100.30"), "operator", "")
        time.sleep(0.04)
        restored = Access(self.db).rollback("system", "", expired_only=True)
        self.assertEqual(restored["whitelist_ip"], "198.51.100.10")
        self.assertIsNone(restored["pending_confirm_until"])

    def test_password_salts_and_rate_limit(self):
        first = hash_password(ADMIN[1])
        second = hash_password(ADMIN[1])
        self.assertNotEqual(first, second)
        self.assertEqual(len(bytes.fromhex(first.split("$")[1])), 16)
        self.assertTrue(verify_password(ADMIN[1], first))
        self.assertFalse(verify_password("incorrect", first))
        limiter = RateLimit()
        self.assertTrue(all(limiter.allow("client") for _ in range(5)))
        self.assertFalse(limiter.allow("client"))

    def test_new_instance_preserves_operator_changes(self):
        with self.db.connect(write=True) as conn:
            conn.execute("DELETE FROM links")
            conn.execute("DELETE FROM hosts")
        self.db.initialize()
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 0)

    def test_upgrade_existing_access_table(self):
        ddl = (ROOT / "brain" / "db_schema.sql").read_text(encoding="utf-8")
        old_path = self.db.path.with_name("before-ledger.db")
        conn = sqlite3.connect(old_path)
        try:
            conn.executescript(ddl.replace("    pending_previous_json TEXT DEFAULT NULL,\n", "")
                               .replace("    source_kind TEXT NOT NULL DEFAULT 'legacy',\n", ""))
            conn.execute("INSERT INTO incidents(incident_uid,timestamp,source_ip,target_host,event_type,severity,"
                         "source_log,raw_line) VALUES ('existing','2026-12-19','192.0.2.1','Test','Denial','Normal','access','')")
            conn.commit()
        finally:
            conn.close()
        upgraded = Database(old_path)
        upgraded.initialize()
        with upgraded.connect() as conn:
            self.assertIn("pending_previous_json", {row[1] for row in conn.execute("PRAGMA table_info(access_config)")})
            self.assertEqual(conn.execute("SELECT source_kind FROM incidents").fetchone()[0], "system")

    def test_secure_file_creation_requests_posix_mode(self):
        open_file = Mock(wraps=os.open)
        posix = SimpleNamespace(name="posix", open=open_file, close=os.close, O_CREAT=os.O_CREAT, O_WRONLY=os.O_WRONLY)
        with patch("backend.database.os", posix), patch.object(type(self.db.path), "chmod") as chmod:
            self.db.initialize()
        open_file.assert_called_once_with(self.db.path, os.O_CREAT | os.O_WRONLY, 0o600)
        chmod.assert_any_call(0o700)
        chmod.assert_any_call(0o600)


class AppCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db_path = Path(folder.name) / "test.db"
        self.transport_calls = []
        self.app = create_app(self.db_path, bootstrap=ADMIN, window=1.4, start_telegram=False, telegram=self.telegram)
        client = TestClient(self.app, client=("198.51.100.8", 40000))
        self.client = client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)

    def telegram(self, token, method, *args, **kwargs):
        self.transport_calls.append(method)
        return {"is_bot": True, "username": "test_recovery_bot"} if method == "getMe" else {}

    def sign_in(self, client=None):
        client = client or self.client
        response = client.post("/api/auth/login", json=dict(zip(("username", "password"), ADMIN)))
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['token']}"}


class CoreApiTest(AppCase):
    def test_health_static_auth_session_and_logout(self):
        self.assertEqual(self.client.get("/api/system/health").json(), {"status": "ok"})
        static = self.client.get("/")
        self.assertEqual(static.status_code, 200)
        self.assertIn("Zega Guard", static.text)
        self.assertIn("frame-ancestors 'none'", static.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        token = self.sign_in()
        self.assertEqual(self.client.get("/api/auth/me", headers=token).json()["username"], ADMIN[0])
        with self.app.state.db.connect() as conn:
            hashed = conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
        self.assertEqual(hashed, hashlib.sha256(token["Authorization"].split()[1].encode()).hexdigest())
        self.assertEqual(self.client.post("/api/auth/logout", headers=token).status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me", headers=token).status_code, 401)

    def test_throttling_and_validation_redaction(self):
        secret = "a" * 257
        response = self.client.post("/api/auth/login", json={"username": ADMIN[0], "password": secret})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(secret, response.text)
        for _ in range(5):
            self.assertEqual(self.client.post("/api/auth/login", json={"username": ADMIN[0], "password": "bad"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"username": ADMIN[0], "password": "bad"}).status_code, 429)

    def test_expired_session(self):
        token = self.sign_in()
        with self.app.state.db.connect(write=True) as conn:
            conn.execute("UPDATE sessions SET expires_at='2000-01-01'")
        self.assertEqual(self.client.get("/api/auth/me", headers=token).status_code, 401)

    def test_pending_policy_rollback_denials_and_spoofed_forwarding(self):
        token = self.sign_in()
        reply = self.client.put("/api/access/config", headers=token,
                                json={"lockdown_enabled": True, "whitelist_ip": "198.51.100.9"})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(self.client.get("/api/system/health", headers={"X-Forwarded-For": "198.51.100.9"}).status_code, 403)
        for _ in range(50):
            if self.client.get("/api/system/health").status_code == 200:
                break
            time.sleep(0.05)
        self.assertEqual(self.client.get("/api/system/health").status_code, 200)
        rows = self.client.get("/api/incidents", headers=token).json()
        self.assertTrue(any(row["event_type"] == "Unauthorized Access" for row in rows))

    def test_confirmation_and_manual_rollback(self):
        token = self.sign_in()
        policy = {"lockdown_enabled": True, "whitelist_ip": "198.51.100.8", "backup_ip": "2001:db8::1"}
        first = self.client.put("/api/access/config", headers=token, json=policy).json()
        self.assertEqual(self.client.post("/api/access/confirm", headers=token,
                                         json={"updated_at": "stale"}).status_code, 409)
        self.assertEqual(self.client.post("/api/access/confirm", headers=token,
                                         json={"updated_at": first["updated_at"]}).status_code, 200)
        self.assertEqual(self.client.put("/api/access/config", headers=token, json=policy).status_code, 200)
        rollback = self.client.post("/api/access/rollback", headers=token).json()
        self.assertEqual(rollback["whitelist_ip"], policy["whitelist_ip"])
        self.assertIsNone(rollback["pending_confirm_until"])

    def test_pending_rollback_allowed_from_non_whitelisted_ip_only_with_auth(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.dict(os.environ, {"ZEGA_GUARD_TRUSTED_PROXIES": "127.0.0.1"}):
                app = create_app(Path(folder) / "rollback.db", bootstrap=ADMIN, start_telegram=False)
            with TestClient(app, client=("127.0.0.1", 40000)) as client:
                xff = {"X-Forwarded-For": "203.0.113.50"}
                token = client.post("/api/auth/login", headers=xff,
                                    json=dict(zip(("username", "password"), ADMIN))).json()["token"]
                auth_headers = {**xff, "Authorization": f"Bearer {token}"}
                policy = {"lockdown_enabled": True, "whitelist_ip": "198.51.100.8", "backup_ip": ""}
                self.assertEqual(client.put("/api/access/config", headers=auth_headers, json=policy).status_code, 200)
                # Unauthenticated rollback is rejected with 401
                self.assertEqual(client.post("/api/access/rollback", headers=xff).status_code, 401)
                # Authenticated admin can still roll back from the same session during the 60s window
                rb = client.post("/api/access/rollback", headers=auth_headers)
                self.assertEqual(rb.status_code, 200)
                self.assertFalse(rb.json()["lockdown_enabled"])
                self.assertIsNone(rb.json()["pending_confirm_until"])
                # Even if admin IP flips mid-window, authenticated rollback still succeeds
                self.assertEqual(client.put("/api/access/config", headers=auth_headers, json=policy).status_code, 200)
                flipped_headers = {"X-Forwarded-For": "203.0.113.99", "Authorization": f"Bearer {token}"}
                rb2 = client.post("/api/access/rollback", headers=flipped_headers)
                self.assertEqual(rb2.status_code, 200)
                self.assertFalse(rb2.json()["lockdown_enabled"])

    def test_valid_logins_reset_rate_limit_and_untrusted_proxy_fails_closed(self):
        # 6 valid logins must not trigger 429 or false brute-force alert
        for _ in range(6):
            res = self.client.post("/api/auth/login", json=dict(zip(("username", "password"), ADMIN)))
            self.assertEqual(res.status_code, 200)
        # Loopback request carrying proxy headers without trusted proxy config fails closed
        with tempfile.TemporaryDirectory() as folder:
            with patch.dict(os.environ, {"ZEGA_GUARD_TRUSTED_PROXIES": ""}):
                app = create_app(Path(folder) / "proxy_bypass.db", bootstrap=ADMIN, start_telegram=False)
            with TestClient(app, client=("127.0.0.1", 40000)) as client:
                token = client.post("/api/auth/login", json=dict(zip(("username", "password"), ADMIN))).json()["token"]
                auth = {"Authorization": f"Bearer {token}"}
                pol = client.put("/api/access/config", headers=auth,
                                 json={"lockdown_enabled": True, "whitelist_ip": "198.51.100.8"}).json()
                self.assertEqual(client.post("/api/access/confirm", headers=auth,
                                             json={"updated_at": pol["updated_at"]}).status_code, 403)
                # XFF from unconfigured loopback proxy must be denied (not loopback-bypassed)
                self.assertEqual(client.get("/api/system/health",
                                            headers={"X-Forwarded-For": "203.0.113.7"}).status_code, 403)
                # Direct loopback without forwarding headers still works
                self.assertEqual(client.get("/api/system/health").status_code, 200)

    def test_large_body_limit(self):
        response = self.client.post("/api/logs/ingest", content=b"x" * 2_000_001)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_trusted_proxy_can_supply_a_single_address(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.dict(os.environ, {"ZEGA_GUARD_TRUSTED_PROXIES": "127.0.0.1"}):
                app = create_app(Path(folder) / "proxy.db", bootstrap=ADMIN, start_telegram=False)
            with TestClient(app, client=("127.0.0.1", 40000)) as client:
                headers = {"X-Forwarded-For": "2001:db8::9"}
                login = client.post("/api/auth/login", headers=headers, json=dict(zip(("username", "password"), ADMIN)))
                self.assertEqual(login.status_code, 200)
                auth = {**headers, "Authorization": f"Bearer {login.json()['token']}"}
                self.assertEqual(client.get("/api/auth/me", headers=auth).status_code, 200)
                # Multi-hop XFF from trusted proxy resolves to right-most untrusted IP
                self.assertEqual(client.get("/api/system/health", headers={"X-Forwarded-For": "127.0.0.1, 2001:db8::9"}).status_code, 200)
                # Malformed XFF is still rejected with 403 and security headers
                denied = client.get("/api/system/health", headers={"X-Forwarded-For": "not-an-ip"})
                self.assertEqual(denied.status_code, 403)
                self.assertEqual(denied.headers.get("X-Content-Type-Options"), "nosniff")

    def test_protected_routes_require_auth(self):
        checks = (
            ("GET", "/api/auth/me"),
            ("POST", "/api/auth/password"),
            ("GET", "/api/overview"),
            ("GET", "/api/overview/activity"),
            ("GET", "/api/incidents"),
            ("GET", "/api/logs/sources"),
            ("GET", "/api/topology/hosts"),
            ("GET", "/api/topology/links"),
            ("POST", "/api/topology/discover-local"),
            ("GET", "/api/access/config"),
            ("GET", "/api/telegram/config"),
            ("GET", "/api/audit"),
            ("GET", "/api/remediation/rules"),
            ("GET", "/api/reports/export"),
            ("POST", "/api/ai/auto-triage"),
            ("GET", "/api/ai/history"),
        )
        for method, path in checks:
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path)
                self.assertEqual(response.status_code, 401)

    def test_password_change_invalidates_other_sessions(self):
        first = self.sign_in()
        second = self.sign_in()
        new_pw = "Updated-Strong-Pass-2026!"
        bad = self.client.post("/api/auth/password", headers=first,
                               json={"current_password": "wrong-password", "new_password": new_pw})
        self.assertEqual(bad.status_code, 403)
        ok = self.client.post("/api/auth/password", headers=first,
                              json={"current_password": ADMIN[1], "new_password": new_pw})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me", headers=first).status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me", headers=second).status_code, 401)
        for _ in range(3):
            self.assertEqual(self.client.post("/api/auth/password", headers=first,
                                              json={"current_password": "wrong-password", "new_password": new_pw}).status_code, 403)
        throttled = self.client.post("/api/auth/password", headers=first,
                                     json={"current_password": "wrong-password", "new_password": new_pw})
        self.assertEqual(throttled.status_code, 429)

    def test_database_prune_enforces_caps(self):
        db = self.app.state.db
        with db.connect(write=True) as conn:
            for i in range(6):
                conn.execute(
                    "INSERT INTO audit_logs(timestamp,actor,source_ip,event_action,details) VALUES ('2026-01-01','a','127.0.0.1',?, '{}')",
                    (f"evt.{i}",),
                )
            conn.execute(
                "INSERT INTO sessions(token_hash,user_id,client_ip,expires_at,created_at) VALUES ('old',1,'127.0.0.1','2000-01-01','2000-01-01')"
            )
        db.prune(max_audit=3)
        with db.connect() as conn:
            self.assertLessEqual(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0], 3)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions WHERE token_hash='old'").fetchone()[0], 0)
