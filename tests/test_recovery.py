import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.database import Database, ROOT
from backend.firewall import Firewall
from backend.telegram_bot import TelegramBot
from backend.zero_trust import Access

from test_core import AppCase


TOKEN = "123456:sample-token_value-for-tests"


class RecoveryApiTest(AppCase):
    def test_bot_validation_masking_silent_ignore_and_recovery(self):
        headers = self.sign_in()
        config = {"enabled": True, "token": TOKEN, "admin_chat_id": "12345",
                  "bot_username": "recovery", "password": "sample-recovery-password"}
        response = self.client.put("/api/telegram/config", headers=headers, json=config)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["bot_token_masked"], "***ests")
        self.assertNotIn(config["password"], response.text)
        self.assertNotIn(TOKEN, response.text)
        self.assertTrue(self.client.post("/api/telegram/test", headers=headers).json()["ok"])
        bot = self.app.state.bot
        private = bot.config()

        def message(chat_id, text, kind="private", delay=0):
            return {"message": {"chat": {"type": kind, "id": chat_id}, "text": text,
                                "date": int(time.time()) - delay}}

        before = list(self.transport_calls)
        for command in ("/start", "/login recovery sample-recovery-password", "/unlock"):
            self.assertIsNone(bot.handle(message(5050, command), private))
        self.assertIsNone(bot.handle(message(12345, "/unlock", kind="group"), private))
        self.assertIsNone(bot.handle(message(12345, "/unlock", delay=180), private))
        self.assertEqual(before, self.transport_calls)
        self.assertEqual(bot.handle(message(12345, "/unlock"), private), "Sign in to use recovery commands.")
        self.assertEqual(bot.handle(message(12345, "/login recovery sample-recovery-password"), private),
                         "Recovery session active.")
        self.assertIn("198.51.100.8", bot.handle(message(12345, "/allow 198.51.100.8"), private))
        self.assertTrue(self.app.state.access.current()["lockdown_enabled"])
        self.assertIsNotNone(self.app.state.access.current()["pending_confirm_until"])
        self.assertIn("off", bot.handle(message(12345, "/unlock"), private))
        self.assertFalse(self.app.state.access.current()["lockdown_enabled"])
        self.assertEqual(bot.handle(message(12345, "/logout"), private), "Recovery session closed.")
        self.assertEqual(bot.handle(message(12345, "/status"), private), "Sign in to use recovery commands.")

    def test_kernel_enforcement_rejected_when_disabled(self):
        headers = self.sign_in()
        response = self.client.put("/api/access/config", headers=headers,
                                   json={"lockdown_enabled": True, "whitelist_ip": "198.51.100.8", "enforce_kernel": True})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.app.state.access.current()["lockdown_enabled"], 0)

    def test_outbound_poller_advances_offset_without_reply_to_non_admin(self):
        headers = self.sign_in()
        reply = self.client.put("/api/telegram/config", headers=headers, json={
            "enabled": True, "token": TOKEN, "admin_chat_id": "12345", "bot_username": "recovery",
            "password": "sample-recovery-password",
        })
        self.assertEqual(reply.status_code, 200)
        stop = threading.Event()
        offsets = []

        def transport(token, method, payload, *, timeout):
            self.assertEqual(method, "getUpdates")
            self.assertEqual(payload["timeout"], 25)
            offsets.append(payload["offset"])
            if len(offsets) == 2:
                stop.set()
                return []
            return [{"update_id": 42, "message": {"chat": {"type": "private", "id": 678},
                                                "text": "/start", "date": int(time.time())}}]

        TelegramBot(self.app.state.db, self.app.state.access, stop, transport=transport).run()
        self.assertEqual(offsets, [0, 43])


class FirewallTest(unittest.TestCase):
    def test_changes_only_marked_chains_and_scoped_port_jump(self):
        batches = []

        def run(command, data=None):
            if data:
                batches.append((command, data))
            return "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"

        firewall = Firewall(enabled=True, ports=[2098], runner=run)
        firewall.apply(Access.policy(True, "198.51.100.8", "2001:db8::9", True))
        self.assertEqual(len(batches), 2)
        self.assertIn("--noflush", batches[0][0])
        self.assertIn("--dports 2098", batches[0][1])
        self.assertIn("-s 198.51.100.8", batches[0][1])
        self.assertIn("-s 2001:db8::9", batches[1][1])
        self.assertNotIn("--dport 22", "\n".join(data for _, data in batches))
        self.assertNotIn("-F INPUT", "\n".join(data for _, data in batches))

    def test_refuses_foreign_chain_and_compensates_second_family_failure(self):
        commands = []

        def unmanaged(command, data=None):
            commands.append(command)
            return "-N ZEGA_GUARD_LOCK\n-A ZEGA_GUARD_LOCK -j ACCEPT\n"

        firewall = Firewall(enabled=True, runner=unmanaged)
        with self.assertRaises(RuntimeError):
            firewall.apply(Access.policy(True, "198.51.100.8", enforce=True))
        self.assertTrue(all("-S" in command for command in commands))
        applied = []

        def failed_second(command, data=None):
            if command[0] == "ip6tables-restore":
                raise RuntimeError("IPv6 failure")
            if data:
                applied.append(data)
            if command[0] == "iptables" and applied:
                return ("-N ZEGA_GUARD_LOCK\n-A INPUT -p tcp -m multiport --dports 2098 -m comment "
                        "--comment zega-guard-managed -j ZEGA_GUARD_LOCK\n")
            return "-P INPUT ACCEPT\n"

        firewall = Firewall(enabled=True, runner=failed_second)
        with self.assertRaises(RuntimeError):
            firewall.apply(Access.policy(True, "198.51.100.8", enforce=True))
        self.assertEqual(len(applied), 2)
        self.assertIn("-X ZEGA_GUARD_LOCK", applied[1])


class ConsoleTest(unittest.TestCase):
    def test_cli_status_allow_unlock_and_audit(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "console.db")
            db.initialize()
            env = {**os.environ, "ZEGA_GUARD_DB": str(db.path), "ZEGA_GUARD_ENFORCE": "0"}

            def run(*args):
                return json.loads(subprocess.run([sys.executable, str(ROOT / "bin/zega-cli"), *args],
                                                 capture_output=True, text=True, check=True, env=env).stdout)

            self.assertFalse(run("status")["lockdown_enabled"])
            self.assertEqual(run("allow", "2001:db8::13")["whitelist_ip"], "2001:db8::13")
            self.assertFalse(run("unlock")["lockdown_enabled"])
            with db.connect() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_logs WHERE actor='console'").fetchone()[0], 2)

    def test_telegram_encryption_skew_bool_and_firewall_quote_resilience(self):
        from backend.telegram_bot import ENC_PREFIX, TelegramBot, decrypt_token, encrypt_token
        import time

        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "tg.db")
            db.initialize()
            sample = "123456:sample-token_value-for-encryption"
            enc = encrypt_token(db, sample)
            self.assertTrue(enc.startswith(ENC_PREFIX))
            self.assertNotIn(sample, enc)
            self.assertEqual(decrypt_token(db, enc), sample)

            bot = TelegramBot(db, None, None)
            cfg = {
                "enabled": 1, "admin_chat_id": "12345", "bot_username": "admin",
                "bot_password_hash": "", "session_ttl_minutes": 15, "updated_at": "v1",
            }
            # Forward clock skew (-5s) accepted, bool date rejected
            skew_msg = {"message": {"chat": {"id": 12345, "type": "private"}, "date": int(time.time()) + 5, "text": "/status"}}
            self.assertEqual(bot.handle(skew_msg, cfg), "Sign in to use recovery commands.")
            bool_msg = {"message": {"chat": {"id": 12345, "type": "private"}, "date": True, "text": "/status"}}
            self.assertIsNone(bot.handle(bool_msg, cfg))

        # Unmatched quote in unrelated iptables rule must not crash _state()
        fw = Firewall(enabled=True, runner=lambda cmd, data=None: '-A OTHER -m comment --comment "unclosed\n')
        exists, jumps, entries = fw._state("iptables")
        self.assertFalse(exists)
        self.assertEqual(jumps, [])
        self.assertEqual(entries, [])

    def test_access_firewall_rollback_audit_and_serve_invalid_json(self):
        import io
        from backend.firewall import serve
        from backend.zero_trust import Access

        class FailingFirewall:
            def apply(self, policy, before=None):
                raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "rollback.db")
            db.initialize()
            access = Access(db, firewall=FailingFirewall())
            with self.assertRaises(RuntimeError):
                access.set(access.policy(True, "198.51.100.7", enforce=True), "admin", "127.0.0.1")
            with db.connect() as conn:
                row = conn.execute("SELECT event_action FROM audit_logs WHERE event_action='access.firewall_rollback'").fetchone()
            self.assertIsNotNone(row)

        fake_stdin = io.TextIOWrapper(io.BytesIO(b"not-json\n"))
        fake_stdout = io.StringIO()
        with patch("sys.stdin", fake_stdin), patch("sys.stdout", fake_stdout):
            self.assertEqual(serve(), 1)
        self.assertEqual(fake_stdout.getvalue(), "error\n")

    def test_access_metadata_and_remediation_rules_endpoint(self):
        from backend.database import ROOT
        from backend.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as folder:
            app = create_app(Path(folder) / "meta.db", bootstrap=("admin", "Strong-Pass-1234"), start_telegram=False)
            with TestClient(app, client=("198.51.100.5", 40000)) as client:
                tok = client.post("/api/auth/login", json={"username": "admin", "password": "Strong-Pass-1234"}).json()["token"]
                headers = {"Authorization": f"Bearer {tok}"}
                cfg = client.get("/api/access/config", headers=headers).json()
                self.assertEqual(cfg["client_ip"], "198.51.100.5")
                self.assertIn("kernel_enforce_available", cfg)
                rules = client.get("/api/remediation/rules", headers=headers)
                self.assertEqual(rules.status_code, 200)
                self.assertEqual(rules.json(), [])

    def test_per_service_protected_ports_in_firewall_and_access(self):
        batches = []

        def run(command, data=None):
            if data:
                batches.append(data)
            return "-P INPUT ACCEPT\n"

        fw = Firewall(enabled=True, ports=[2098], runner=run)
        policy = Access.policy(True, "198.51.100.8", enforce=True, protected_ports="22, 5432, 2098, 22")
        self.assertEqual(policy["protected_ports"], "22,2098,5432")
        fw.apply(policy)
        self.assertIn("--dports 22,2098,5432", batches[0])
        with self.assertRaises(ValueError):
            Access.policy(True, "198.51.100.8", protected_ports="99999")

    def test_full_server_lockdown_firewall_rules(self):
        batches = []

        def run(command, data=None):
            if data:
                batches.append((command, data))
            return "-P INPUT ACCEPT\n"

        fw = Firewall(enabled=True, ports=[2098], runner=run)
        policy = Access.policy(True, "198.51.100.8", "2001:db8::9", enforce=True, protected_ports="all")
        self.assertEqual(policy["protected_ports"], "all")
        fw.apply(policy)
        self.assertEqual(len(batches), 2)
        v4_rules = batches[0][1]
        v6_rules = batches[1][1]
        self.assertNotIn("--dports", v4_rules)
        self.assertIn("-I INPUT 1 -m comment --comment zega-guard-managed -j ZEGA_GUARD_LOCK", v4_rules)
        self.assertIn("ESTABLISHED,RELATED", v4_rules)
        self.assertIn("ipv6-icmp", v6_rules)
        self.assertIn("-s 198.51.100.8", v4_rules)
        self.assertIn("-s 2001:db8::9", v6_rules)

    def test_telegram_inline_buttons_and_non_admin_silence(self):
        from backend.auth import hash_password
        from backend.telegram_bot import TelegramBot, decrypt_token
        from backend.zero_trust import Access
        import time

        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "inline.db")
            db.initialize()
            access = Access(db)
            bot = TelegramBot(db, access, threading.Event())
            cfg = {
                "enabled": 1,
                "admin_chat_id": "12345",
                "bot_username": "admin",
                "bot_password_hash": hash_password("strong-pass-123"),
                "session_ttl_minutes": 15,
                "updated_at": "v1",
            }
            now = int(time.time())

            def msg(chat_id, text):
                return {"message": {"chat": {"id": chat_id, "type": "private"}, "date": now, "text": text}}

            def cb(chat_id, data):
                return {"callback_query": {"id": "cb1", "data": data, "message": {"chat": {"id": chat_id, "type": "private"}}}}

            # Non-admin must remain completely silent on both /start and callback_query
            self.assertIsNone(bot.handle_update(msg(99999, "/start"), cfg))
            self.assertIsNone(bot.handle_update(cb(99999, "status"), cfg))

            # Admin /start returns welcome + inline login button
            start = bot.handle_update(msg(12345, "/start"), cfg)
            self.assertIsNotNone(start)
            self.assertIn("inline_keyboard", start[1])
            self.assertEqual(start[1]["inline_keyboard"][0][0]["callback_data"], "login_prompt")

            # Guided inline login flow
            prompt_user = bot.handle_update(cb(12345, "login_prompt"), cfg)
            self.assertIn("username", prompt_user[0].lower())
            prompt_pw = bot.handle_update(msg(12345, "admin"), cfg)
            self.assertIn("password", prompt_pw[0].lower())
            authed = bot.handle_update(msg(12345, "strong-pass-123"), cfg)
            self.assertEqual(authed[0], "Recovery session active.")
            self.assertIn("inline_keyboard", authed[1])

            # Allow IP -> Full Server Lock -> Confirm in Telegram -> Unlock via inline buttons
            access.set(access.policy(True, "198.51.100.8"), "telegram", "12345", recovery=True)
            locked = bot.handle_update(cb(12345, "lock_all_exec"), cfg)
            self.assertIn("Full server lockdown", locked[0])
            self.assertEqual(access.current()["protected_ports"], "all")
            self.assertIsNotNone(access.current()["pending_confirm_until"])
            self.assertEqual(locked[1]["inline_keyboard"][0][0]["callback_data"], "confirm_lock")

            confirmed = bot.handle_update(cb(12345, "confirm_lock"), cfg)
            self.assertEqual(confirmed[0], "Lockdown confirmed.")
            self.assertIsNone(access.current()["pending_confirm_until"])

            status = bot.handle_update(cb(12345, "status"), cfg)
            self.assertIn("Full server (All ports)", status[0])

            unlocked = bot.handle_update(cb(12345, "unlock_exec"), cfg)
            self.assertEqual(unlocked[0], "Lockdown is off.")
            self.assertFalse(access.current()["lockdown_enabled"])

            # Corrupt .secret.key must fail safely without crashing decrypt_token()
            bad_key = db.path.parent / ".secret.key"
            bad_key.write_bytes(b"short")
            self.assertEqual(decrypt_token(db, "enc:v1:" + "A" * 64), "")
