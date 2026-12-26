import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from .auth import RateLimit, verify_password

TOKEN = re.compile(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,100}\Z")
ENC_PREFIX = "enc:v1:"
_KEY_LOCK = threading.Lock()


def _key_path(db_path):
    override = os.getenv("ZEGA_GUARD_KEY_FILE", "").strip()
    return Path(override) if override else db_path.parent / ".secret.key"


def _load_key(db_path):
    key_path = _key_path(db_path)
    with _KEY_LOCK:
        if key_path.is_file():
            raw = key_path.read_bytes()
            if len(raw) == 32:
                return raw
            raise RuntimeError("Existing Telegram secret key file is invalid")
        key = secrets.token_bytes(32)
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            fd = os.open(key_path, flags, 0o600)
        except FileExistsError:
            raw = key_path.read_bytes()
            if len(raw) == 32:
                return raw
            raise RuntimeError("Existing Telegram secret key file is invalid")
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        if os.name == "posix":
            key_path.chmod(0o600)
        return key


def _subkeys(master):
    enc_key = hmac.new(master, b"zega-guard:enc:v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"zega-guard:mac:v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(key, nonce, length):
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(blocks[:length])


def encrypt_token(db, token):
    if not token:
        return ""
    if token.startswith(ENC_PREFIX):
        return token
    enc_key, mac_key = _subkeys(_load_key(db.path))
    nonce = secrets.token_bytes(16)
    plain = token.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plain))
    cipher = bytes(a ^ b for a, b in zip(plain, stream))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return ENC_PREFIX + base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_token(db, stored):
    if not stored:
        return ""
    if not stored.startswith(ENC_PREFIX):
        return stored
    try:
        raw = base64.urlsafe_b64decode(stored[len(ENC_PREFIX):].encode("ascii"))
        if len(raw) < 48:
            return ""
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        enc_key, mac_key = _subkeys(_load_key(db.path))
        expected = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return ""
        stream = _keystream(enc_key, nonce, len(cipher))
        return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError, RuntimeError):
        logging.getLogger(__name__).warning("Unable to decrypt stored Telegram bot token")
        return ""


def telegram_call(token, method, payload=None, timeout=8):
    from urllib import request

    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    if not TOKEN.fullmatch(token):
        raise ValueError("Invalid Telegram token")
    req = request.Request(f"https://api.telegram.org/bot{token}/{method}",
                          data=json.dumps(payload or {}).encode(),
                          headers={"Content-Type": "application/json"})
    try:
        opener = request.build_opener(NoRedirect)
        with opener.open(req, timeout=timeout) as response:
            result = json.loads(response.read(1_048_576))
    except (OSError, ValueError):
        raise RuntimeError("Telegram request failed") from None
    if not isinstance(result, dict) or not result.get("ok"):
        raise RuntimeError("Telegram request failed")
    return result.get("result")


class TelegramBot:
    def __init__(self, db, access, stop, transport=telegram_call):
        self.db = db
        self.access = access
        self.stop = stop
        self.transport = transport
        self.limit = RateLimit()
        self.session = None
        self._pending = None

    def config(self):
        with self.db.connect() as conn:
            row = dict(conn.execute("SELECT * FROM telegram_config WHERE id=1").fetchone())
        row["bot_token"] = decrypt_token(self.db, row["bot_token"])
        return row

    @staticmethod
    def public(config):
        token = config["bot_token"]
        return {"enabled": bool(config["enabled"]), "bot_token_masked": f"***{token[-4:]}" if token else "",
                "admin_chat_id": config["admin_chat_id"], "bot_username": config["bot_username"],
                "password_set": bool(config["bot_password_hash"]), "session_ttl_minutes": config["session_ttl_minutes"]}

    @staticmethod
    def _login_markup():
        return {"inline_keyboard": [
            [{"text": "🔐 Sign in", "callback_data": "login_prompt"},
             {"text": "❓ Commands", "callback_data": "help"}],
        ]}

    @staticmethod
    def _main_markup():
        return {"inline_keyboard": [
            [{"text": "📊 Status", "callback_data": "status"},
             {"text": "🚨 Incidents", "callback_data": "incidents"}],
            [{"text": "🔓 Unlock Server", "callback_data": "unlock_confirm"},
             {"text": "✅ Allow New IP", "callback_data": "allow_prompt"}],
            [{"text": "🛡️ Full Server Lock", "callback_data": "lock_all_confirm"},
             {"text": "🚪 Sign out", "callback_data": "logout"}],
        ]}

    @staticmethod
    def _confirm_markup(yes_data, yes_label):
        return {"inline_keyboard": [
            [{"text": yes_label, "callback_data": yes_data},
             {"text": "❌ Cancel", "callback_data": "menu"}],
        ]}

    @staticmethod
    def _cancel_markup():
        return {"inline_keyboard": [
            [{"text": "❌ Cancel", "callback_data": "menu"}],
        ]}

    def _is_authed(self, config):
        return bool(self.session and self.session[0] == config["updated_at"] and time.monotonic() < self.session[1])

    def _status_text(self):
        state = self.access.current()
        ports = state.get("protected_ports") or "2098"
        scope = "Full server (All ports)" if str(ports).lower() == "all" else f"Ports: {ports}"
        return (
            f"Lockdown: {'on' if state['lockdown_enabled'] else 'off'}. "
            f"Primary IP: {state['whitelist_ip'] or 'unset'}. {scope}."
        )

    def _incidents_text(self):
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT event_type,severity FROM incidents WHERE source_kind<>'sample' ORDER BY id DESC LIMIT 3"
            ).fetchall()
        return "\n".join(f"{row['severity']}: {row['event_type']}" for row in rows) or "No incidents recorded."

    def _attempt_login(self, chat_id, username, password, config):
        if not self.limit.allow(chat_id):
            return "Too many login attempts. Try again later.", self._login_markup()
        pw_ok = verify_password(password, config["bot_password_hash"])
        user_ok = hmac.compare_digest(username.encode("utf-8"), config["bot_username"].encode("utf-8"))
        if pw_ok and user_ok:
            self.session = (config["updated_at"], time.monotonic() + config["session_ttl_minutes"] * 60)
            self._pending = None
            return "Recovery session active.", self._main_markup()
        return "Invalid credentials.", self._login_markup()

    def _allow_ip(self, raw_ip, chat_id):
        try:
            policy = self.access.policy(True, raw_ip.strip())
        except ValueError:
            return "Enter a valid IP address.", self._main_markup()
        self.access.set(policy, "telegram", chat_id, recovery=True, keep_kernel=True)
        return (
            f"Primary allowed IP: {policy['whitelist_ip']}. Tap Confirm Lockdown below or confirm in the dashboard within 60 seconds.",
            self._confirm_markup("confirm_lock", "✅ Confirm Lockdown"),
        )

    def _welcome(self, config):
        if self._is_authed(config):
            return f"🛡️ Zega Guard Recovery\n{self._status_text()}", self._main_markup()
        return (
            "🛡️ Zega Guard Recovery Bot\n"
            "Tap Sign in below (or send /login <username> <password>) to unlock or manage server lockdown.",
            self._login_markup(),
        )

    def _help_text(self, config):
        text = (
            "Zega Guard Recovery Commands:\n"
            "• /start or /menu — Open button menu\n"
            "• /login <user> <pass> — Sign in\n"
            "• /status — Check lockdown status\n"
            "• /unlock — Disable lockdown\n"
            "• /allow <IP> — Whitelist a new primary IP\n"
            "• /confirm — Confirm active pending lockdown\n"
            "• /incidents — Latest 3 incidents\n"
            "• /logout — Close recovery session"
        )
        return text, (self._main_markup() if self._is_authed(config) else self._login_markup())

    def handle_update(self, update, config):
        cb = update.get("callback_query")
        if isinstance(cb, dict):
            msg = cb.get("message")
            chat = msg.get("chat") if isinstance(msg, dict) else None
            if not isinstance(chat, dict):
                return None
            chat_id = str(chat.get("id", ""))
            if not config["enabled"] or chat_id != config["admin_chat_id"] or chat.get("type") != "private":
                return None
            callback_id = cb.get("id")
            data = cb.get("data", "")
            if not isinstance(data, str):
                return None
            if data == "login_prompt":
                self._pending = "login_user"
                return "Enter your recovery username:", self._cancel_markup(), callback_id
            if data == "help":
                text, markup = self._help_text(config)
                return text, markup, callback_id
            if data == "menu":
                self._pending = None
                text, markup = self._welcome(config)
                return text, markup, callback_id
            if not self._is_authed(config):
                self._pending = None
                return "Sign in to use recovery commands.", self._login_markup(), callback_id
            if data == "status":
                return self._status_text(), self._main_markup(), callback_id
            if data == "incidents":
                return self._incidents_text(), self._main_markup(), callback_id
            if data == "logout":
                self.session = None
                self._pending = None
                return "Recovery session closed.", self._login_markup(), callback_id
            if data == "unlock_confirm":
                return "Disable server lockdown now?", self._confirm_markup("unlock_exec", "✅ Confirm Unlock"), callback_id
            if data == "unlock_exec":
                self.access.set(self.access.policy(False), "telegram", chat_id, recovery=True, keep_kernel=True)
                return "Lockdown is off.", self._main_markup(), callback_id
            if data == "allow_prompt":
                self._pending = "allow_ip"
                return "Send the new primary IP address to whitelist:", self._cancel_markup(), callback_id
            if data == "lock_all_confirm":
                state = self.access.current()
                if not state["whitelist_ip"]:
                    self._pending = "allow_ip"
                    return "No primary IP is set yet. Send an IP address to whitelist first:", self._cancel_markup(), callback_id
                return (
                    f"Lock ALL inbound server ports to {state['whitelist_ip']} only? (60s confirm window)",
                    self._confirm_markup("lock_all_exec", "🛡️ Confirm Full Lock"),
                    callback_id,
                )
            if data == "confirm_lock":
                try:
                    self.access.confirm(None, "telegram", chat_id, trusted_recovery=True)
                except ValueError:
                    return "No active pending confirmation window.", self._main_markup(), callback_id
                return "Lockdown confirmed.", self._main_markup(), callback_id
            if data == "lock_all_exec":
                state = self.access.current()
                if not state["whitelist_ip"]:
                    return "Set a primary IP first using Allow New IP.", self._main_markup(), callback_id
                policy = self.access.policy(
                    True, state["whitelist_ip"], state.get("backup_ip", ""),
                    bool(state.get("enforce_kernel")), "all",
                )
                self.access.set(policy, "telegram", chat_id, recovery=True, keep_kernel=False)
                return (
                    f"Full server lockdown active for {policy['whitelist_ip']}. Tap Confirm Lockdown below within 60s.",
                    self._confirm_markup("confirm_lock", "✅ Confirm Lockdown"),
                    callback_id,
                )
            return None

        msg = update.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict):
            return None
        chat = msg["chat"]
        chat_id = str(chat.get("id", ""))
        if not config["enabled"] or chat_id != config["admin_chat_id"] or chat.get("type") != "private":
            return None
        timestamp = msg.get("date", 0)
        if type(timestamp) is not int or not -60 <= time.time() - timestamp <= 120:
            logging.getLogger(__name__).warning("Dropped stale or clock-skewed Telegram admin message")
            return None
        text = msg.get("text", "")
        if not isinstance(text, str) or len(text) > 512:
            return None
        stripped = text.strip()
        if not stripped.startswith("/") and self._pending is not None:
            pending = self._pending
            if pending == "login_user":
                self._pending = ("login_pass", stripped)
                return "Enter your recovery password:", self._cancel_markup(), None
            if isinstance(pending, tuple) and pending[0] == "login_pass":
                self._pending = None
                reply, markup = self._attempt_login(chat_id, pending[1], stripped, config)
                return reply, markup, None
            if pending == "allow_ip":
                if not self._is_authed(config):
                    self._pending = None
                    return "Sign in to use recovery commands.", self._login_markup(), None
                self._pending = None
                reply, markup = self._allow_ip(stripped, chat_id)
                return reply, markup, None

        command, _, argument = stripped.partition(" ")
        if command in {"/start", "/menu"}:
            self._pending = None
            reply, markup = self._welcome(config)
            return reply, markup, None
        if command == "/help":
            reply, markup = self._help_text(config)
            return reply, markup, None
        if command == "/login":
            self._pending = None
            username, _, password = argument.partition(" ")
            reply, markup = self._attempt_login(chat_id, username, password, config)
            return reply, markup, None
        if not self._is_authed(config):
            if command in {"/allow", "/unlock", "/status", "/incidents"}:
                return "Sign in to use recovery commands.", self._login_markup(), None
            return None
        if command == "/logout":
            self.session = None
            self._pending = None
            return "Recovery session closed.", self._login_markup(), None
        if command == "/unlock":
            self.access.set(self.access.policy(False), "telegram", chat_id, recovery=True, keep_kernel=True)
            return "Lockdown is off.", self._main_markup(), None
        if command == "/allow":
            reply, markup = self._allow_ip(argument, chat_id)
            return reply, markup, None
        if command == "/confirm":
            try:
                self.access.confirm(None, "telegram", chat_id, trusted_recovery=True)
            except ValueError:
                return "No active pending confirmation window.", self._main_markup(), None
            return "Lockdown confirmed.", self._main_markup(), None
        if command == "/status":
            return self._status_text(), self._main_markup(), None
        if command == "/incidents":
            return self._incidents_text(), self._main_markup(), None
        return None

    def handle(self, update, config):
        result = self.handle_update(update, config)
        return result[0] if result is not None else None

    def run(self):
        offset = 0
        token = None
        delay = 2
        while not self.stop.is_set():
            try:
                config = self.config()
                if not config["enabled"]:
                    self.stop.wait(5)
                    continue
                if token != config["bot_token"]:
                    token, offset, self.session, self._pending = config["bot_token"], 0, None, None
                updates = self.transport(
                    token,
                    "getUpdates",
                    {"offset": offset, "timeout": 25, "limit": 25, "allowed_updates": ["message", "callback_query"]},
                    timeout=30,
                )
                for update in updates or []:
                    if self.stop.is_set() or self.config()["updated_at"] != config["updated_at"]:
                        break
                    offset = max(offset, int(update["update_id"]) + 1)
                    try:
                        was_login_secret = isinstance(self._pending, tuple) and self._pending[0] == "login_pass"
                        msg_obj = update.get("message") if isinstance(update.get("message"), dict) else None
                        msg_text = msg_obj.get("text", "") if msg_obj else ""
                        is_login_cmd = isinstance(msg_text, str) and msg_text.strip().startswith("/login ")
                        result = self.handle_update(update, config)
                        if (was_login_secret or is_login_cmd) and msg_obj and msg_obj.get("message_id"):
                            try:
                                self.transport(
                                    token,
                                    "deleteMessage",
                                    {"chat_id": config["admin_chat_id"], "message_id": msg_obj["message_id"]},
                                )
                            except (OSError, RuntimeError, ValueError):
                                pass
                    except (OSError, RuntimeError, sqlite3.Error):
                        result = ("Recovery operation failed. Check the provider console.", None, None)
                    if result is not None:
                        reply, markup, callback_id = result
                        if callback_id:
                            try:
                                self.transport(token, "answerCallbackQuery", {"callback_query_id": callback_id})
                            except (OSError, RuntimeError, ValueError):
                                pass
                        payload = {"chat_id": config["admin_chat_id"], "text": reply}
                        if markup:
                            payload["reply_markup"] = markup
                        self.transport(token, "sendMessage", payload)
                delay = 2
            except (RuntimeError, OSError, sqlite3.Error, TypeError, ValueError, KeyError, AttributeError):
                logging.getLogger(__name__).warning("Telegram recovery polling failed")
                self.stop.wait(delay)
                delay = min(30, delay * 2)
