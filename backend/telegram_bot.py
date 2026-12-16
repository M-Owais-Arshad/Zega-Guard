import json
import logging
import re
import time

from .auth import RateLimit, verify_password

TOKEN = re.compile(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,100}\Z")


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
    except (OSError, ValueError) as exc:
        raise RuntimeError("Telegram request failed") from exc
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

    def config(self):
        with self.db.connect() as conn:
            return dict(conn.execute("SELECT * FROM telegram_config WHERE id=1").fetchone())

    @staticmethod
    def public(config):
        token = config["bot_token"]
        return {"enabled": bool(config["enabled"]), "bot_token_masked": f"***{token[-4:]}" if token else "",
                "admin_chat_id": config["admin_chat_id"], "bot_username": config["bot_username"],
                "password_set": bool(config["bot_password_hash"]), "session_ttl_minutes": config["session_ttl_minutes"]}

    def handle(self, update, config):
        msg = update.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict):
            return None
        chat = msg["chat"]
        chat_id = str(chat.get("id", ""))
        if not config["enabled"] or chat_id != config["admin_chat_id"] or chat.get("type") != "private":
            return None
        timestamp = msg.get("date", 0)
        if not isinstance(timestamp, int) or not 0 <= time.time() - timestamp <= 120:
            return None
        text = msg.get("text", "")
        if not isinstance(text, str) or len(text) > 512:
            return None
        command, _, argument = text.strip().partition(" ")
        if command == "/login":
            if not self.limit.allow(chat_id):
                return "Too many login attempts. Try again later."
            username, _, password = argument.partition(" ")
            if verify_password(password, config["bot_password_hash"]) and username == config["bot_username"]:
                self.session = (config["updated_at"], time.monotonic() + config["session_ttl_minutes"] * 60)
                return "Recovery session active."
            return "Invalid credentials."
        if not self.session or self.session[0] != config["updated_at"] or time.monotonic() >= self.session[1]:
            return "Sign in to use recovery commands." if command in {"/allow", "/unlock", "/status", "/incidents"} else None
        if command == "/logout":
            self.session = None
            return "Recovery session closed."
        if command == "/unlock":
            self.access.set(self.access.policy(False), "telegram", chat_id, recovery=True, keep_kernel=True)
            return "Lockdown is off."
        if command == "/allow":
            try:
                policy = self.access.policy(True, argument.strip())
            except ValueError:
                return "Enter a valid IP address."
            self.access.set(policy, "telegram", chat_id, recovery=True, keep_kernel=True)
            return f"Primary allowed IP: {policy['whitelist_ip']}. Confirm access in the dashboard within 60 seconds."
        if command == "/status":
            state = self.access.current()
            return f"Lockdown: {'on' if state['lockdown_enabled'] else 'off'}. Primary IP: {state['whitelist_ip'] or 'unset'}."
        if command == "/incidents":
            with self.db.connect() as conn:
                rows = conn.execute("SELECT event_type,severity FROM incidents ORDER BY id DESC LIMIT 3").fetchall()
            return "\n".join(f"{row['severity']}: {row['event_type']}" for row in rows) or "No incidents recorded."
        return None

    def run(self):
        offset = 0
        token = None
        delay = 2
        while not self.stop.is_set():
            config = self.config()
            if not config["enabled"]:
                self.stop.wait(5)
                continue
            if token != config["bot_token"]:
                token, offset, self.session = config["bot_token"], 0, None
            try:
                updates = self.transport(token, "getUpdates", {"offset": offset, "timeout": 25,
                                         "limit": 25, "allowed_updates": ["message"]}, timeout=30)
                for update in updates or []:
                    if self.stop.is_set() or self.config()["updated_at"] != config["updated_at"]:
                        break
                    offset = max(offset, int(update["update_id"]) + 1)
                    try:
                        reply = self.handle(update, config)
                    except (OSError, RuntimeError):
                        reply = "Recovery operation failed. Check the provider console."
                    if reply is not None:
                        self.transport(token, "sendMessage", {"chat_id": config["admin_chat_id"], "text": reply})
                delay = 2
            except (RuntimeError, TypeError, ValueError, KeyError):
                logging.getLogger(__name__).warning("Telegram recovery polling failed")
                self.stop.wait(delay)
                delay = min(30, delay * 2)
