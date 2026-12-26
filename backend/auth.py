import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from .database import audit, utcnow

ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000


def principal(request: Request):
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not 32 <= len(token) <= 128:
        raise HTTPException(401, "Bearer token required")
    user = request.app.state.auth.user(
        token, request.state.client_ip, ignore_ip=getattr(request.state, "allow_pending_rollback", False)
    )
    if not user:
        raise HTTPException(401, "Session expired or invalid")
    if user.get("role") != "admin":
        raise HTTPException(403, "Administrator role required")
    request.state.token = token
    return user


Admin = Annotated[dict, Depends(principal)]


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"{ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, encoded):
    try:
        count, salt, digest = encoded.split("$")
        iterations = int(count)
        if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
            return False
        derived = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
        return hmac.compare_digest(derived, bytes.fromhex(digest))
    except (TypeError, ValueError):
        return False


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimit:
    def __init__(self, attempts=5, seconds=900, max_keys=2048):
        self.attempts = attempts
        self.seconds = seconds
        self.max_keys = max_keys
        self.entries = OrderedDict()
        self.lock = threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            recent = self.entries.get(key)
            if recent is None:
                if len(self.entries) >= self.max_keys:
                    self.entries.popitem(last=False)
                recent = deque()
                self.entries[key] = recent
            else:
                self.entries.move_to_end(key)
            while recent and recent[0] <= now - self.seconds:
                recent.popleft()
            if len(recent) >= self.attempts:
                return False
            recent.append(now)
            return True

    def reset(self, key):
        with self.lock:
            self.entries.pop(key, None)


class Auth:
    def __init__(self, db):
        self.db = db
        self.limit = RateLimit()
        self.dummy_hash = hash_password(secrets.token_hex(32))

    def bootstrap(self, username, password):
        if not 1 <= len(username) <= 64 or not 12 <= len(password) <= 256 or username.strip() != username:
            raise ValueError("Use a username of 1-64 characters and a password of 12-256 characters")
        with self.db.connect(write=True) as conn:
            if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                return False
            conn.execute("INSERT INTO users(username,password_hash,created_at) VALUES (?,?,?)",
                         (username, hash_password(password), utcnow()))
        return True

    def login(self, username, password, ip):
        with self.db.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not verify_password(password, user["password_hash"] if user else self.dummy_hash) or not user:
            return None
        token = secrets.token_urlsafe(32)
        now = utcnow()
        expiry = (datetime.now(timezone.utc) + timedelta(hours=8)).isoformat(timespec="microseconds")
        with self.db.connect(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            conn.execute(
                "INSERT INTO sessions(token_hash,user_id,client_ip,expires_at,created_at) VALUES (?,?,?,?,?)",
                (token_hash(token), user["id"], ip, expiry, now),
            )
            audit(conn, username, ip, "auth.login", {})
        return {"token": token, "expires_at": expiry, "username": username, "role": user["role"]}

    def user(self, token, ip, *, ignore_ip=False):
        with self.db.connect() as conn:
            if ignore_ip:
                result = conn.execute(
                    "SELECT users.username,users.role FROM sessions JOIN users ON users.id=sessions.user_id "
                    "WHERE token_hash=? AND expires_at>?",
                    (token_hash(token), utcnow()),
                ).fetchone()
            else:
                result = conn.execute(
                    "SELECT users.username,users.role FROM sessions JOIN users ON users.id=sessions.user_id "
                    "WHERE token_hash=? AND client_ip=? AND expires_at>?",
                    (token_hash(token), ip, utcnow()),
                ).fetchone()
        return dict(result) if result else None

    def logout(self, token, user, ip):
        with self.db.connect(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))
            audit(conn, user, ip, "auth.logout", {})

    def change_password(self, username, current_password, new_password, ip, current_token):
        if not 12 <= len(new_password) <= 256:
            raise ValueError("New password must be between 12 and 256 characters")
        with self.db.connect() as conn:
            user = conn.execute("SELECT id,password_hash FROM users WHERE username=?", (username,)).fetchone()
        if not user or not verify_password(current_password, user["password_hash"]):
            raise PermissionError("Current password is incorrect")
        with self.db.connect(write=True) as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(new_password), user["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
                         (user["id"], token_hash(current_token)))
            audit(conn, username, ip, "auth.password_change", {})
