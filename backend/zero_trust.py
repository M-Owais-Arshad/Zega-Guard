import ipaddress
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

from .database import audit, utcnow

POLICY = ("lockdown_enabled", "whitelist_ip", "backup_ip", "enforce_kernel", "protected_ports")


def normalize_ports(raw=""):
    if raw is None or raw == "":
        raw = os.getenv("ZEGA_GUARD_PORTS", "2098")
    if isinstance(raw, str) and raw.strip().lower() in {"all", "*"}:
        return "all"
    tokens = raw.split(",") if isinstance(raw, str) else [str(item) for item in raw]
    parts = [part.strip() for part in tokens if part.strip()]
    if len(parts) == 1 and parts[0].lower() in {"all", "*"}:
        return "all"
    if not parts:
        parts = ["2098"]
    values = sorted({int(part) for part in parts})
    if not values or len(values) > 15 or min(values) < 1 or max(values) > 65535:
        raise ValueError("Configure 'all' or between 1 and 15 valid protected TCP ports (1–65535)")
    return ",".join(map(str, values))


def normalize_ip(value):
    if "%" in value:
        raise ValueError("Scoped addresses are unsupported")
    address = ipaddress.ip_address(value)
    return str(getattr(address, "ipv4_mapped", None) or address)


def _is_trusted(ip_str, proxies):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for proxy in proxies:
        if isinstance(proxy, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if addr in proxy:
                return True
        elif ip_str == proxy:
            return True
    return False


def client_ip(request, proxies):
    try:
        peer = normalize_ip(request.client.host) if request.client else ""
    except ValueError:
        return ""
    if _is_trusted(peer, proxies):
        forwarded = request.headers.getlist("x-forwarded-for")
        if not forwarded:
            return ""
        parts = [part.strip() for header in forwarded for part in header.split(",") if part.strip()]
        if not parts:
            return ""
        try:
            normalized = [normalize_ip(part) for part in parts]
        except ValueError:
            return ""
        for candidate in reversed(normalized):
            if not _is_trusted(candidate, proxies):
                return candidate
        return normalized[-1]
    if peer:
        try:
            if ipaddress.ip_address(peer).is_loopback and any(
                request.headers.get(name) for name in ("x-forwarded-for", "x-real-ip", "forwarded")
            ):
                return ""
        except ValueError:
            return ""
    return peer


class Access:
    def __init__(self, db, firewall=None, window=60):
        self.db = db
        self.firewall = firewall
        self.window = window
        self.changed = threading.Event()
        self.stopped = threading.Event()
        self._policy_lock = threading.Lock()
        self._next_prune = time.monotonic() + 21600

    @staticmethod
    def _read(conn):
        return dict(conn.execute("SELECT * FROM access_config WHERE id=1").fetchone())

    @staticmethod
    def _public(config):
        return {key: config[key] for key in (*POLICY, "pending_confirm_until", "updated_at")}

    def current(self):
        with self.db.connect() as conn:
            return self._public(self._read(conn))

    def allowed(self, ip):
        config = self.current()
        return bool(ip) and (
            not config["lockdown_enabled"]
            or ipaddress.ip_address(ip).is_loopback
            or ip in (config["whitelist_ip"], config["backup_ip"])
        )

    @staticmethod
    def policy(enabled, whitelist="", backup="", enforce=False, protected_ports=""):
        primary = normalize_ip(whitelist) if whitelist else ""
        secondary = normalize_ip(backup) if backup else ""
        if enabled and not primary:
            raise ValueError("Lockdown requires a primary IP")
        if secondary and secondary == primary:
            raise ValueError("Backup IP must differ from the primary IP")
        if any(ipaddress.ip_address(ip).is_loopback or ipaddress.ip_address(ip).is_unspecified
               for ip in (primary, secondary) if ip):
            raise ValueError("Enter a non-loopback, specified address")
        ports = normalize_ports(protected_ports)
        return dict(zip(POLICY, (int(enabled), primary, secondary, int(enforce), ports)))

    def _apply_external(self, before, policy):
        if not (self.firewall and (before["enforce_kernel"] or policy["enforce_kernel"])):
            return
        try:
            self.firewall.apply(policy, before)
        except Exception:
            try:
                with self.db.connect(write=True) as conn:
                    conn.execute(
                        "UPDATE access_config SET lockdown_enabled=?,whitelist_ip=?,backup_ip=?,enforce_kernel=?,"
                        "protected_ports=?,pending_confirm_until=?,pending_previous_json=?,updated_at=? WHERE id=1",
                        (*(before[key] for key in POLICY), before["pending_confirm_until"],
                         before["pending_previous_json"], before["updated_at"]),
                    )
                    audit(conn, "system", "", "access.firewall_rollback", {"reason": "firewall_apply_failed"})
            except sqlite3.Error:
                logging.getLogger(__name__).critical("Database restoration after firewall failure did not succeed")
            raise

    def set(self, policy, actor, ip, *, recovery=False, keep_kernel=False):
        try:
            with self._policy_lock:
                with self.db.connect(write=True) as conn:
                    before = self._read(conn)
                    if keep_kernel:
                        policy = {
                            **policy,
                            "backup_ip": before["backup_ip"],
                            "enforce_kernel": before["enforce_kernel"],
                            "protected_ports": before.get("protected_ports", "2098"),
                        }
                        if policy["backup_ip"] == policy["whitelist_ip"]:
                            policy["backup_ip"] = ""
                    pending = bool(policy["lockdown_enabled"])
                    deadline = (datetime.now(timezone.utc) + timedelta(seconds=self.window)).isoformat(
                        timespec="microseconds") if pending else None
                    previous = None
                    if pending:
                        previous = before["pending_previous_json"] or json.dumps({key: before[key] for key in POLICY})
                    audit(conn, actor, ip, "access.recover" if recovery else "access.update", policy)
                    conn.execute(
                        "UPDATE access_config SET lockdown_enabled=?,whitelist_ip=?,backup_ip=?,enforce_kernel=?,"
                        "protected_ports=?,pending_confirm_until=?,pending_previous_json=?,updated_at=? WHERE id=1",
                        (*(policy[key] for key in POLICY), deadline, previous, utcnow()),
                    )
                    result = self._public(self._read(conn))
                self._apply_external(before, policy)
                return result
        finally:
            self.changed.set()

    def confirm(self, version, actor, ip, *, trusted_recovery=False):
        with self.db.connect(write=True) as conn:
            current = self._read(conn)
            deadline = current["pending_confirm_until"]
            if not deadline or deadline <= utcnow():
                raise ValueError("No matching active confirmation window")
            if not trusted_recovery and current["updated_at"] != version:
                raise ValueError("No matching active confirmation window")
            if not trusted_recovery and ip not in (current["whitelist_ip"], current["backup_ip"]):
                raise PermissionError("Confirm from an allowed address")
            conn.execute("UPDATE access_config SET pending_confirm_until=NULL,pending_previous_json=NULL,"
                         "updated_at=? WHERE id=1", (utcnow(),))
            audit(conn, actor, ip, "access.confirm", {"recovery": trusted_recovery} if trusted_recovery else {})
            result = self._public(self._read(conn))
        self.changed.set()
        return result

    def rollback(self, actor, ip, *, expired_only=False):
        with self._policy_lock:
            with self.db.connect(write=True) as conn:
                before = self._read(conn)
                deadline = before["pending_confirm_until"]
                if not deadline or (expired_only and deadline > utcnow()):
                    return None
                old = json.loads(before["pending_previous_json"]) if before["pending_previous_json"] else self.policy(False)
                old.setdefault("protected_ports", before.get("protected_ports", "2098"))
                audit(conn, actor, ip, "access.rollback", {"automatic": expired_only})
                conn.execute(
                    "UPDATE access_config SET lockdown_enabled=?,whitelist_ip=?,backup_ip=?,enforce_kernel=?,"
                    "protected_ports=?,pending_confirm_until=?,pending_previous_json=?,updated_at=? WHERE id=1",
                    (*(old[key] for key in POLICY), None, None, utcnow()),
                )
                result = self._public(self._read(conn))
            self._apply_external(before, old)
        self.changed.set()
        return result

    def watch(self):
        while not self.stopped.is_set():
            self.changed.clear()
            wait = 60
            try:
                deadline = self.current()["pending_confirm_until"]
                if deadline:
                    wait = max(0, min(5, (datetime.fromisoformat(deadline) - datetime.now(timezone.utc)).total_seconds()))
                    if wait == 0:
                        self.rollback("system", "", expired_only=True)
                        continue
                if time.monotonic() >= self._next_prune:
                    self._next_prune = time.monotonic() + 21600
                    self.db.prune()
            except Exception:
                logging.getLogger(__name__).warning("Access policy reconciliation will retry")
                wait = 5
            self.changed.wait(wait)

    def stop(self):
        self.stopped.set()
        self.changed.set()
