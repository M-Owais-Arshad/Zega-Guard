import ipaddress
import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from .database import audit, utcnow

POLICY = ("lockdown_enabled", "whitelist_ip", "backup_ip", "enforce_kernel")


def normalize_ip(value):
    if "%" in value:
        raise ValueError("Scoped addresses are unsupported")
    address = ipaddress.ip_address(value)
    return str(getattr(address, "ipv4_mapped", None) or address)


def client_ip(request, proxies):
    try:
        peer = normalize_ip(request.client.host) if request.client else ""
    except ValueError:
        return ""
    if peer in proxies:
        forwarded = request.headers.getlist("x-forwarded-for")
        if len(forwarded) != 1:
            return ""
        try:
            return normalize_ip(forwarded[0].strip())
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
    def policy(enabled, whitelist="", backup="", enforce=False):
        primary = normalize_ip(whitelist) if whitelist else ""
        secondary = normalize_ip(backup) if backup else ""
        if enabled and not primary:
            raise ValueError("Lockdown requires a primary IP")
        if secondary and secondary == primary:
            raise ValueError("Backup IP must differ from the primary IP")
        if any(ipaddress.ip_address(ip).is_loopback or ipaddress.ip_address(ip).is_unspecified
               for ip in (primary, secondary) if ip):
            raise ValueError("Enter a non-loopback, specified address")
        return dict(zip(POLICY, (int(enabled), primary, secondary, int(enforce))))

    def _write(self, conn, before, policy, deadline, previous):
        changed_at = utcnow()
        conn.execute(
            "UPDATE access_config SET lockdown_enabled=?,whitelist_ip=?,backup_ip=?,enforce_kernel=?,"
            "pending_confirm_until=?,pending_previous_json=?,updated_at=? WHERE id=1",
            (*(policy[key] for key in POLICY), deadline, previous, changed_at),
        )
        if self.firewall and (before["enforce_kernel"] or policy["enforce_kernel"]):
            self.firewall.apply(policy, before)
            result = self._public(self._read(conn))
            try:
                conn.commit()
            except sqlite3.Error:
                try:
                    self.firewall.apply(before, policy)
                except (RuntimeError, OSError):
                    logging.getLogger(__name__).critical("Firewall restoration after database failure did not succeed")
                raise
            return result
        return self._public(self._read(conn))

    def set(self, policy, actor, ip, *, recovery=False, keep_kernel=False):
        try:
            with self.db.connect(write=True) as conn:
                before = self._read(conn)
                if keep_kernel:
                    policy = {**policy, "backup_ip": before["backup_ip"], "enforce_kernel": before["enforce_kernel"]}
                    if policy["backup_ip"] == policy["whitelist_ip"]:
                        policy["backup_ip"] = ""
                pending = bool(policy["lockdown_enabled"])
                deadline = (datetime.now(timezone.utc) + timedelta(seconds=self.window)).isoformat(
                    timespec="microseconds") if pending else None
                previous = None
                if pending:
                    previous = before["pending_previous_json"] or json.dumps({key: before[key] for key in POLICY})
                audit(conn, actor, ip, "access.recover" if recovery else "access.update", policy)
                result = self._write(conn, before, policy, deadline, previous)
            return result
        finally:
            self.changed.set()

    def confirm(self, version, actor, ip):
        with self.db.connect(write=True) as conn:
            current = self._read(conn)
            deadline = current["pending_confirm_until"]
            if not deadline or current["updated_at"] != version or deadline <= utcnow():
                raise ValueError("No matching active confirmation window")
            if ip not in (current["whitelist_ip"], current["backup_ip"]):
                raise PermissionError("Confirm from an allowed address")
            conn.execute("UPDATE access_config SET pending_confirm_until=NULL,pending_previous_json=NULL,"
                         "updated_at=? WHERE id=1", (utcnow(),))
            audit(conn, actor, ip, "access.confirm", {})
            result = self._public(self._read(conn))
        self.changed.set()
        return result

    def rollback(self, actor, ip, *, expired_only=False):
        with self.db.connect(write=True) as conn:
            before = self._read(conn)
            deadline = before["pending_confirm_until"]
            if not deadline or (expired_only and deadline > utcnow()):
                return None
            old = json.loads(before["pending_previous_json"]) if before["pending_previous_json"] else self.policy(False)
            audit(conn, actor, ip, "access.rollback", {"automatic": expired_only})
            result = self._write(conn, before, old, None, None)
        self.changed.set()
        return result

    def watch(self):
        while not self.stopped.is_set():
            self.changed.clear()
            wait = 5
            try:
                deadline = self.current()["pending_confirm_until"]
                if deadline:
                    wait = max(0, min(wait, (datetime.fromisoformat(deadline) - datetime.now(timezone.utc)).total_seconds()))
                    if wait == 0:
                        self.rollback("system", "", expired_only=True)
                        continue
            except (RuntimeError, OSError, sqlite3.OperationalError):
                logging.getLogger(__name__).warning("Access policy reconciliation will retry")
                wait = 5
            self.changed.wait(wait)

    def stop(self):
        self.stopped.set()
        self.changed.set()
