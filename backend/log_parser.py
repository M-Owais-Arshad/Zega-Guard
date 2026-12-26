import csv
import hashlib
import io
import json
import logging
import os
import re
import sqlite3
import threading
from collections import OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from .zero_trust import normalize_ip

SSH = re.compile(r"(?:Failed (?:password|publickey)|Invalid user).* from (?P<ip>\S+) port \d+(?:\s|$)")
SSH_ACCEPTED = re.compile(r"Accepted (?:password|publickey).* from (?P<ip>\S+) port \d+(?:\s|$)")
SSH_TIME = re.compile(r"^[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|^\d{4}-\d\d-\d\dT\S+")
SSH_HOST = re.compile(r"^\s+(\S+)\s+sshd(?:-session)?(?:\[\d+\])?:")
SUDO_HOST = re.compile(r"^\s+(\S+)\s+sudo(?:\[\d+\])?:")
UFW_BLOCK = re.compile(r"(?:\[UFW BLOCK\]|ZEGA_GUARD_LOCK).*?\bSRC=(?P<ip>\S+)")
FAIL2BAN = re.compile(r"\bBan\s+(?P<ip>\S+)")
SUDO_FAIL = re.compile(r"\bsudo(?:\[\d+\])?:\s+.*(?:authentication failure|incorrect password attempts)", re.I)
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "[A-Z]+ ([^" ]+) HTTP/[^"]+" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
SIGNATURE = re.compile(r"union(?:\s+|/\*.*?\*/)+select|\bor\s+1\s*=\s*1|<script\b|\.\.[/\\]|(?:[?&])cmd=", re.I)
SCANNER = re.compile(r"sqlmap|nikto|nmap", re.I)
MAX_LINE = 16_384


def _timestamp(value=None):
    now = datetime.now(timezone.utc)
    if not value:
        return now
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            try:
                parsed = datetime.strptime(f"{now.year} {value}", "%Y %b %d %H:%M:%S").astimezone()
            except ValueError:
                parsed = datetime.strptime(f"2024 {value}", "%Y %b %d %H:%M:%S").astimezone()
                while parsed > now:
                    parsed = parsed.replace(year=parsed.year - 4)
            if (parsed - now).days > 180:
                parsed = parsed.replace(year=parsed.year - 1)
    return parsed.astimezone(timezone.utc)


def _unquote_deep(value, max_rounds=3):
    current = value
    for _ in range(max_rounds):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def parse_line(line):
    match = SSH_ACCEPTED.search(line)
    if match:
        stamp = SSH_TIME.match(line)
        host = SSH_HOST.match(line[stamp.end():]) if stamp else None
        return {"source_ip": match["ip"], "timestamp": stamp[0] if stamp else None, "event_type": "SSH Accepted",
                "target_host": host[1] if host else ""}
    match = SSH.search(line)
    if match:
        stamp = SSH_TIME.match(line)
        host = SSH_HOST.match(line[stamp.end():]) if stamp else None
        return {"source_ip": match["ip"], "timestamp": stamp[0] if stamp else None,
                "event_type": "ssh_failure", "target_host": host[1] if host else ""}
    match = UFW_BLOCK.search(line)
    if match:
        stamp = SSH_TIME.match(line)
        return {"source_ip": match["ip"], "timestamp": stamp[0] if stamp else None,
                "event_type": "Firewall Denial", "target_host": ""}
    match = FAIL2BAN.search(line)
    if match and "fail2ban" in line.lower():
        stamp = SSH_TIME.match(line)
        return {"source_ip": match["ip"], "timestamp": stamp[0] if stamp else None,
                "event_type": "Fail2Ban Block", "target_host": ""}
    if SUDO_FAIL.search(line):
        stamp = SSH_TIME.match(line)
        host = SUDO_HOST.match(line[stamp.end():]) if stamp else None
        return {"source_ip": "127.0.0.1", "timestamp": stamp[0] if stamp else None,
                "event_type": "Sudo Auth Failure", "target_host": host[1] if host else ""}
    match = WEB.match(line)
    if match:
        ip, stamp, path, status, agent = match.groups()
        return {"source_ip": ip, "timestamp": stamp, "path": path, "status": status, "user_agent": agent or ""}
    return None


class Detector:
    def __init__(self):
        self.ssh_windows = OrderedDict()
        self.web_windows = OrderedDict()
        self._lock = threading.Lock()

    def _burst(self, key, when, threshold):
        bucket = self.ssh_windows if key[0] == "ssh" else self.web_windows
        with self._lock:
            stamps = bucket.setdefault(key, deque(maxlen=threshold))
            bucket.move_to_end(key)
            if len(bucket) > 4096:
                bucket.popitem(last=False)
            if stamps and when < stamps[-1] - 120:
                return False
            values = sorted((*stamps, when))
            newest = values[-1]
            stamps.clear()
            stamps.extend(value for value in values if value >= newest - 120)
            return len(stamps) >= threshold

    def classify(self, record):
        ip = normalize_ip(str(record["source_ip"]))
        when = _timestamp(record.get("timestamp"))
        path = str(record.get("path", ""))
        agent = str(record.get("user_agent", ""))
        status = str(record.get("status", ""))
        event = str(record.get("event_type", ""))
        if event.lower() == "ssh_failure":
            burst = self._burst(("ssh", ip), when.timestamp(), 5)
            return ip, when, "SSH Brute Force" if burst else "SSH Authentication Failure", "High Risk" if burst else "Normal"
        if SIGNATURE.search(_unquote_deep(path)):
            return ip, when, "Suspicious HTTP Request", "High Risk"
        scan_burst = status in {"404", "403"} and self._burst(("web", ip), when.timestamp(), 15)
        if SCANNER.search(agent) or scan_burst:
            return ip, when, "Scanner Activity", "Suspicious"
        if (len(status) == 3 and status.isdecimal() and status.startswith("5")) and path:
            return ip, when, "HTTP Service Error", "Suspicious"
        if event.casefold() in {"denied connection", "deny", "blocked", "drop", "firewall denied", "firewall denial"}:
            return ip, when, "Firewall Denial", "Suspicious"
        if event.casefold() in {"fail2ban block", "sudo auth failure"}:
            return ip, when, event, "High Risk"
        return ip, when, event[:80] or "Observed Traffic", "Normal"

    def ingest(self, db, name, contents, kind, source_kind="upload"):
        if kind == "json":
            parsed = json.loads(contents)
            records = parsed if isinstance(parsed, list) else [parsed]
            pairs = ((row, json.dumps(row, sort_keys=True, ensure_ascii=False)) for row in records)
        elif kind == "csv":
            pairs = ((row, json.dumps(row, sort_keys=False, ensure_ascii=False))
                     for row in csv.DictReader(io.StringIO(contents)))
        else:
            pairs = ((parse_line(line) if len(line) <= MAX_LINE else None, line) for line in contents.splitlines())
        imported = []
        skipped = 0
        seen_raw = set()
        for row, raw in pairs:
            if not isinstance(row, dict) or len(raw) > MAX_LINE:
                skipped += 1
                continue
            try:
                ip, when, event, severity = self.classify(row)
            except (KeyError, ValueError, TypeError, OverflowError):
                skipped += 1
                continue
            identity = f"sample\0{name}" if source_kind == "sample" else name
            if (identity, raw) in seen_raw and severity != "Normal":
                uid = hashlib.sha256(f"{identity}\0{severity}\0{event}\0{raw}".encode()).hexdigest()
            else:
                uid = hashlib.sha256(f"{identity}\0{raw}".encode()).hexdigest()
            seen_raw.add((identity, raw))
            target = str(row.get("target_host") or "Local Host")[:80]
            imported.append((uid, when.astimezone(timezone.utc).isoformat(timespec="microseconds"), ip, target, event, severity, name, raw, source_kind))
        with db.connect(write=True) as conn:
            changes = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO incidents(incident_uid,timestamp,source_ip,target_host,event_type,severity,"
                "source_log,raw_line,source_kind) VALUES (?,?,?,?,?,?,?,?,?)", imported,
            )
            inserted = conn.total_changes - changes
        return {"inserted": inserted, "skipped": skipped, "duplicates": len(imported) - inserted}


class Tailer:
    def __init__(self, db, paths, stop, interval=5, detector=None):
        self.db = db
        self._lock = threading.Lock()
        self.paths = []
        seen = set()
        for raw in paths:
            item = Path(raw)
            key = str(item)
            if key not in seen:
                seen.add(key)
                self.paths.append(item)
        self.stop = stop
        self.interval = interval
        self.positions = {}
        self.unavailable = set()
        self.detector = detector or Detector()

    def add_paths(self, new_paths):
        added = []
        with self._lock:
            existing = {str(p) for p in self.paths}
            for raw in new_paths:
                item = Path(raw)
                key = str(item)
                if key not in existing:
                    existing.add(key)
                    self.paths.append(item)
                    added.append(key)
        return added

    def remove_path(self, raw_path):
        target = str(Path(raw_path))
        with self._lock:
            self.paths = [p for p in self.paths if str(p) != target]
            for key in list(self.positions):
                if str(key) == target:
                    self.positions.pop(key, None)
            self.unavailable = {p for p in self.unavailable if str(p) != target}

    def poll(self):
        with self._lock:
            current_paths = list(self.paths)
        for path in current_paths:
            try:
                with path.open("rb") as handle:
                    stat = os.fstat(handle.fileno())
                    identity = (stat.st_dev, stat.st_ino)
                    with self._lock:
                        initial = 0 if path in self.unavailable else stat.st_size
                        old_identity, offset, discard = self.positions.get(path, (identity, initial, False))
                        self.unavailable.discard(path)
                    if old_identity != identity or stat.st_size < offset:
                        offset, discard = 0, False
                    handle.seek(offset)
                    data = handle.read(262_144)
                    if discard and b"\n" in data:
                        split = data.index(b"\n") + 1
                        data, offset, discard = data[split:], offset + split, False
                    if discard:
                        with self._lock:
                            self.positions[path] = (identity, offset + len(data), True)
                        continue
                    end = data.rfind(b"\n") + 1
                    if end:
                        self.detector.ingest(self.db, str(path), data[:end].decode("utf-8", errors="replace"), "log", "live")
                    tail = len(data) - end
                    discard = tail > MAX_LINE
                    with self._lock:
                        self.positions[path] = (identity, offset + (len(data) if discard else end), discard)
            except OSError:
                with self._lock:
                    self.unavailable.add(path)
                continue

    def status(self):
        items = []
        with self._lock:
            snapshot = list(self.paths)
            offsets = {str(k): v[1] for k, v in self.positions.items()}
        for path in snapshot:
            if not path.exists():
                state = "Not found"
            elif not os.access(path, os.R_OK):
                state = "No permission"
            else:
                state = "Active"
            items.append({"path": str(path), "state": state, "bytes_read": offsets.get(str(path), 0)})
        return items

    def run(self):
        while not self.stop.is_set():
            try:
                self.poll()
            except Exception:
                logging.getLogger(__name__).warning("A log batch could not be read")
            self.stop.wait(self.interval)
