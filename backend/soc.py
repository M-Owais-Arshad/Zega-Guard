import csv
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .ai_search import SearchProblem, containment, render_svg
from .auth import Admin
from .database import DEFAULT_HOSTS, ROOT, audit, seed_topology, utcnow
from .log_parser import Detector
from .zero_trust import normalize_ip

router = APIRouter(prefix="/api")
ALGORITHMS = ("bfs", "dfs", "ucs", "astar")
SAMPLES = {"auth.log": "log", "nginx_access.log": "log", "firewall.csv": "csv"}
Scope = Literal["all", "operations", "sample"]
SCOPE_FILTER = "(?='all' OR (?='sample' AND source_kind='sample') OR (?='operations' AND source_kind<>'sample'))"


class Upload(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=1_500_000)


class HostInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    ip: str = Field(max_length=64)
    role: str = Field(min_length=1, max_length=60)
    cvss_score: float = Field(default=5, ge=0, le=10, allow_inf_nan=False)
    x: int = Field(default=100, ge=30, le=2000)
    y: int = Field(default=100, ge=30, le=2000)
    is_isolated: bool = False


class LinkInput(BaseModel):
    source_host: str = Field(min_length=1, max_length=80)
    target_host: str = Field(min_length=1, max_length=80)
    port: int = Field(default=443, ge=1, le=65535)
    protocol: Literal["TCP", "UDP"] = "TCP"
    friction: int = Field(default=1, ge=0, le=1000)
    is_blocked: bool = False


class RouteInput(BaseModel):
    start_host: str = Field(min_length=1, max_length=80)
    goal_host: str = Field(min_length=1, max_length=80)
    radius: int = Field(default=2, ge=0, le=10)


class SearchInput(RouteInput):
    algorithm: Literal["bfs", "dfs", "ucs", "astar"]


def _rows(conn, query, params=()):
    return [dict(row) for row in conn.execute(query, params)]


def _audit(conn, request, user, action, details):
    audit(conn, user["username"], request.state.client_ip, action, details)


def _topology(conn):
    return _rows(conn, "SELECT * FROM hosts ORDER BY id"), _rows(conn, "SELECT * FROM links ORDER BY id")


def _host_values(payload):
    try:
        ip = normalize_ip(payload.ip.strip())
    except ValueError as exc:
        raise HTTPException(400, "Invalid host IP address") from exc
    name, role = payload.name.strip(), payload.role.strip()
    if not name or not role:
        raise HTTPException(400, "Host name and role are required")
    return name, ip, role, payload.cvss_score, payload.x, payload.y, int(payload.is_isolated)


@router.get("/overview")
def overview(request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        incidents = {row[0]: row[1] for row in conn.execute(
            "SELECT severity,COUNT(*) FROM incidents WHERE source_kind<>'sample' GROUP BY severity")}
        open_counts = {row[0]: row[1] for row in conn.execute(
            "SELECT status,COUNT(*) FROM incidents WHERE source_kind<>'sample' GROUP BY status")}
        sample_count = conn.execute("SELECT COUNT(*) FROM incidents WHERE source_kind='sample'").fetchone()[0]
        hosts = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        links = conn.execute("SELECT COUNT(*) FROM links").fetchone()[0]
        last = _rows(conn, "SELECT id,timestamp,event_type,source_ip,severity,status,source_kind FROM incidents "
                     "WHERE source_kind<>'sample' ORDER BY id DESC LIMIT 8")
    tailer = getattr(request.app.state, "tailer", None)
    return {"incidents": incidents, "hosts": hosts, "links": links, "recent": last,
            "access": request.app.state.access.current(), "open_counts": open_counts, "sample_count": sample_count,
            "monitored_logs": tailer.status() if tailer else []}


@router.get("/overview/activity")
def overview_activity(request: Request, user: Admin, hours: int = Query(24)):
    if hours not in (24, 168):
        raise HTTPException(400, "hours must be 24 or 168")
    since = (datetime.now(timezone.utc) - timedelta(hours=hours + 24)).isoformat(timespec="microseconds")
    with request.app.state.db.connect() as conn:
        return _rows(
            conn,
            "SELECT id,timestamp,severity FROM incidents WHERE source_kind<>'sample' AND timestamp>=? "
            "ORDER BY id DESC LIMIT 2000",
            (since,),
        )


@router.get("/incidents")
def incidents(request: Request, user: Admin, severity: Literal["Normal", "Suspicious", "High Risk"] | None = None,
              status: Literal["New", "Investigating", "Resolved"] | None = None,
              limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
              scope: Scope = "all", q: str = Query("", max_length=120),
              source_log: str = Query("", max_length=500)):
    term = q.strip().lower()
    source_file = source_log.strip()
    with request.app.state.db.connect() as conn:
        return _rows(conn, "SELECT * FROM incidents WHERE (? IS NULL OR severity=?) AND (? IS NULL OR status=?) "
                     "AND " + SCOPE_FILTER + " AND (?='' OR source_log=?) "
                     "AND (?='' OR instr(lower(event_type),?) OR instr(source_ip,?) "
                     "OR instr(lower(target_host),?) OR instr(lower(source_log),?)) ORDER BY id DESC LIMIT ? OFFSET ?",
                     (severity, severity, status, status, scope, scope, scope, source_file, source_file,
                      term, term, term, term, term, limit, offset))


def _matched_target(incident, hosts):
    target = incident["target_host"].strip().casefold()
    matches = [host["name"] for host in hosts if target in (host["name"].casefold(), host["ip"].casefold())]
    if len(matches) == 1 and any(host["name"] == matches[0] and not host["is_isolated"] for host in hosts):
        return matches[0]
    return None


@router.get("/incidents/{incident_id}")
def incident_detail(incident_id: int, request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Incident not found")
        hosts = _rows(conn, "SELECT name,ip,is_isolated FROM hosts")
        history = _rows(conn, "SELECT timestamp,actor,details FROM audit_logs WHERE event_action='incident.respond' "
                        "AND CASE WHEN json_valid(details) THEN json_extract(details,'$.id') END=? "
                        "ORDER BY id DESC LIMIT 30", (incident_id,))
    return {**dict(row), "matched_host": _matched_target(row, hosts), "history": [
        {"timestamp": entry["timestamp"], "actor": entry["actor"], **json.loads(entry["details"])}
        for entry in history
    ]}


@router.post("/logs/ingest")
def ingest(payload: Upload, request: Request, user: Admin):
    name = payload.filename.replace("\\", "/").rsplit("/", 1)[-1]
    kind = name.rsplit(".", 1)[-1].lower()
    if kind not in {"log", "csv", "json"} or "." not in name:
        raise HTTPException(400, "Choose a .log, .csv or .json file")
    try:
        detector = getattr(request.app.state, "detector", None) or Detector()
        result = detector.ingest(request.app.state.db, name, payload.content, kind)
    except (ValueError, csv.Error, RecursionError) as exc:
        raise HTTPException(400, "Invalid log content") from exc
    with request.app.state.db.connect(write=True) as conn:
        _audit(conn, request, user, "logs.ingest", {"file": name, **result})
    return result


class LogPathInput(BaseModel):
    path: str = Field(min_length=1, max_length=500)


_FORBIDDEN_PREFIXES = ("/proc", "/sys", "/dev", "/root/.ssh", "/etc/shadow")


def _is_forbidden_path(target: Path):
    text = str(target).replace("\\", "/")
    return any(text == prefix or text.startswith(prefix + "/") for prefix in _FORBIDDEN_PREFIXES)


def _is_allowed_log_root(resolved: Path):
    raw = os.getenv("ZEGA_GUARD_ALLOWED_LOG_DIRS", "").strip()
    if not raw:
        return True
    for entry in raw.split(os.pathsep):
        entry = entry.strip()
        if not entry:
            continue
        try:
            root = Path(entry).resolve(strict=False)
            if resolved == root or root in resolved.parents:
                return True
        except (OSError, RuntimeError):
            continue
    return False


def _scan_server_log_path(raw_path: str):
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("Enter a valid server file or folder path")
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        raise ValueError("Enter an absolute file or folder path")
    if candidate.is_symlink():
        raise ValueError("Symlinks cannot be added directly to live monitoring")
    if _is_forbidden_path(candidate):
        raise ValueError("Scanning system pseudo-filesystems is not allowed")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("Path does not exist or cannot be accessed") from exc
    if _is_forbidden_path(resolved):
        raise ValueError("Scanning system pseudo-filesystems is not allowed")
    if not _is_allowed_log_root(resolved):
        raise ValueError("Path is outside ZEGA_GUARD_ALLOWED_LOG_DIRS")
    if resolved.is_file():
        if resolved.suffix.lower() != ".log":
            raise ValueError("Only .log files can be added to live monitoring")
        if not os.access(resolved, os.R_OK):
            raise ValueError("File is not readable by the Zega Guard service user")
        return "file", [resolved]
    if resolved.is_dir():
        found = []
        base_depth = len(resolved.parts)
        for root_str, dirs, files in os.walk(resolved, followlinks=False):
            current = Path(root_str)
            if len(current.parts) - base_depth >= 2:
                dirs[:] = []
            dirs[:] = sorted(d for d in dirs if not _is_forbidden_path(current / d))
            for name in sorted(files):
                if not name.lower().endswith(".log"):
                    continue
                item = current / name
                if item.is_symlink():
                    continue
                try:
                    real = item.resolve(strict=True)
                except OSError:
                    continue
                if _is_forbidden_path(real) or not real.is_file() or not os.access(real, os.R_OK):
                    continue
                found.append(real)
                if len(found) >= 25:
                    return "directory", found
        if not found:
            raise ValueError("No readable .log files found in that folder")
        return "directory", found
    raise ValueError("Path must be a readable .log file or folder")


@router.get("/logs/sources")
def list_log_sources(request: Request, user: Admin, scope: Scope = "operations"):
    tailer = getattr(request.app.state, "tailer", None)
    live_sources = tailer.status() if tailer else []
    live_state = {item["path"]: item["state"] for item in live_sources}
    kind_rank = {"live": 3, "upload": 2, "system": 1, "sample": 1, "legacy": 0}
    by_file = {}
    with request.app.state.db.connect() as conn:
        custom = [row[0] for row in conn.execute("SELECT path FROM monitored_paths ORDER BY id")]
        rows = _rows(
            conn,
            "SELECT source_log, source_kind, COUNT(*) AS total FROM incidents WHERE " + SCOPE_FILTER
            + " GROUP BY source_log, source_kind ORDER BY total DESC, source_log ASC",
            (scope, scope, scope),
        )
    for row in rows:
        name = row["source_log"]
        existing = by_file.get(name)
        if existing:
            existing["count"] += row["total"]
            if kind_rank.get(row["source_kind"], 0) > kind_rank.get(existing["source_kind"], 0):
                existing["source_kind"] = row["source_kind"]
        else:
            by_file[name] = {
                "source_log": name,
                "source_kind": row["source_kind"],
                "count": row["total"],
                "state": live_state.get(name),
            }
    if scope != "sample":
        for item in live_sources:
            path = item["path"]
            if path not in by_file:
                by_file[path] = {
                    "source_log": path,
                    "source_kind": "live",
                    "count": 0,
                    "state": item["state"],
                }
            elif by_file[path]["state"] is None:
                by_file[path]["state"] = item["state"]
    log_files = sorted(by_file.values(), key=lambda entry: (-entry["count"], entry["source_log"]))
    return {"sources": live_sources, "custom_paths": custom, "log_files": log_files}


@router.post("/logs/sources/scan")
def scan_log_source(payload: LogPathInput, request: Request, user: Admin):
    try:
        kind, discovered = _scan_server_log_path(payload.path)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    discovered_strs = [str(p) for p in discovered]
    added = []
    already = []
    with request.app.state.db.connect(write=True) as conn:
        for path_str in discovered_strs:
            cur = conn.execute(
                "INSERT OR IGNORE INTO monitored_paths(path,added_by,created_at) VALUES (?,?,?)",
                (path_str, user["username"], utcnow()),
            )
            if cur.rowcount:
                added.append(path_str)
            else:
                already.append(path_str)
        _audit(conn, request, user, "logs.source.add", {
            "scanned_path": payload.path.strip(), "kind": kind,
            "added": len(added), "total_found": len(discovered_strs),
        })
    tailer = getattr(request.app.state, "tailer", None)
    if tailer:
        tailer.add_paths(discovered)
    return {"scanned_path": payload.path.strip(), "kind": kind, "added": added,
            "already_monitored": already, "total_found": len(discovered_strs)}


@router.delete("/logs/sources")
def remove_log_source(request: Request, user: Admin, path: str = Query(..., min_length=1, max_length=500)):
    cleaned = path.strip()
    with request.app.state.db.connect(write=True) as conn:
        deleted = conn.execute("DELETE FROM monitored_paths WHERE path=?", (cleaned,)).rowcount
        if not deleted:
            raise HTTPException(404, "Custom log path not found")
        _audit(conn, request, user, "logs.source.remove", {"path": cleaned})
    env_paths = getattr(request.app.state, "env_log_paths", set())
    tailer = getattr(request.app.state, "tailer", None)
    if tailer and cleaned not in env_paths:
        tailer.remove_path(cleaned)
    return {"ok": True}


@router.get("/topology/hosts")
def hosts(request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        rows, links = _topology(conn)
    return {"hosts": rows, "svg": render_svg(rows, links)}


@router.post("/topology/hosts", status_code=201)
def add_host(payload: HostInput, request: Request, user: Admin):
    values = _host_values(payload)
    try:
        with request.app.state.db.connect(write=True) as conn:
            if conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] >= 120:
                raise HTTPException(409, "Topology is limited to 120 hosts")
            new = conn.execute("INSERT INTO hosts(name,ip,role,cvss_score,x,y,is_isolated) VALUES (?,?,?,?,?,?,?)", values)
            _audit(conn, request, user, "topology.host.add",
                   {"id": new.lastrowid, "host": values[0], "ip": values[1], "role": values[2]})
            return dict(conn.execute("SELECT * FROM hosts WHERE id=?", (new.lastrowid,)).fetchone())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Host name already exists") from exc


@router.put("/topology/hosts/{host_id}")
def edit_host(host_id: int, payload: HostInput, request: Request, user: Admin):
    values = _host_values(payload)
    try:
        with request.app.state.db.connect(write=True) as conn:
            current = conn.execute("SELECT name FROM hosts WHERE id=?", (host_id,)).fetchone()
            if not current:
                raise HTTPException(404, "Host not found")
            conn.execute("UPDATE hosts SET name=?,ip=?,role=?,cvss_score=?,x=?,y=?,is_isolated=? WHERE id=?",
                         (*values, host_id))
            conn.execute("UPDATE links SET source_host=? WHERE source_host=?", (values[0], current["name"]))
            conn.execute("UPDATE links SET target_host=? WHERE target_host=?", (values[0], current["name"]))
            details = {"id": host_id, "host": values[0], "ip": values[1], "role": values[2]}
            if current["name"] != values[0]:
                details["previous_host"] = current["name"]
            _audit(conn, request, user, "topology.host.edit", details)
            return dict(conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Host name already exists") from exc


@router.delete("/topology/hosts/{host_id}")
def delete_host(host_id: int, request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        host = conn.execute("SELECT name,ip FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not host:
            raise HTTPException(404, "Host not found")
        conn.execute("DELETE FROM links WHERE source_host=? OR target_host=?", (host["name"], host["name"]))
        conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        _audit(conn, request, user, "topology.host.delete",
               {"id": host_id, "host": host["name"], "ip": host["ip"]})
    return {"ok": True}


@router.get("/topology/links")
def links(request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        return _rows(conn, "SELECT * FROM links ORDER BY id")


@router.post("/topology/links", status_code=201)
def add_link(payload: LinkInput, request: Request, user: Admin):
    return _save_link(payload, request, user)


@router.put("/topology/links/{link_id}")
def edit_link(link_id: int, payload: LinkInput, request: Request, user: Admin):
    return _save_link(payload, request, user, link_id)


def _save_link(payload, request, user, link_id=None):
    try:
        with request.app.state.db.connect(write=True) as conn:
            if link_id is None and conn.execute("SELECT COUNT(*) FROM links").fetchone()[0] >= 400:
                raise HTTPException(409, "Topology is limited to 400 links")
            endpoints = conn.execute("SELECT COUNT(*) FROM hosts WHERE name IN (?,?)",
                                     (payload.source_host, payload.target_host)).fetchone()[0]
            if endpoints != 2:
                raise HTTPException(400, "Choose two distinct existing hosts")
            values = (payload.source_host, payload.target_host, payload.port, payload.protocol, payload.friction,
                      int(payload.is_blocked))
            if link_id is None:
                link_id = conn.execute(
                    "INSERT INTO links(source_host,target_host,port,protocol,friction,is_blocked) VALUES (?,?,?,?,?,?)",
                    values,
                ).lastrowid
                action = "add"
            else:
                changed = conn.execute(
                    "UPDATE links SET source_host=?,target_host=?,port=?,protocol=?,friction=?,is_blocked=? WHERE id=?",
                    (*values, link_id),
                )
                if not changed.rowcount:
                    raise HTTPException(404, "Link not found")
                action = "edit"
            _audit(conn, request, user, f"topology.link.{action}", {
                "id": link_id, "source": payload.source_host, "target": payload.target_host,
                "protocol": payload.protocol, "port": payload.port,
            })
            return dict(conn.execute("SELECT * FROM links WHERE id=?", (link_id,)).fetchone())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "A link already exists for this directed host pair") from exc


@router.delete("/topology/links/{link_id}")
def delete_link(link_id: int, request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        link = conn.execute("SELECT source_host,target_host,protocol,port FROM links WHERE id=?", (link_id,)).fetchone()
        if not link:
            raise HTTPException(404, "Link not found")
        conn.execute("DELETE FROM links WHERE id=?", (link_id,))
        _audit(conn, request, user, "topology.link.delete", {
            "id": link_id, "source": link["source_host"], "target": link["target_host"],
            "protocol": link["protocol"], "port": link["port"],
        })
    return {"ok": True}


@router.post("/topology/reset")
def reset(request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        conn.execute("DELETE FROM links")
        conn.execute("DELETE FROM hosts")
        seed_topology(conn)
        _audit(conn, request, user, "topology.reset", {})
    return {"ok": True}


def _detect_local_server():
    hostname = (socket.gethostname() or "local-server").strip()[:80]
    ip = "127.0.0.1"
    probe = None
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 80))
        candidate = probe.getsockname()[0]
        if candidate:
            ip = normalize_ip(candidate)
    except (OSError, ValueError):
        pass
    finally:
        if probe is not None:
            probe.close()
    ports = []
    ss_bin = shutil.which("ss")
    if ss_bin:
        try:
            out = subprocess.run([ss_bin, "-tlnH"], capture_output=True, text=True, timeout=2, check=False).stdout
            found = set()
            for line in out.splitlines():
                cols = line.split()
                if len(cols) >= 4:
                    match = re.search(r":(\d+)$", cols[3])
                    if match:
                        port = int(match.group(1))
                        if 1 <= port <= 65535:
                            found.add(port)
            ports = sorted(found)[:15]
        except (subprocess.SubprocessError, OSError, ValueError):
            ports = []
    return hostname, ip, ports


@router.post("/topology/discover-local")
def discover_local(request: Request, user: Admin):
    name, ip, ports = _detect_local_server()
    sample_pairs = {(row[0], row[1]) for row in DEFAULT_HOSTS}
    with request.app.state.db.connect(write=True) as conn:
        removed_samples = 0
        for row in conn.execute("SELECT id,name,ip FROM hosts").fetchall():
            if (row["name"], row["ip"]) in sample_pairs and (row["name"] != name or row["ip"] != ip):
                conn.execute("DELETE FROM links WHERE source_host=? OR target_host=?", (row["name"], row["name"]))
                conn.execute("DELETE FROM hosts WHERE id=?", (row["id"],))
                removed_samples += 1
        existing = conn.execute("SELECT * FROM hosts WHERE name=? OR ip=? LIMIT 1", (name, ip)).fetchone()
        if existing:
            conn.execute("UPDATE hosts SET name=?,ip=?,role=? WHERE id=?",
                         (name, ip, existing["role"] or "Local Server", existing["id"]))
            host = dict(conn.execute("SELECT * FROM hosts WHERE id=?", (existing["id"],)).fetchone())
            created = False
        else:
            count = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
            if count >= 120:
                raise HTTPException(400, "Topology host limit reached (120)")
            cur = conn.execute(
                "INSERT INTO hosts(name,ip,role,cvss_score,x,y,is_isolated) VALUES (?,?,?,?,?,?,0)",
                (name, ip, "Local Server", 5.0, 260, 220),
            )
            host = dict(conn.execute("SELECT * FROM hosts WHERE id=?", (cur.lastrowid,)).fetchone())
            created = True
        _audit(conn, request, user, "topology.discover_local",
               {"host": name, "ip": ip, "ports": ports, "created": created, "removed_samples": removed_samples})
    return {"host": host, "created": created, "ports": ports, "removed_samples": removed_samples}


def _search(payload, algorithms, db):
    with db.connect() as conn:
        nodes, edges = _topology(conn)
    try:
        problem = SearchProblem(nodes, edges)
        results = [problem.search(payload.start_host, payload.goal_host, algorithm) for algorithm in algorithms]
        radius = {name: hops for name, hops in problem.distances(payload.start_host).items() if hops <= payload.radius}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    with db.connect(write=True) as conn:
        conn.executemany(
            "INSERT INTO search_runs(timestamp,start_host,goal_host,algorithm,path_json,hops,total_cost,nodes_expanded,"
            "execution_time_ms) VALUES (?,?,?,?,?,?,?,?,?)",
            ((utcnow(), payload.start_host, payload.goal_host, item["algorithm"], json.dumps(item["path"]),
              item["hops"] if item["found"] else -1, item["total_cost"] if item["found"] else -1,
              item["nodes_expanded"], item["execution_time_ms"]) for item in results),
        )
    highlight = next((item["path"] for item in results if item["algorithm"] == "astar" and item["found"]),
                     results[0]["path"])
    return {"results": results, "blast_radius": radius, "svg": render_svg(nodes, edges, highlight),
            "formulation": problem.describe(payload.start_host, payload.goal_host)}


@router.post("/ai/search")
def search(payload: SearchInput, request: Request, user: Admin):
    return _search(payload, (payload.algorithm,), request.app.state.db)


@router.post("/ai/compare")
def compare(payload: RouteInput, request: Request, user: Admin):
    return _search(payload, ALGORITHMS, request.app.state.db)


@router.get("/ai/history")
def search_history(request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        return _rows(
            conn,
            "SELECT id,timestamp,start_host,goal_host,algorithm,hops,total_cost,nodes_expanded,execution_time_ms "
            "FROM search_runs ORDER BY id DESC LIMIT 20",
        )


@router.post("/ai/containment")
def isolate_options(payload: RouteInput, request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        nodes, edges = _topology(conn)
    try:
        return containment(nodes, edges, payload.start_host, payload.goal_host)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/logs/sample/{name}")
def ingest_sample(name: str, request: Request, user: Admin):
    kind = SAMPLES.get(name)
    if not kind:
        raise HTTPException(404, "Sample log not found")
    path = ROOT / "sample_logs" / name
    if not path.is_file():
        raise HTTPException(404, "Sample log file missing")
    summary = Detector().ingest(request.app.state.db, name, path.read_text(encoding="utf-8"), kind, "sample")
    with request.app.state.db.connect(write=True) as conn:
        _audit(conn, request, user, "logs.sample_ingest", {"filename": name, **summary})
    return summary


@router.post("/ai/auto-triage")
def auto_triage(request: Request, user: Admin, scope: Scope = "operations"):
    db = request.app.state.db
    with db.connect() as conn:
        pending = _rows(conn, "SELECT id,event_type,severity,target_host FROM incidents WHERE status='New' AND "
                        + SCOPE_FILTER + " ORDER BY CASE severity WHEN 'High Risk' THEN 0 WHEN 'Suspicious' THEN 1 "
                        "ELSE 2 END, id DESC LIMIT 50", (scope, scope, scope))
        hosts = _rows(conn, "SELECT name,ip,is_isolated FROM hosts")
    traces = []
    for row in pending:
        if row["event_type"] == "HTTP Service Error":
            recommendation = "Check application health and correlate with the upstream error log."
        elif row["event_type"] == "Firewall Denial":
            recommendation = "Confirm the denial matches the intended access policy."
        elif row["severity"] == "Normal":
            recommendation = "Review supporting activity before resolving this record."
        else:
            recommendation = "Inspect raw evidence and correlate activity on the affected service."
        traces.append({"id": row["id"], "event_type": row["event_type"], "severity": row["severity"],
                       "matched_host": _matched_target(row, hosts), "recommendation": recommendation})
    return {"processed": len(traces), "traces": traces, "read_only": True}
