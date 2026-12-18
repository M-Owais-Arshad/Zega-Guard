import csv
import json
import sqlite3
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .ai_search import SearchProblem, containment, render_svg
from .auth import Admin
from .database import ROOT, audit, seed_topology, utcnow
from .log_parser import Detector
from .zero_trust import normalize_ip

router = APIRouter(prefix="/api")
ALGORITHMS = ("bfs", "dfs", "ucs", "astar")
SAMPLES = {"auth.log": "log", "nginx_access.log": "log", "firewall.csv": "csv"}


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
        incidents = {row[0]: row[1] for row in conn.execute("SELECT severity,COUNT(*) FROM incidents GROUP BY severity")}
        hosts = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        links = conn.execute("SELECT COUNT(*) FROM links").fetchone()[0]
        last = _rows(conn, "SELECT id,timestamp,event_type,source_ip,severity,status FROM incidents ORDER BY id DESC LIMIT 8")
    tailer = getattr(request.app.state, "tailer", None)
    return {"incidents": incidents, "hosts": hosts, "links": links, "recent": last,
            "access": request.app.state.access.current(),
            "monitored_logs": tailer.status() if tailer else []}


@router.get("/incidents")
def incidents(request: Request, user: Admin, severity: Literal["Normal", "Suspicious", "High Risk"] | None = None,
              status: Literal["New", "Investigating", "Resolved"] | None = None,
              limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    with request.app.state.db.connect() as conn:
        return _rows(conn, "SELECT * FROM incidents WHERE (? IS NULL OR severity=?) AND (? IS NULL OR status=?) "
                     "ORDER BY id DESC LIMIT ? OFFSET ?", (severity, severity, status, status, limit, offset))


@router.post("/logs/ingest")
def ingest(payload: Upload, request: Request, user: Admin):
    name = payload.filename.replace("\\", "/").rsplit("/", 1)[-1]
    kind = name.rsplit(".", 1)[-1].lower()
    if kind not in {"log", "csv", "json"} or "." not in name:
        raise HTTPException(400, "Choose a .log, .csv or .json file")
    try:
        result = Detector().ingest(request.app.state.db, name, payload.content, kind)
    except (ValueError, csv.Error, RecursionError) as exc:
        raise HTTPException(400, "Invalid log content") from exc
    with request.app.state.db.connect(write=True) as conn:
        _audit(conn, request, user, "logs.ingest", {"file": name, **result})
    return result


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
            _audit(conn, request, user, "topology.host.add", {"id": new.lastrowid})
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
            _audit(conn, request, user, "topology.host.edit", {"id": host_id})
            return dict(conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Host name already exists") from exc


@router.delete("/topology/hosts/{host_id}")
def delete_host(host_id: int, request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        host = conn.execute("SELECT name FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not host:
            raise HTTPException(404, "Host not found")
        conn.execute("DELETE FROM links WHERE source_host=? OR target_host=?", (host["name"], host["name"]))
        conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        _audit(conn, request, user, "topology.host.delete", {"id": host_id})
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
            _audit(conn, request, user, f"topology.link.{action}", {"id": link_id})
            return dict(conn.execute("SELECT * FROM links WHERE id=?", (link_id,)).fetchone())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "A link already exists for this directed host pair") from exc


@router.delete("/topology/links/{link_id}")
def delete_link(link_id: int, request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        if not conn.execute("DELETE FROM links WHERE id=?", (link_id,)).rowcount:
            raise HTTPException(404, "Link not found")
        _audit(conn, request, user, "topology.link.delete", {"id": link_id})
    return {"ok": True}


@router.post("/topology/reset")
def reset(request: Request, user: Admin):
    with request.app.state.db.connect(write=True) as conn:
        conn.execute("DELETE FROM links")
        conn.execute("DELETE FROM hosts")
        seed_topology(conn)
        _audit(conn, request, user, "topology.reset", {})
    return {"ok": True}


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
    return {"results": results, "blast_radius": radius, "svg": render_svg(nodes, edges, results[0]["path"]),
            "formulation": problem.describe(payload.start_host, payload.goal_host)}


@router.post("/ai/search")
def search(payload: SearchInput, request: Request, user: Admin):
    return _search(payload, (payload.algorithm,), request.app.state.db)


@router.post("/ai/compare")
def compare(payload: RouteInput, request: Request, user: Admin):
    return _search(payload, ALGORITHMS, request.app.state.db)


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
    summary = Detector().ingest(request.app.state.db, name, path.read_text(encoding="utf-8"), kind)
    with request.app.state.db.connect(write=True) as conn:
        _audit(conn, request, user, "logs.sample_ingest", {"filename": name, **summary})
    return summary


@router.post("/ai/auto-triage")
def auto_triage(request: Request, user: Admin):
    db = request.app.state.db
    with db.connect() as conn:
        pending = _rows(conn, "SELECT * FROM incidents WHERE status='New' ORDER BY id DESC LIMIT 50")
        nodes, edges = _topology(conn)
    if not pending:
        return {"processed": 0, "traces": []}

    active_names = [row["name"] for row in nodes if not row["is_isolated"]]
    ip_map = {row["ip"]: row["name"] for row in nodes if not row["is_isolated"]}
    goal = "Core Database" if "Core Database" in active_names else (active_names[-1] if active_names else "")
    problem = SearchProblem(nodes, edges) if active_names else None
    traces = []

    with db.connect(write=True) as conn:
        for row in pending:
            severity = row["severity"]
            new_status = "Resolved" if severity == "Normal" else "Investigating"
            start = ip_map.get(row["source_ip"], active_names[0] if active_names else "")
            route_info = {"path": [], "total_cost": None}
            blast_count = 0
            if problem and start and goal:
                route_info = problem.search(start, goal, "astar")
                blast_count = sum(1 for hops in problem.distances(start).values() if hops <= 2)

            action_note = "Logged & closed" if new_status == "Resolved" else "Flagged for investigation"
            if severity == "High Risk":
                try:
                    ip = normalize_ip(row["source_ip"])
                    cmd = f"sudo ufw deny proto tcp from {ip} to any port 2098"
                    conn.execute(
                        "INSERT INTO firewall_rules(target_ip,action,backend,command_text,created_at) VALUES (?,?,?,?,?)",
                        (ip, "review", "ufw", cmd, utcnow()),
                    )
                    action_note = "Generated UFW block rule"
                except ValueError:
                    pass

            conn.execute("UPDATE incidents SET status=? WHERE id=?", (new_status, row["id"]))
            traces.append({
                "id": row["id"],
                "event_type": row["event_type"],
                "severity": severity,
                "start_host": start or "N/A",
                "astar_cost": route_info["total_cost"] if route_info["total_cost"] is not None else "Unreachable",
                "blast_2hops": blast_count,
                "new_status": new_status,
                "action": action_note,
            })
        _audit(conn, request, user, "ai.auto_triage", {"processed": len(traces)})
    return {"processed": len(traces), "traces": traces}
