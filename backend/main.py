import hashlib
import ipaddress
import logging
import os
import sqlite3
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .auth import Admin, Auth, RateLimit
from .database import ROOT, Database, utcnow
from .firewall import Firewall
from .log_parser import Detector, Tailer
from .remediation import router as remediation_router
from .soc import router as soc_router
from .telegram_bot import TelegramBot, telegram_call
from .zero_trust import Access, client_ip


def _parse_trusted_proxies(raw):
    networks = []
    for item in (raw or "").split(","):
        token = item.strip()
        if not token:
            continue
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            logging.getLogger(__name__).warning("Ignoring invalid ZEGA_GUARD_TRUSTED_PROXIES entry")
    return tuple(networks)


def _security_headers(response, *, cache_control="no-store"):
    response.headers["Cache-Control"] = cache_control
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    return response


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChangeInput(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class AccessInput(BaseModel):
    lockdown_enabled: bool
    whitelist_ip: str = Field(default="", max_length=64)
    backup_ip: str = Field(default="", max_length=64)
    enforce_kernel: bool = False
    protected_ports: str = Field(default="2098", max_length=120)


class Confirmation(BaseModel):
    updated_at: str = Field(min_length=1, max_length=40)


def _deny_event(db, ip):
    bucket = int(time.time() // 60)
    uid = hashlib.sha256(f"deny:{ip}:{bucket}".encode()).hexdigest()
    with db.connect(write=True) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO incidents(incident_uid,timestamp,source_ip,target_host,event_type,severity,"
            "source_log,raw_line,source_kind) VALUES (?,?,?,?,?,?,?,?,'system')",
            (uid, utcnow(), ip, "Zega Guard", "Unauthorized Access", "High Risk", "access", ""),
        )


def _auth_incident(db, ip, event_type, severity):
    bucket = int(time.time() // 60)
    uid = hashlib.sha256(f"auth:{event_type}:{ip}:{bucket}".encode()).hexdigest()
    with db.connect(write=True) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO incidents(incident_uid,timestamp,source_ip,target_host,event_type,severity,"
            "source_log,raw_line,source_kind) VALUES (?,?,?,?,?,?,?,?,'system')",
            (uid, utcnow(), ip, "Zega Guard Panel", event_type, severity, "auth", ""),
        )


def create_app(db_path=None, *, bootstrap=None, firewall=None, window=60, log_paths=(), telegram=telegram_call,
               start_telegram=True):
    db = Database(db_path)
    firewall = firewall if firewall is not None else Firewall(socket_path=os.getenv("ZEGA_GUARD_FIREWALL_SOCKET"))
    proxies = _parse_trusted_proxies(os.getenv("ZEGA_GUARD_TRUSTED_PROXIES", ""))
    denial_limit = RateLimit(attempts=1, seconds=60)
    password_limit = RateLimit(attempts=5, seconds=900)
    detector = Detector()

    @asynccontextmanager
    async def lifespan(application):
        db.initialize()
        try:
            db.prune()
        except sqlite3.Error:
            logging.getLogger(__name__).warning("Initial database pruning skipped")
        auth = Auth(db)
        if bootstrap:
            auth.bootstrap(*bootstrap)
        access = Access(db, firewall=firewall, window=window)
        try:
            access.rollback("system", "", expired_only=True)
            if isinstance(firewall, Firewall):
                firewall.reconcile(access)
        except (RuntimeError, OSError, sqlite3.Error):
            logging.getLogger(__name__).error("Firewall reconciliation failed at startup. Recovery remains available.")
        application.state.db = db
        application.state.auth = auth
        application.state.access = access
        application.state.detector = detector
        bot = TelegramBot(db, access, access.stopped, transport=telegram)
        application.state.bot = bot
        workers = [threading.Thread(target=access.watch, daemon=True, name="zega-guard-access")]
        env_paths = tuple(str(p) for p in log_paths)
        with db.connect() as conn:
            saved_paths = tuple(row[0] for row in conn.execute("SELECT path FROM monitored_paths ORDER BY id"))
        application.state.env_log_paths = set(env_paths)
        tailer = Tailer(db, (*env_paths, *saved_paths), access.stopped, detector=detector)
        application.state.tailer = tailer
        workers.append(threading.Thread(target=tailer.run, daemon=True, name="zega-guard-logs"))
        if start_telegram:
            workers.append(threading.Thread(target=bot.run, daemon=True, name="zega-guard-telegram"))
        for worker in workers:
            worker.start()
        try:
            yield
        finally:
            access.stop()
            for worker in workers:
                worker.join(timeout=6)

    app = FastAPI(title="Zega Guard", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(soc_router)
    app.include_router(remediation_router)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return _security_headers(JSONResponse({"detail": "Request validation failed", "fields": [
            {"location": error["loc"], "type": error["type"]} for error in exc.errors()
        ]}, status_code=422))

    @app.exception_handler(sqlite3.Error)
    async def database_error(request, exc):
        logging.getLogger(__name__).error("Zega Guard database operation failed")
        return _security_headers(JSONResponse({"detail": "Database temporarily unavailable"}, status_code=503))

    @app.middleware("http")
    async def access_policy(request: Request, call_next):
        ip = client_ip(request, proxies)
        request.state.client_ip = ip
        if not await run_in_threadpool(app.state.access.allowed, ip):
            pending = await run_in_threadpool(lambda: app.state.access.current()["pending_confirm_until"])
            can_pending_rollback = (
                request.method == "POST"
                and request.url.path == "/api/access/rollback"
                and bool(pending)
                and pending > utcnow()
            )
            if can_pending_rollback:
                request.state.allow_pending_rollback = True
            else:
                if denial_limit.allow(ip):
                    await run_in_threadpool(_deny_event, db, ip)
                detail = (
                    f"Access denied - your current IP ({ip or 'unknown'}) is not in the pending whitelist. "
                    "Switch to the allowed IP to confirm, or wait for the 60s auto-rollback."
                    if pending else "Access denied"
                )
                return _security_headers(JSONResponse({"detail": detail}, status_code=403))
        if request.method in {"POST", "PUT", "PATCH"}:
            total = 0
            chunks = []
            async for chunk in request.stream():
                total += len(chunk)
                if total > 2_000_000:
                    return _security_headers(JSONResponse({"detail": "Request body exceeds 2 MB"}, status_code=413))
                chunks.append(chunk)
            request._body = b"".join(chunks)
        response = await call_next(request)
        cache_control = "public, max-age=300" if request.url.path.startswith("/assets/") and response.status_code == 200 else "no-store"
        return _security_headers(response, cache_control=cache_control)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    @app.get("/api/system/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/auth/login")
    def login(payload: LoginInput, request: Request):
        ip = request.state.client_ip
        if not app.state.auth.limit.allow(ip):
            _auth_incident(db, ip, "Panel Login Brute Force", "High Risk")
            raise HTTPException(429, "Too many login attempts")
        result = app.state.auth.login(payload.username, payload.password, ip)
        if not result:
            _auth_incident(db, ip, "Panel Login Failure", "Suspicious")
            raise HTTPException(401, "Invalid credentials")
        app.state.auth.limit.reset(ip)
        return result

    @app.post("/api/auth/logout")
    def logout(request: Request, user: Admin):
        app.state.auth.logout(request.state.token, user["username"], request.state.client_ip)
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(user: Admin):
        return user

    @app.post("/api/auth/password")
    def change_password(payload: PasswordChangeInput, request: Request, user: Admin):
        if not password_limit.allow((user["username"], request.state.client_ip)):
            raise HTTPException(429, "Too many password change attempts")
        try:
            app.state.auth.change_password(
                user["username"], payload.current_password, payload.new_password,
                request.state.client_ip, request.state.token,
            )
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    def _access_payload(state, request):
        return {
            **state,
            "client_ip": request.state.client_ip,
            "kernel_enforce_available": bool(getattr(firewall, "enabled", False)),
        }

    @app.get("/api/access/config")
    def access_config(request: Request, user: Admin):
        return _access_payload(app.state.access.current(), request)

    @app.put("/api/access/config")
    def update_access(payload: AccessInput, request: Request, user: Admin):
        try:
            policy = Access.policy(payload.lockdown_enabled, payload.whitelist_ip, payload.backup_ip,
                                   payload.enforce_kernel, payload.protected_ports)
            return _access_payload(app.state.access.set(policy, user["username"], request.state.client_ip), request)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except (RuntimeError, OSError) as exc:
            raise HTTPException(503, "Firewall update failed") from exc

    @app.post("/api/access/confirm")
    def confirm(payload: Confirmation, request: Request, user: Admin):
        try:
            return _access_payload(app.state.access.confirm(payload.updated_at, user["username"], request.state.client_ip), request)
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/access/rollback")
    def rollback(request: Request, user: Admin):
        try:
            result = app.state.access.rollback(user["username"], request.state.client_ip)
        except (RuntimeError, OSError) as exc:
            raise HTTPException(503, "Firewall rollback failed") from exc
        if result is None:
            raise HTTPException(409, "No pending change")
        return _access_payload(result, request)

    app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True), name="dashboard")
    return app


app = create_app(log_paths=tuple(filter(None, os.getenv("ZEGA_GUARD_LOG_PATHS", "").split(os.pathsep))))
