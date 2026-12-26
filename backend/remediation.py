import os
import re
from ipaddress import ip_address
from html import escape
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .auth import Admin, hash_password
from .database import audit, utcnow
from .telegram_bot import TOKEN, TelegramBot, decrypt_token, encrypt_token
from .zero_trust import normalize_ip

router = APIRouter(prefix="/api")


class ResponseInput(BaseModel):
    status: Literal["New", "Investigating", "Resolved"]
    advisory: Literal["iptables", "ufw", "netsh", "aws"] | None = None
    note: str = Field(default="", max_length=1000)


class TelegramInput(BaseModel):
    enabled: bool
    token: str | None = Field(default=None, max_length=125)
    admin_chat_id: str = Field(default="", max_length=20)
    bot_username: str = Field(default="", max_length=64)
    password: str | None = Field(default=None, min_length=12, max_length=256)
    session_ttl_minutes: int = Field(default=15, ge=1, le=15)


def _safe_advisory_port():
    raw = os.getenv("ZEGA_GUARD_PORT") or os.getenv("ZEGA_GUARD_PORTS", "2098").split(",")[0].strip() or "2098"
    try:
        value = int(raw)
    except ValueError:
        return 2098
    return value if 1 <= value <= 65535 else 2098


def advisory(platform, source):
    ip = normalize_ip(source)
    addr = ip_address(ip)
    if addr.is_loopback or addr.is_unspecified:
        raise ValueError("Cannot generate block rule for loopback or unspecified IP")
    port = _safe_advisory_port()
    if platform == "iptables":
        tool = "iptables" if addr.version == 4 else "ip6tables"
        return f"sudo {tool} -S ZEGA_GUARD_LOCK\nReview protected-port access from {ip} in the displayed rules."
    if platform == "ufw":
        return f"sudo ufw deny proto tcp from {ip} to any port {port}"
    if platform == "netsh":
        return f'netsh advfirewall firewall add rule name="Zega Guard-{ip}" dir=in action=block remoteip={ip}'
    prefix = 32 if addr.version == 4 else 128
    return (f"Review the affected security group's ingress sources for {ip}/{prefix}. Restrict the relevant rule to "
            "trusted CIDRs or sources. AWS security groups use allow rules.")


@router.post("/incidents/{incident_id}/respond")
def respond(incident_id: int, payload: ResponseInput, request: Request, user: Admin):
    ip = request.state.client_ip
    with request.app.state.db.connect(write=True) as conn:
        row = conn.execute("SELECT source_ip,source_kind FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Incident not found")
        guidance = None
        if payload.advisory:
            if row["source_kind"] == "sample":
                raise HTTPException(400, "Firewall guidance is available for operational incidents")
            try:
                guidance = advisory(payload.advisory, row["source_ip"])
            except ValueError as exc:
                raise HTTPException(400, "Incident has no valid source IP") from exc
            conn.execute("INSERT INTO firewall_rules(target_ip,action,backend,command_text,created_at) VALUES (?,?,?,?,?)",
                         (row["source_ip"], "review", payload.advisory, guidance, utcnow()))
        conn.execute("UPDATE incidents SET status=? WHERE id=?", (payload.status, incident_id))
        audit(conn, user["username"], ip, "incident.respond", {"id": incident_id, "status": payload.status,
                                                              "advisory": payload.advisory, "note": payload.note.strip()})
    return {"id": incident_id, "status": payload.status, "guidance": guidance}


@router.get("/telegram/config")
def telegram_config(request: Request, user: Admin):
    return TelegramBot.public(request.app.state.bot.config())


@router.put("/telegram/config")
def update_telegram(payload: TelegramInput, request: Request, user: Admin):
    if payload.token and not TOKEN.fullmatch(payload.token):
        raise HTTPException(400, "Invalid Telegram bot token format")
    if payload.admin_chat_id and not re.fullmatch(r"[1-9][0-9]{0,19}", payload.admin_chat_id):
        raise HTTPException(400, "Enter a private Telegram Chat ID")
    if payload.bot_username and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", payload.bot_username):
        raise HTTPException(400, "Invalid recovery username")
    password_hash = hash_password(payload.password) if payload.password else None
    with request.app.state.db.connect(write=True) as conn:
        config = dict(conn.execute("SELECT * FROM telegram_config WHERE id=1").fetchone())
        existing_plain = decrypt_token(request.app.state.db, config["bot_token"])
        token = existing_plain if payload.token is None else payload.token
        encoded = password_hash or config["bot_password_hash"]
        if payload.enabled and not all((token, payload.admin_chat_id, payload.bot_username, encoded)):
            raise HTTPException(400, "Configure token, private Chat ID, username, and password before enabling recovery")
        stored_token = encrypt_token(request.app.state.db, token)
        conn.execute(
            "UPDATE telegram_config SET enabled=?,bot_token=?,admin_chat_id=?,bot_username=?,bot_password_hash=?,"
            "session_ttl_minutes=?,updated_at=? WHERE id=1",
            (int(payload.enabled), stored_token, payload.admin_chat_id, payload.bot_username, encoded,
             payload.session_ttl_minutes, utcnow()),
        )
        audit(conn, user["username"], request.state.client_ip, "telegram.update", {"enabled": payload.enabled})
        updated = dict(conn.execute("SELECT * FROM telegram_config WHERE id=1").fetchone())
        updated["bot_token"] = token
    return TelegramBot.public(updated)


@router.post("/telegram/test")
def telegram_test(request: Request, user: Admin):
    bot = request.app.state.bot
    config = bot.config()
    token = config["bot_token"]
    if not token:
        raise HTTPException(400, "Configure a bot token first")
    try:
        identity = bot.transport(token, "getMe")
        webhook = bot.transport(token, "getWebhookInfo")
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(502, "Telegram connection test failed") from exc
    ok = bool(identity and identity.get("is_bot")) and not bool(webhook and webhook.get("url"))
    menu_sent = False
    if ok and config.get("admin_chat_id"):
        try:
            text, markup = bot._welcome(config)
            bot.transport(token, "sendMessage", {
                "chat_id": config["admin_chat_id"],
                "text": text,
                "reply_markup": markup,
            })
            menu_sent = True
        except (RuntimeError, ValueError, OSError):
            menu_sent = False
    return {
        "ok": ok,
        "bot_username": identity.get("username", "") if identity else "",
        "webhook_active": bool(webhook and webhook.get("url")),
        "menu_sent": menu_sent,
    }


@router.get("/audit")
def audit_events(request: Request, user: Admin, limit: int = Query(50, ge=1, le=200),
                 offset: int = Query(0, ge=0)):
    with request.app.state.db.connect() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
                                                 (limit, offset))]


@router.get("/remediation/rules")
def saved_rules(request: Request, user: Admin):
    with request.app.state.db.connect() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT id,target_ip,action,backend,command_text,applied,created_at FROM firewall_rules "
            "ORDER BY id DESC LIMIT 50"
        )]


@router.get("/reports/export")
def reports(request: Request, user: Admin, format: Literal["json", "html"] = "json"):
    with request.app.state.db.connect() as conn:
        incidents = [dict(row) for row in conn.execute(
            "SELECT id,timestamp,source_ip,target_host,event_type,severity,status FROM incidents "
            "WHERE source_kind<>'sample' ORDER BY id DESC LIMIT 200")]
        guidance = [dict(row) for row in conn.execute(
            "SELECT target_ip,backend,command_text,created_at FROM firewall_rules ORDER BY id DESC LIMIT 200")]
    if format == "json":
        return JSONResponse({"incidents": incidents, "guidance": guidance},
                            headers={"Content-Disposition": 'attachment; filename="zega-guard-report.json"'})
    sections = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
                '<title>Zega Guard Security Report</title></head><body>',
                "<h1>Zega Guard Security Report</h1>"]
    for title, rows, keys in (
        ("Incidents", incidents, ("timestamp", "source_ip", "target_host", "event_type", "severity", "status")),
        ("Remediation guidance", guidance, ("created_at", "target_ip", "backend", "command_text")),
    ):
        sections.append(f"<h2>{title}</h2><table><thead><tr>")
        sections.extend(f"<th scope='col'>{escape(key.replace('_', ' ').title())}</th>" for key in keys)
        sections.append("</tr></thead><tbody>")
        for row in rows:
            sections.append("<tr>" + "".join(f"<td>{escape(str(row[key]))}</td>" for key in keys) + "</tr>")
        sections.append("</tbody></table>")
    return HTMLResponse("".join([*sections, "</body></html>"]),
                        headers={"Content-Disposition": 'attachment; filename="zega-guard-report.html"'})
