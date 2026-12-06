from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import secrets
from datetime import datetime, timezone
from typing import Literal

import qrcode
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import awg, exits, lists, monitor, remote, rufallback, sysstat, traffic, xraylink
from .apply import apply, preview
from .auth import COOKIE, SESSION_TTL, ensure_api_token, login, require_admin, set_admin
from .config import settings
from .db import get_session
from .models import Client, Event, ExitNode, Monitor, Rule, ServerSample
from .state import kv_get, kv_set, log, next_client_ip, node_settings, peer_of, server_side

router = APIRouter(prefix="/api")
admin = [Depends(require_admin)]


def now() -> datetime:
    return datetime.now(timezone.utc)


def _auto_apply(s: Session, reason: str) -> dict:
    s.flush()
    return apply(s, reason).as_dict()


# ------------------------------------------------------------------ auth

class LoginIn(BaseModel):
    login: str
    password: str


@router.post("/login")
def api_login(body: LoginIn, request: Request, response: Response, s: Session = Depends(get_session)):
    token = login(s, request, body.login, body.password)
    response.set_cookie(COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", path="/")
    return {"ok": True}


@router.post("/logout")
def api_logout(response: Response):
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me", dependencies=admin)
def api_me(user: str = Depends(require_admin)):
    return {"user": user}


class PasswordIn(BaseModel):
    login: str = Field(min_length=1)
    password: str = Field(min_length=10)


@router.put("/admin", dependencies=admin)
def api_set_admin(body: PasswordIn, s: Session = Depends(get_session)):
    set_admin(s, body.login, body.password)
    log(s, "auth", "Изменены логин/пароль администратора")
    return {"ok": True}


@router.get("/api-token", dependencies=admin)
def api_token(s: Session = Depends(get_session)):
    return {"token": ensure_api_token(s)}


# ------------------------------------------------------------------ overview / node

SERVER_PERIODS = {"24h": (86400, 300), "7d": (7 * 86400, 3600), "30d": (30 * 86400, 4 * 3600)}


@router.get("/server", dependencies=admin)
def server_load(period: Literal["24h", "7d", "30d"] = "24h", s: Session = Depends(get_session)):
    """Entry node now (CPU, memory, disk, load, uptime) and averages over the period for the chart."""
    import time as _t

    span, step = SERVER_PERIODS[period]
    end = (int(_t.time()) // step + 1) * step
    now = sysstat.read_now(baseline=False)
    if now and now["cpu"] is None:  # panel just started: no CPU reading of its own yet, show the last stored one
        last = s.scalar(select(ServerSample).order_by(ServerSample.ts.desc()).limit(1))
        now["cpu"] = last.cpu if last else None
    return {"now": now, "history": sysstat.history(s, end - span, end, step)}


@router.get("/overview", dependencies=admin)
def overview(s: Session = Depends(get_session)):
    from .render import compile_rules

    comp = compile_rules(s)
    events = s.scalars(select(Event).order_by(Event.id.desc()).limit(30)).all()
    return {
        "node": node_settings(s),
        "counts": {
            "clients": s.scalar(select(func.count()).select_from(Client)),
            "exits": s.scalar(select(func.count()).select_from(ExitNode)),
            "rules": s.scalar(select(func.count()).select_from(Rule)),
            "monitors": s.scalar(select(func.count()).select_from(Monitor)),
        },
        "targets": [{"name": t.name, "domains": len(t.domains), "nets": len(t.nets)} for t in comp.ordered()],
        "warnings": comp.warnings,
        "events": [{"at": e.at, "kind": e.kind, "text": e.text} for e in events],
        "dry_run": settings.dry_run,
    }


class NodeIn(BaseModel):
    public_host: str
    wan_iface: str
    awg_port: int = Field(ge=1, le=65535)
    awg_subnet: str
    upstream_dns: list[str]
    mtu: str = awg.DEFAULT_MTU
    block_quic_via_exits: bool = True
    ru_direct: bool = True
    exit_tcp_proxy: bool = True
    install_url: str = ""


@router.get("/node", dependencies=admin)
def get_node(s: Session = Depends(get_session)):
    return node_settings(s)


@router.put("/node", dependencies=admin)
async def put_node(body: NodeIn, s: Session = Depends(get_session)):
    cur = node_settings(s)
    try:
        net = ipaddress.ip_network(body.awg_subnet, strict=False)
    except ValueError:
        raise HTTPException(400, "Неверная подсеть") from None
    if net.version != 4 or net.prefixlen > 29:
        raise HTTPException(400, "Нужна IPv4-подсеть не меньше /29")
    if str(net) != str(ipaddress.ip_network(cur["awg_subnet"], strict=False)) and s.scalar(
            select(func.count()).select_from(Client)):
        raise HTTPException(400, "Подсеть нельзя менять, пока есть клиенты")
    for d in body.upstream_dns:
        ipaddress.ip_address(d)
    data = body.model_dump()
    data["awg_subnet"] = str(net)
    kv_set(s, "node", {**cur, **data})
    log(s, "settings", "Изменены настройки узла")
    if data["ru_direct"] and not cur.get("ru_direct", True) and not lists.ru_nets(s):
        await lists.refresh_ru(s, force=True)  # just turned on: get the ranges before applying
    return {"node": node_settings(s), "apply": _auto_apply(s, "настройки узла")}


# ------------------------------------------------------------------ AWG params

@router.get("/awg", dependencies=admin)
def get_awg(s: Session = Depends(get_session)):
    ss = server_side(s)
    return {"params": ss.params, "public_key": ss.public_key, "protocol_version": awg.PROTOCOL_VERSION,
            "shared_keys": awg.SHARED_KEYS, "client_keys": awg.CLIENT_KEYS}


@router.put("/awg", dependencies=admin)
def put_awg(params: dict[str, str], s: Session = Depends(get_session)):
    p = {k: str(params.get(k, "")) for k in awg.ORDER}
    try:
        awg.validate_params(p)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    kv_set(s, "awg_params", p)
    log(s, "awg", "Изменены параметры AmneziaWG — клиентам нужно выдать конфиги заново")
    return {"apply": _auto_apply(s, "параметры AWG")}


@router.post("/awg/regenerate", dependencies=admin)
def regen_awg(s: Session = Depends(get_session)):
    kv_set(s, "awg_params", awg.gen_params())
    log(s, "awg", "Параметры AmneziaWG сгенерированы заново — все клиентские конфиги устарели")
    return {"apply": _auto_apply(s, "новые параметры AWG")}


# ------------------------------------------------------------------ clients

def client_out(c: Client) -> dict:
    return {"id": c.id, "name": c.name, "enabled": c.enabled, "ip": c.ip, "public_key": c.public_key,
            "note": c.note, "overrides": c.overrides or {}, "created_at": c.created_at}


class ClientIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    note: str = ""


class ClientPatch(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    note: str | None = None
    overrides: dict[str, str] | None = None


@router.get("/clients", dependencies=admin)
def list_clients(s: Session = Depends(get_session)):
    return [client_out(c) for c in s.scalars(select(Client).order_by(Client.id)).all()]


@router.post("/clients", dependencies=admin)
def create_client(body: ClientIn, s: Session = Depends(get_session)):
    kp = awg.KeyPair.new()
    c = Client(name=body.name, note=body.note, ip=next_client_ip(s), private_key=kp.private, public_key=kp.public,
               psk=awg.gen_psk(), overrides={})
    s.add(c)
    s.flush()
    log(s, "client", f"Добавлен клиент {c.name} ({c.ip})")
    return {"client": client_out(c), "apply": _auto_apply(s, f"клиент {c.name}")}


def _client(s: Session, cid: int) -> Client:
    c = s.get(Client, cid)
    if not c:
        raise HTTPException(404, "Клиент не найден")
    return c


@router.patch("/clients/{cid}", dependencies=admin)
def patch_client(cid: int, body: ClientPatch, s: Session = Depends(get_session)):
    c = _client(s, cid)
    if body.name is not None:
        c.name = body.name
    if body.note is not None:
        c.note = body.note
    if body.overrides is not None:
        c.overrides = {k: v for k, v in body.overrides.items() if k in awg.CLIENT_KEYS and v != ""}
    need_apply = body.enabled is not None and body.enabled != c.enabled
    if body.enabled is not None:
        c.enabled = body.enabled
    res = _auto_apply(s, f"клиент {c.name}") if need_apply else None
    return {"client": client_out(c), "apply": res}


@router.delete("/clients/{cid}", dependencies=admin)
def delete_client(cid: int, s: Session = Depends(get_session)):
    c = _client(s, cid)
    s.delete(c)
    log(s, "client", f"Удалён клиент {c.name}")
    return {"apply": _auto_apply(s, f"удалён клиент {c.name}")}


@router.get("/clients/{cid}/config", dependencies=admin)
def client_config(cid: int, s: Session = Depends(get_session)):
    c = _client(s, cid)
    ss = server_side(s)
    if ss.host == "0.0.0.0":
        raise HTTPException(400, "Не задан публичный адрес узла (Настройки → Публичный адрес)")
    peer = peer_of(c)
    return {"conf": awg.client_conf(ss, peer), "vpn_link": awg.vpn_link(ss, peer, c.name),
            "filename": f"{c.name}.conf"}


@router.get("/clients/{cid}/qr.png", dependencies=admin)
def client_qr(cid: int, kind: Literal["vpn", "conf"] = "vpn", s: Session = Depends(get_session)):
    cfg = client_config(cid, s)
    data = cfg["vpn_link"] if kind == "vpn" else cfg["conf"]
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=6, border=2)
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.BytesIO()
    qr.make_image().save(buf, format="PNG")
    return Response(buf.getvalue(), media_type="image/png", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ exits

def _tls_pin() -> str:
    """sha256 of the panel certificate's public key, for curl --pinnedpubkey on the exit node."""
    p = settings.data_dir / "tls" / "cert.pem"
    if not p.exists():
        return ""
    cert = x509.load_pem_x509_certificate(p.read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def join_blob(s: Session, e: ExitNode) -> str:
    """What `install.sh exit --join` takes: panel URL, one-time token, TLS key pin and transport."""
    node = node_settings(s)
    scheme = "https" if (settings.data_dir / "tls" / "cert.pem").exists() else "http"
    url = f"{scheme}://{node['public_host']}:{settings.port}{settings.base_path}"
    return base64.urlsafe_b64encode(
        json.dumps({"u": url, "t": e.join_token, "p": _tls_pin(), "x": e.transport}).encode()).decode()


def join_command(s: Session, e: ExitNode) -> str:
    node = node_settings(s)
    tok = join_blob(s, e)
    install = node.get("install_url") or "https://github.com/lichi001871/vpn-cascade/releases/latest/download/install.sh"
    return f"curl -fsSL {install} | sudo bash -s -- exit --join {tok}"


def exit_out(s: Session, e: ExitNode) -> dict:
    node = node_settings(s)
    is_default = node.get("default_exit") == e.id
    return {"default_route": is_default, "default_fallback": bool(node.get("default_exit_fallback", True)),
            "always_nets": "\n".join((e.params or {}).get("always_nets") or []),
            "ru_fallback": bool((e.params or {}).get("ru_fallback")),
            "router_loop": (e.params or {}).get("router_loop"),
            **_exit_base(s, e)}


def _exit_base(s: Session, e: ExitNode) -> dict:
    return {"id": e.id, "name": e.name, "host": e.host, "transport": e.transport, "port": e.port,
            "sni": e.params.get("sni", ""), "enabled": e.enabled, "status": e.status, "latency_ms": e.latency_ms,
            "joined_at": e.joined_at, "last_seen": e.last_seen, "installing": remote.running(e.id),
            "join_command": join_command(s, e) if e.join_token else None,
            "external": exits.is_external(e.transport),
            "router": exits.is_router(e.transport),
            "obfuscation": bool(e.params.get("awg")) if exits.is_router(e.transport) else None,
            "link": e.params.get("link", "") if exits.is_external(e.transport) else "",
            "summary": e.params.get("summary") or (xraylink.summary(e.params["outbound"]) if e.params.get("outbound") else "")}


class ExitIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    transport: Literal["vless_reality", "hysteria2", "amneziawg", "xray", "amneziawg_import", "router"] = "vless_reality"
    obfuscation: bool = True  # router: AmneziaWG 1.0 parameters (KeeneticOS 4.2+), off = plain WireGuard
    port: int | None = Field(default=None, ge=1, le=65535)
    sni: str = ""
    # ready servers: Xray client link, or AmneziaWG/WireGuard vpn:// key / client config
    link: str = Field(default="", max_length=20000)


def _external(s: Session, transport: str, text: str, exit_id: int | None = None) -> tuple[dict, str, int, str]:
    try:
        params, host, port, summary = exits.external_params(transport, text)
    except exits.ExternalError as err:
        raise HTTPException(400, f"{'Ссылка' if transport == 'xray' else 'Ключ или конфиг'}: {err}") from None
    imp = params.get("import")
    if imp:
        ip = ipaddress.ip_address(imp["address"])
        node = node_settings(s)
        if ip in ipaddress.ip_network(node["awg_subnet"], strict=False) or ip in exits.LINK_NET:
            raise HTTPException(400, f"Адрес клиента {ip} из конфигурации совпадает с подсетью входного узла: "
                                     "выдайте на сервере ключ из другой подсети")
        for o in s.scalars(select(ExitNode)).all():
            if o.id != exit_id and ((o.params or {}).get("import") or {}).get("address") == imp["address"]:
                raise HTTPException(400, f"Этот ключ (клиент {ip}) уже подключён как выход «{o.name}»: "
                                         "один ключ нельзя использовать дважды")
    return params, host, port, summary


def _free_router_port(s: Session) -> int:
    used = {node_settings(s)["awg_port"]} | {e.port for e in s.scalars(select(ExitNode)).all()}
    while True:
        p = exits.default_port("router")
        if p not in used and not exits.TPROXY_BASE_PORT <= p < exits.TPROXY_BASE_PORT + 1000:
            return p


class ExitPatch(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    host: str | None = None
    link: str | None = Field(default=None, max_length=20000)  # ready servers: new link / key / config
    default_route: bool | None = None  # all traffic no rule matched goes through this exit
    default_fallback: bool | None = None  # node-wide: go direct while the default exit is down
    always_nets: str | None = None  # IPv4 networks, one per line, always through this exit
    ru_fallback: bool | None = None  # Russian sites unreachable from the entry go through this exit
    obfuscation: bool | None = None  # router: AmneziaWG 1.0 parameters on/off (the router needs a new file)


def parse_nets(text: str) -> list[str]:
    out: list[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            raise HTTPException(400, f"Строка {n}: «{line}» — не IPv4-подсеть или адрес") from None
        if net.version != 4:
            raise HTTPException(400, f"Строка {n}: поддерживаются только IPv4-подсети")
        if net.prefixlen == 0:
            raise HTTPException(400, f"Строка {n}: для всего трафика используйте опцию «Весь трафик через этот выход»")
        if str(net) not in out:
            out.append(str(net))
    return out


@router.get("/exits/transports", dependencies=admin)
def transports():
    return exits.TRANSPORTS


@router.get("/exits", dependencies=admin)
def list_exits(s: Session = Depends(get_session)):
    return [exit_out(s, e) for e in s.scalars(select(ExitNode).order_by(ExitNode.id)).all()]


@router.post("/exits", dependencies=admin)
def create_exit(body: ExitIn, s: Session = Depends(get_session)):
    if not node_settings(s)["public_host"]:
        raise HTTPException(400, "Сначала задайте публичный адрес входного узла в настройках")
    if exits.is_router(body.transport):
        # a router dials in itself: the entry listens on a port of its own, the router gets a config file
        params = exits.gen_params("router")
        if not body.obfuscation:
            params["awg"] = {}
        e = ExitNode(name=body.name, transport="router", host=exits.ROUTER_HOST, port=_free_router_port(s),
                     params=params, join_token=None, joined_at=now(), status="pending")
        s.add(e)
        s.flush()
        log(s, "exit", f"Создан выход-роутер {e.name}: вход ждёт его подключения на UDP {e.port}")
        return {**exit_out(s, e), "apply": _auto_apply(s, f"выход {e.name}")}
    if exits.is_external(body.transport):
        # a ready server: nothing to install, it is connected right away by its client link / key
        transport = exits.ready_transport(body.transport, body.link)
        params, host, port, summary = _external(s, transport, body.link)
        e = ExitNode(name=body.name, transport=transport, port=port, host=host, params=params,
                     join_token=None, joined_at=now(), status="pending")
        s.add(e)
        s.flush()
        log(s, "exit", f"Подключён готовый сервер {e.name} ({summary}, {e.host}:{e.port})")
        return {**exit_out(s, e), "apply": _auto_apply(s, f"выход {e.name}")}
    e = ExitNode(name=body.name, transport=body.transport, port=body.port or exits.default_port(body.transport),
                 params=exits.gen_params(body.transport, body.sni), join_token=secrets.token_urlsafe(24))
    s.add(e)
    s.flush()
    log(s, "exit", f"Создан выход {e.name} ({e.transport}), ожидает подключения")
    return exit_out(s, e)


def _exit(s: Session, eid: int) -> ExitNode:
    e = s.get(ExitNode, eid)
    if not e:
        raise HTTPException(404, "Выход не найден")
    return e


@router.patch("/exits/{eid}", dependencies=admin)
def patch_exit(eid: int, body: ExitPatch, s: Session = Depends(get_session)):
    e = _exit(s, eid)
    if body.name is not None:
        e.name = body.name
    if body.host is not None:
        e.host = body.host.strip()
    if body.enabled is not None:
        e.enabled = body.enabled
    if body.link is not None and exits.is_external(e.transport) and body.link.strip() != e.params.get("link"):
        e.transport = exits.ready_transport(e.transport, body.link)
        params, host, port, summary = _external(s, e.transport, body.link, e.id)
        keep = {k: v for k, v in (e.params or {}).items() if k in ("always_nets", "ru_fallback")}
        e.params = {**params, **keep}
        e.host, e.port, e.status = host, port, "pending"
        log(s, "exit", f"Выход {e.name}: новые данные подключения ({summary}, {e.host}:{e.port})")
    if body.obfuscation is not None and exits.is_router(e.transport) and body.obfuscation != bool(e.params.get("awg")):
        e.params = {**e.params, "awg": exits.router_awg_params() if body.obfuscation else {}}
        e.status = "pending"
        log(s, "exit", f"Выход {e.name}: маскировка AmneziaWG {'включена' if body.obfuscation else 'выключена'}, "
                       "загрузите в роутер новый файл настройки")
    if body.always_nets is not None:
        nets = parse_nets(body.always_nets)
        e.params = {**(e.params or {}), "always_nets": nets}
        log(s, "exit", f"Выход {e.name}: подсетей «всегда через выход» — {len(nets)}")
    if body.ru_fallback is not None and body.ru_fallback != bool((e.params or {}).get("ru_fallback")):
        e.params = {**(e.params or {}), "ru_fallback": body.ru_fallback}
        log(s, "exit", f"Выход {e.name}: «Для российских сайтов» {'включено' if body.ru_fallback else 'выключено'}")
    node = node_settings(s)
    if body.default_fallback is not None:
        node["default_exit_fallback"] = body.default_fallback
    if body.default_route is True:
        node["default_exit"] = e.id
        log(s, "exit", f"Весь трафик (кроме правил) идёт через выход {e.name}")
    elif body.default_route is False and node.get("default_exit") == e.id:
        node["default_exit"] = None
        log(s, "exit", "Остальной трафик снова идёт напрямую с входного узла")
    kv_set(s, "node", node)
    return {"exit": exit_out(s, e), "apply": _auto_apply(s, f"выход {e.name}")}


@router.get("/traffic", dependencies=admin)
def traffic_report(start: int, end: int, by: Literal["client", "exit"] = "client",
                   step: Literal["hour", "day"] = "day", tz: int = Query(0, ge=-900, le=900),
                   s: Session = Depends(get_session)):
    """Bytes per hour or day for clients or exits over [start, end) (unix seconds); tz = Date.getTimezoneOffset()."""
    if end <= start:
        raise HTTPException(400, "Конец периода раньше начала")
    if (end - start) / (3600 if step == "hour" else 86400) > 2000:
        raise HTTPException(400, "Слишком длинный период для такого шага")
    return traffic.report(s, start, end, by, step, tz)


@router.get("/ru-via", dependencies=admin)
def ru_via_list(s: Session = Depends(get_session)):
    """Russian addresses that did not open from the entry and now go through the «Для российских сайтов» exit."""
    names = {e.id: e.name for e in s.scalars(select(ExitNode)).all()}
    out = [{"ip": ip, **v, "exit_name": names.get(v.get("exit"), "?")} for ip, v in rufallback.active(s).items()]
    return sorted(out, key=lambda x: -x["since"])


class RuViaMode(BaseModel):
    forever: bool


@router.put("/ru-via/mode", dependencies=admin)
def ru_via_mode(body: RuViaMode, s: Session = Depends(get_session)):
    """Addresses found through the «Для российских сайтов» exit: keep them there for good or for 24 hours."""
    rufallback.set_forever(s, body.forever)
    log(s, "ru", "Недоступные российские адреса теперь " + ("всегда идут через выход" if body.forever
                                                          else "идут через выход 24 часа, потом проверяются заново"))
    return {"forever": body.forever, "apply": _auto_apply(s, "российские адреса через выход")}


@router.delete("/ru-via", dependencies=admin)
def ru_via_clear(ip: str | None = None, s: Session = Depends(get_session)):
    """Forget one address (?ip=) or all: they go direct again and are re-checked when they fail."""
    via = rufallback.active(s)
    if ip:
        via.pop(ip, None)
    else:
        via = {}
    kv_set(s, rufallback.KV, via)
    log(s, "ru", f"Сброшены российские адреса через выход: {ip or 'все'}")
    return {"apply": _auto_apply(s, "российские адреса через выход")}


@router.get("/exits/{eid}/router.conf", dependencies=admin)
def router_config(eid: int, s: Session = Depends(get_session)):
    """WireGuard config for a router exit, to load into the router («Загрузить из файла»)."""
    e = _exit(s, eid)
    if not exits.is_router(e.transport):
        raise HTTPException(400, "Это не выход-роутер")
    host = node_settings(s)["public_host"]
    if not host:
        raise HTTPException(400, "Не задан публичный адрес входного узла (Настройки)")
    name = "".join(ch for ch in e.name if ch.isascii() and (ch.isalnum() or ch in "-_"))[:20] or f"exit{e.id}"
    return Response(exits.router_conf(e.id, host, e.port, e.params), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="cascade-{name}.conf"'})


@router.post("/exits/{eid}/rejoin", dependencies=admin)
def rejoin_exit(eid: int, s: Session = Depends(get_session)):
    """New join token (to reinstall the exit on the same or another VPS)."""
    e = _exit(s, eid)
    if not exits.installable(e.transport):
        raise HTTPException(400, "На этот выход ничего не устанавливается: для готового сервера поменяйте ссылку или ключ, "
                                 "для роутера скачайте файл настройки заново")
    e.join_token = secrets.token_urlsafe(24)
    return exit_out(s, e)


@router.delete("/exits/{eid}", dependencies=admin)
def delete_exit(eid: int, s: Session = Depends(get_session)):
    e = _exit(s, eid)
    used = s.scalars(select(Rule).where((Rule.target == f"exit:{eid}") | (Rule.auto_target == f"exit:{eid}"))).all()
    if used:
        raise HTTPException(400, "Выход используется в правилах: " + ", ".join(r.name for r in used))
    node = node_settings(s)
    if node.get("default_exit") == eid:
        node["default_exit"] = None
        kv_set(s, "node", node)
    s.delete(e)
    log(s, "exit", f"Удалён выход {e.name}")
    return {"apply": _auto_apply(s, f"удалён выход {e.name}")}


@router.post("/exits/{eid}/check", dependencies=admin)
async def check_exit(eid: int, s: Session = Depends(get_session)):
    e = _exit(s, eid)
    return await monitor.check_exit(s, e)


class InstallIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=22, ge=1, le=65535)
    user: str = Field(default="root", min_length=1, max_length=64)
    password: str = Field(default="", max_length=1024)
    private_key: str = Field(default="", max_length=20000)


@router.post("/exits/{eid}/install", dependencies=admin)
async def install_exit(eid: int, body: InstallIn, s: Session = Depends(get_session)):
    """Install the exit over SSH. Credentials live only in memory while the job runs."""
    e = _exit(s, eid)
    if not exits.installable(e.transport):
        raise HTTPException(400, "На этот выход ничего не устанавливается: для готового сервера поменяйте ссылку или ключ, "
                                 "для роутера скачайте файл настройки заново")
    if remote.running(eid):
        raise HTTPException(409, "Установка уже идёт")
    if not body.password and not body.private_key.strip():
        raise HTTPException(400, "Укажите пароль или SSH-ключ")
    host = body.host.strip()
    if any(c in host for c in " /@"):
        raise HTTPException(400, "Адрес сервера: IP или имя без логина и порта")
    if not e.join_token:  # already joined: reinstall with a fresh one-time token
        e.join_token = secrets.token_urlsafe(24)
    token = join_blob(s, e)  # the full --join argument, not the bare one-time token
    target = f"{body.user}@{host}"
    log(s, "exit", f"Установка выхода {e.name} по SSH на {target} запущена")
    s.commit()  # the exit calls /api/join with this token while the job runs
    job = remote.start(eid, target, host, body.port, body.user.strip(), body.password, body.private_key, token)
    return job.as_dict()


@router.get("/exits/{eid}/install", dependencies=admin)
def install_status(eid: int):
    job = remote.JOBS.get(eid)
    if job is None:
        raise HTTPException(404, "Установка не запускалась")
    return job.as_dict()


class JoinIn(BaseModel):
    token: str
    host: str = ""


@router.post("/join")
def join(body: JoinIn, request: Request, s: Session = Depends(get_session)):
    """Called by install.sh on a new exit node. One-time token -> exit config."""
    e = s.scalar(select(ExitNode).where(ExitNode.join_token == body.token))
    if e is None:
        raise HTTPException(403, "Токен недействителен или уже использован")
    host = body.host.strip() or (request.client.host if request.client else "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not host or "/" in host or " " in host:
            raise HTTPException(400, "Не удалось определить адрес выхода") from None
    e.host, e.join_token, e.joined_at, e.status = host, None, now(), "pending"
    log(s, "exit", f"Выход {e.name} подключён с адреса {host}")
    _auto_apply(s, f"подключён выход {e.name}")
    out = {"id": e.id, "name": e.name, "agent_secret": e.params["agent_secret"], "port": e.port,
           "transport": e.transport}
    if exits.is_kernel(e.transport):
        net, _, entry_ip = exits.link_addrs(e.id)
        out.update(awg_conf=exits.awg_exit_conf(e.id, e.port, e.params), link_net=str(net), entry_link_ip=entry_ip)
    else:
        out["singbox"] = exits.exit_singbox_config(e.transport, e.port, e.params)
    return out


class HeartbeatIn(BaseModel):
    id: int
    secret: str
    version: str = ""


@router.post("/exit/heartbeat")
def heartbeat(body: HeartbeatIn, s: Session = Depends(get_session)):
    e = s.get(ExitNode, body.id)
    if e is None or not secrets.compare_digest(body.secret, e.params.get("agent_secret", "")):
        raise HTTPException(403, "forbidden")
    e.last_seen = now()
    return {"ok": True}


# ------------------------------------------------------------------ rules

def rule_out(r: Rule) -> dict:
    from .render import parse_entries

    doms, nets = parse_entries(r.value if r.kind != "list" else r.list_cache)
    return {"id": r.id, "name": r.name, "kind": r.kind, "value": r.value, "list_url": r.list_url,
            "list_updated": r.list_updated, "target": r.target, "auto_target": r.auto_target,
            "priority": r.priority, "enabled": r.enabled, "domains": len(doms), "nets": len(nets)}


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: Literal["domain", "cidr", "list"] = "domain"
    value: str = ""
    list_url: str = Field(default="", max_length=20000)  # one or more links, one per line
    target: str = "direct"
    priority: int = 100
    enabled: bool = True


def _check_target(s: Session, t: str) -> None:
    if t in ("direct", "block"):
        return
    if t.startswith("exit:") and t[5:].isdigit() and s.get(ExitNode, int(t[5:])):
        return
    raise HTTPException(400, f"Неизвестная цель {t}")


@router.get("/rules", dependencies=admin)
def list_rules(s: Session = Depends(get_session)):
    return [rule_out(r) for r in s.scalars(select(Rule).order_by(Rule.priority, Rule.id)).all()]


@router.get("/lists/iplist", dependencies=admin)
async def iplist_catalog(refresh: bool = False, s: Session = Depends(get_session)):
    """Groups and sites of iplist.opencck.org for the rule form."""
    try:
        groups = await lists.iplist_catalog(s, force=refresh)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"iplist.opencck.org недоступен: {e}") from None
    return {"source": lists.IPLIST, "groups": groups}


class IplistIn(BaseModel):
    groups: list[str] = []
    sites: list[str] = []


@router.post("/lists/iplist/urls", dependencies=admin)
def iplist_urls(body: IplistIn):
    if not body.groups and not body.sites:
        raise HTTPException(400, "Выберите группу или сайт")
    return {"list_url": "\n".join(lists.iplist_urls(body.groups, body.sites))}


@router.post("/rules", dependencies=admin)
async def create_rule(body: RuleIn, s: Session = Depends(get_session)):
    _check_target(s, body.target)
    r = Rule(**body.model_dump())
    s.add(r)
    s.flush()
    if r.kind == "list" and r.list_url:
        await lists.refresh_rule(s, r)
    log(s, "rule", f"Добавлено правило {r.name} → {r.target}")
    return {"rule": rule_out(r), "apply": _auto_apply(s, f"правило {r.name}")}


@router.put("/rules/{rid}", dependencies=admin)
async def update_rule(rid: int, body: RuleIn, s: Session = Depends(get_session)):
    r = s.get(Rule, rid)
    if not r:
        raise HTTPException(404, "Правило не найдено")
    _check_target(s, body.target)
    url_changed = body.list_url != r.list_url
    for k, v in body.model_dump().items():
        setattr(r, k, v)
    if r.kind == "list" and r.list_url and (url_changed or not r.list_cache):
        await lists.refresh_rule(s, r)
    return {"rule": rule_out(r), "apply": _auto_apply(s, f"правило {r.name}")}


@router.post("/rules/{rid}/refresh", dependencies=admin)
async def refresh_rule(rid: int, s: Session = Depends(get_session)):
    r = s.get(Rule, rid)
    if not r or r.kind != "list":
        raise HTTPException(404, "Правило-список не найдено")
    await lists.refresh_rule(s, r)
    return {"rule": rule_out(r), "apply": _auto_apply(s, f"обновлён список {r.name}")}


@router.post("/rules/{rid}/reset-auto", dependencies=admin)
def reset_auto(rid: int, s: Session = Depends(get_session)):
    r = s.get(Rule, rid)
    if not r:
        raise HTTPException(404, "Правило не найдено")
    r.auto_target = None
    return {"rule": rule_out(r), "apply": _auto_apply(s, f"сброс автопереключения {r.name}")}


@router.delete("/rules/{rid}", dependencies=admin)
def delete_rule(rid: int, s: Session = Depends(get_session)):
    r = s.get(Rule, rid)
    if not r:
        raise HTTPException(404, "Правило не найдено")
    s.delete(r)
    log(s, "rule", f"Удалено правило {r.name}")
    return {"apply": _auto_apply(s, f"удалено правило {r.name}")}


# ------------------------------------------------------------------ monitors

def monitor_out(m: Monitor) -> dict:
    return {c.name: getattr(m, c.name) for c in Monitor.__table__.columns}


class MonitorIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(pattern=r"^https?://")
    rule_id: int | None = None
    fallback_target: str = ""
    interval_s: int = Field(default=300, ge=60)
    min_speed_kbps: int = Field(default=0, ge=0)
    auto_switch: bool = True
    enabled: bool = True


@router.get("/monitors", dependencies=admin)
def list_monitors(s: Session = Depends(get_session)):
    return [monitor_out(m) for m in s.scalars(select(Monitor).order_by(Monitor.id)).all()]


@router.post("/monitors", dependencies=admin)
def create_monitor(body: MonitorIn, s: Session = Depends(get_session)):
    if body.fallback_target:
        _check_target(s, body.fallback_target)
    m = Monitor(**body.model_dump())
    s.add(m)
    s.flush()
    return monitor_out(m)


@router.put("/monitors/{mid}", dependencies=admin)
def update_monitor(mid: int, body: MonitorIn, s: Session = Depends(get_session)):
    m = s.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "Монитор не найден")
    if body.fallback_target:
        _check_target(s, body.fallback_target)
    for k, v in body.model_dump().items():
        setattr(m, k, v)
    return monitor_out(m)


@router.delete("/monitors/{mid}", dependencies=admin)
def delete_monitor(mid: int, s: Session = Depends(get_session)):
    m = s.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "Монитор не найден")
    s.delete(m)
    return {"ok": True}


@router.post("/monitors/{mid}/run", dependencies=admin)
async def run_monitor(mid: int, s: Session = Depends(get_session)):
    m = s.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "Монитор не найден")
    await monitor.run_one(s, m, force=True)
    return monitor_out(m)


# ------------------------------------------------------------------ apply / misc

@router.post("/apply", dependencies=admin)
def api_apply(s: Session = Depends(get_session)):
    return apply(s, "вручную").as_dict()


@router.get("/preview", dependencies=admin)
def api_preview(s: Session = Depends(get_session)):
    return preview(s)


@router.get("/events", dependencies=admin)
def api_events(limit: int = 200, s: Session = Depends(get_session)):
    rows = s.scalars(select(Event).order_by(Event.id.desc()).limit(min(limit, 1000))).all()
    return [{"at": e.at, "kind": e.kind, "text": e.text} for e in rows]


@router.get("/backup", dependencies=admin)
def backup(s: Session = Depends(get_session)):
    """Whole node state as JSON (contains private keys - keep it safe)."""
    from .backup import dump

    data = dump(s)
    stamp = now().strftime("%Y%m%d-%H%M")
    return Response(json.dumps(data, ensure_ascii=False, indent=1, default=str), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="cascade-backup-{stamp}.json"'})


@router.post("/restore", dependencies=admin)
async def restore(request: Request, s: Session = Depends(get_session)):
    from .backup import load

    data = await request.json()
    load(s, data)
    log(s, "backup", "Состояние восстановлено из резервной копии")
    return {"apply": _auto_apply(s, "восстановление")}


def get_kv(s: Session, key: str):  # used by tests
    return kv_get(s, key)
