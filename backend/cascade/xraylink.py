"""Share links of a ready Xray / V2Ray / sing-box server → sing-box outbound on the entry node.

Used for exits of transport "xray": a server that already runs Xray (3x-ui, Marzban, a hand-made
config…) is connected by its client link, nothing is installed on it. Supported:
  vless://  (tcp, ws, grpc, httpupgrade, http/h2; tls or reality; flow xtls-rprx-vision)
  vmess://  (v2rayN base64 JSON)
  trojan://
  ss://     (SIP002 and the old all-base64 form; no plugins)
  hysteria2:// or hy2://
"""
from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs, unquote, urlsplit


class LinkError(ValueError):
    pass


def _b64(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode()


def _q(query: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}


def _port(v) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise LinkError("в ссылке нет порта") from None
    if not 1 <= p <= 65535:
        raise LinkError("неверный порт")
    return p


def _yes(v: str | None) -> bool:
    return str(v or "").lower() in ("1", "true", "yes")


def _tls(q: dict, host: str) -> dict | None:
    sec = (q.get("security") or "").lower()
    if sec in ("", "none"):
        return None
    if sec not in ("tls", "reality", "xtls"):
        raise LinkError(f"шифрование «{sec}» не поддерживается")
    tls: dict = {"enabled": True, "server_name": q.get("sni") or q.get("peer") or q.get("host") or host}
    if _yes(q.get("allowInsecure") or q.get("insecure")):
        tls["insecure"] = True
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a]
    fp = q.get("fp")
    if sec == "reality":
        if not q.get("pbk"):
            raise LinkError("для Reality в ссылке нужен pbk (публичный ключ)")
        tls["reality"] = {"enabled": True, "public_key": q["pbk"], "short_id": q.get("sid", "")}
        fp = fp or "chrome"  # sing-box needs uTLS for Reality
    if fp and fp not in ("none", ""):
        tls["utls"] = {"enabled": True, "fingerprint": "chrome" if fp == "random" else fp}
    return tls


def _transport(q: dict) -> dict | None:
    net = (q.get("type") or q.get("net") or "tcp").lower()
    host, path = q.get("host", ""), unquote(q.get("path", "")) or "/"
    if net in ("tcp", "raw", ""):
        if (q.get("headerType") or "none") not in ("none", ""):
            raise LinkError("TCP с маскировкой заголовков (headerType=http) не поддерживается")
        return None
    if net == "ws":
        t: dict = {"type": "ws", "path": path}
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": unquote(q.get("serviceName") or q.get("path") or "")}
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path}
        if host:
            t["host"] = host
        return t
    if net in ("http", "h2"):
        t = {"type": "http", "path": path}
        if host:
            t["host"] = [h for h in host.split(",") if h]
        return t
    if net in ("xhttp", "splithttp"):
        raise LinkError("транспорт XHTTP поддерживает только Xray, sing-box на входном узле его не умеет. "
                        "Добавьте на сервере вход VLESS с TCP + Reality или WebSocket")
    raise LinkError(f"транспорт «{net}» не поддерживается")


def _common(ob: dict, q: dict, host: str) -> dict:
    tls = _tls(q, host)
    if tls:
        ob["tls"] = tls
    tr = _transport(q)
    if tr:
        ob["transport"] = tr
    return ob


def parse(link: str) -> tuple[dict, str]:
    """-> (sing-box outbound without tag, name from the link)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    if scheme == "vmess":
        return _vmess(link)
    if scheme not in ("vless", "trojan", "ss", "hysteria2", "hy2"):
        raise LinkError("нужна ссылка vless://, vmess://, trojan://, ss:// или hysteria2://")
    u = urlsplit(link)
    name = unquote(u.fragment)
    q = _q(u.query)
    if scheme == "ss":
        return _ss(u, q), name
    host = u.hostname
    if not host:
        raise LinkError("в ссылке нет адреса сервера")
    port = _port(u.port)
    user = unquote(u.username or "")
    if not user:
        raise LinkError("в ссылке нет идентификатора пользователя или пароля")
    if scheme == "vless":
        if (q.get("encryption") or "none") != "none":
            raise LinkError("VLESS с encryption (не none) поддерживает только Xray")
        ob = {"type": "vless", "server": host, "server_port": port, "uuid": user, "packet_encoding": "xudp"}
        if q.get("flow"):
            ob["flow"] = q["flow"].replace("-udp443", "")
        return _common(ob, q, host), name
    if scheme == "trojan":
        q.setdefault("security", "tls")
        return _common({"type": "trojan", "server": host, "server_port": port, "password": user}, q, host), name
    # hysteria2
    ob = {"type": "hysteria2", "server": host, "server_port": port, "password": user,
          "tls": {"enabled": True, "server_name": q.get("sni") or host}}
    if _yes(q.get("insecure")):
        ob["tls"]["insecure"] = True
    if q.get("obfs") == "salamander":
        ob["obfs"] = {"type": "salamander", "password": q.get("obfs-password", "")}
    return ob, name


def _vmess(link: str) -> tuple[dict, str]:
    try:
        j = json.loads(_b64(link.split("://", 1)[1].split("#", 1)[0]))
    except Exception:  # noqa: BLE001
        raise LinkError("не удалось разобрать ссылку vmess:// (ожидается base64 JSON)") from None
    host = str(j.get("add") or "")
    if not host or not j.get("id"):
        raise LinkError("в ссылке vmess нет адреса или id")
    q = {"type": j.get("net") or "tcp", "host": j.get("host") or "", "path": j.get("path") or "",
         "headerType": j.get("type") or "none", "security": j.get("tls") or "", "sni": j.get("sni") or "",
         "alpn": j.get("alpn") or "", "fp": j.get("fp") or ""}
    if q["type"] == "grpc":
        q["serviceName"] = q["path"]
    ob = {"type": "vmess", "server": host, "server_port": _port(j.get("port")), "uuid": j["id"],
          "security": j.get("scy") or "auto", "alter_id": int(j.get("aid") or 0), "packet_encoding": "xudp"}
    return _common(ob, q, host), str(j.get("ps") or "")


def _ss(u, q) -> dict:
    if q.get("plugin"):
        raise LinkError("Shadowsocks с плагинами не поддерживается")
    if u.username and u.hostname and "@" in u.netloc:
        user = unquote(u.username)
        if u.password is not None:
            method, password = user, unquote(u.password)
        else:
            try:
                method, password = _b64(user).split(":", 1)
            except Exception:  # noqa: BLE001
                raise LinkError("не удалось разобрать ссылку ss://") from None
        host, port = u.hostname, u.port
    else:  # ss://base64(method:password@host:port)
        try:
            raw = _b64(u.netloc)
            cred, hp = raw.rsplit("@", 1)
            method, password = cred.split(":", 1)
            host, port = hp.rsplit(":", 1)
        except Exception:  # noqa: BLE001
            raise LinkError("не удалось разобрать ссылку ss://") from None
    return {"type": "shadowsocks", "server": host.strip("[]"), "server_port": _port(port),
            "method": method, "password": password}


def summary(ob: dict) -> str:
    """Short description for the UI: «VLESS · Reality · TCP»."""
    parts = [ob["type"].upper().replace("SHADOWSOCKS", "Shadowsocks").replace("HYSTERIA2", "Hysteria2")]
    tls = ob.get("tls") or {}
    if tls.get("reality"):
        parts.append("Reality")
    elif tls.get("enabled") and ob["type"] != "hysteria2":
        parts.append("TLS")
    tr = (ob.get("transport") or {}).get("type")
    if tr:
        parts.append({"ws": "WebSocket", "grpc": "gRPC", "httpupgrade": "HTTPUpgrade", "http": "HTTP/2"}[tr])
    elif ob["type"] in ("vless", "vmess", "trojan"):
        parts.append("TCP")
    return " · ".join(parts)
