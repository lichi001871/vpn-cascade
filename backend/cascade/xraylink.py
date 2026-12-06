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
    if scheme == "vpn":
        return _amnezia_key(link)
    if link.startswith("{"):
        try:
            cfg = json.loads(link)
        except ValueError:
            raise LinkError("не удалось разобрать JSON-конфигурацию Xray") from None
        return from_xray_config(cfg), ""
    if scheme == "vmess":
        return _vmess(link)
    if scheme not in ("vless", "trojan", "ss", "hysteria2", "hy2"):
        raise LinkError("нужна ссылка vless://, vmess://, trojan://, ss://, hysteria2://, ключ vpn:// из AmneziaVPN "
                        "или JSON-конфигурация клиента Xray")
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


# ------------------------------------------------------------------ Xray JSON configs and Amnezia keys

XRAY_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks")


def _first(v):
    return v[0] if isinstance(v, list) and v else (v if isinstance(v, dict) else {})


def from_xray_outbound(o: dict) -> dict:
    """One Xray client outbound (protocol vless/vmess/trojan/shadowsocks) -> sing-box outbound."""
    proto = o.get("protocol")
    st = o.get("settings") or {}
    if proto in ("vless", "vmess"):
        # classic layout settings.vnext[0].users[0]; newer Xray also allows settings.{address,port,id}
        srv = _first(st.get("vnext")) or st
        user = _first(srv.get("users")) or srv
        host, port, uid = srv.get("address"), srv.get("port"), user.get("id")
    elif proto in ("trojan", "shadowsocks"):
        srv = _first(st.get("servers")) or st
        user = srv
        host, port, uid = srv.get("address"), srv.get("port"), srv.get("password")
    else:
        raise LinkError(f"протокол Xray «{proto}» не поддерживается")
    if not host or not uid:
        raise LinkError("в конфигурации Xray нет адреса сервера или идентификатора пользователя")
    port = _port(port)

    ss = o.get("streamSettings") or {}
    net = (ss.get("network") or "tcp").lower()
    sec = (ss.get("security") or "none").lower()
    q: dict[str, str] = {"type": net, "security": sec}
    t = ss.get("tlsSettings") if sec == "tls" else ss.get("realitySettings") if sec == "reality" else {}
    t = t or {}
    if sec in ("tls", "reality"):
        q["sni"] = t.get("serverName") or ""
        q["fp"] = t.get("fingerprint") or ""
        if t.get("alpn"):
            q["alpn"] = ",".join(t["alpn"]) if isinstance(t["alpn"], list) else str(t["alpn"])
        if t.get("allowInsecure"):
            q["allowInsecure"] = "1"
    if sec == "reality":
        q["pbk"] = t.get("publicKey") or t.get("password") or ""
        q["sid"] = t.get("shortId") or ""
    if net in ("tcp", "raw"):
        hdr = ((ss.get("tcpSettings") or ss.get("rawSettings") or {}).get("header") or {}).get("type") or "none"
        q["headerType"] = hdr
    elif net == "ws":
        w = ss.get("wsSettings") or {}
        q["path"] = w.get("path") or "/"
        q["host"] = w.get("host") or (w.get("headers") or {}).get("Host") or ""
    elif net == "grpc":
        q["serviceName"] = (ss.get("grpcSettings") or {}).get("serviceName") or ""
    elif net == "httpupgrade":
        h = ss.get("httpupgradeSettings") or {}
        q["path"], q["host"] = h.get("path") or "/", h.get("host") or ""
    elif net in ("http", "h2"):
        h = ss.get("httpSettings") or {}
        q["path"] = h.get("path") or "/"
        q["host"] = ",".join(h.get("host") or [])

    if proto == "vless":
        if (user.get("encryption") or "none") != "none":
            raise LinkError("VLESS с encryption (не none) поддерживает только Xray")
        ob = {"type": "vless", "server": host, "server_port": port, "uuid": uid, "packet_encoding": "xudp"}
        if user.get("flow"):
            ob["flow"] = str(user["flow"]).replace("-udp443", "")
    elif proto == "vmess":
        ob = {"type": "vmess", "server": host, "server_port": port, "uuid": uid,
              "security": user.get("security") or "auto", "alter_id": int(user.get("alterId") or 0),
              "packet_encoding": "xudp"}
    elif proto == "trojan":
        ob = {"type": "trojan", "server": host, "server_port": port, "password": uid}
    else:
        return {"type": "shadowsocks", "server": host, "server_port": port,
                "method": srv.get("method") or "", "password": uid}
    return _common(ob, q, host)


def from_xray_config(cfg: dict) -> dict:
    """Full Xray client config (as Xray / AmneziaVPN keep it) -> sing-box outbound of its proxy outbound."""
    obs = cfg.get("outbounds") if isinstance(cfg, dict) else None
    if not isinstance(obs, list):
        raise LinkError("в конфигурации Xray нет outbounds")
    for o in obs:
        if isinstance(o, dict) and o.get("protocol") in XRAY_PROTOCOLS:
            return from_xray_outbound(o)
    raise LinkError("в конфигурации Xray нет исходящего подключения VLESS, VMess, Trojan или Shadowsocks")


def _amnezia_key(key: str) -> tuple[dict, str]:
    """AmneziaVPN key vpn://… with an Xray container (amnezia-xray, amnezia-ssxray)."""
    from .awgimport import ImportError_, decode_key

    try:
        data = decode_key(key)
    except ImportError_ as e:
        raise LinkError(str(e)) from None
    if data.get("api_config") or data.get("auth_data") or data.get("api_key"):
        raise LinkError("это ключ сервиса Amnezia (Amnezia Free / Premium): подключить можно только свой сервер")
    default = data.get("defaultContainer")
    containers = sorted(data.get("containers") or [], key=lambda c: c.get("container") != default)
    host = data.get("hostName") or ""
    for c in containers:
        for proto in ("xray", "ssxray"):
            srv = c.get(proto)
            if not isinstance(srv, dict):
                continue
            last = srv.get("last_config")
            if isinstance(last, str):
                if host:
                    last = last.replace("$SERVER_IP_ADDRESS", host)
                try:
                    last = json.loads(last)
                except ValueError:
                    continue
            if not isinstance(last, dict):
                continue
            cfg = last if "outbounds" in last else last.get("config")
            if isinstance(cfg, str):
                try:
                    cfg = json.loads(cfg)
                except ValueError:
                    continue
            if isinstance(cfg, dict) and "outbounds" in cfg:
                return from_xray_config(cfg), data.get("description") or ""
    kinds = [str(c.get("container")) for c in containers]
    if any("awg" in k or "wireguard" in k for k in kinds):
        raise LinkError("в ключе сервер AmneziaWG/WireGuard: подключите его как «Готовый сервер AmneziaWG»")
    if any("xray" in k for k in kinds):
        raise LinkError("в ключе нет данных клиента. Похоже, это ключ полного доступа к серверу: в AmneziaVPN "
                        "выберите «Поделиться» → протокол XRay → ключ для подключения")
    raise LinkError(f"в ключе нет Xray (есть: {', '.join(kinds) or 'ничего'})")


def key_kind(text: str) -> str | None:
    """For a vpn:// key: which ready-server transport it holds ("xray" / "amneziawg_import"), else None."""
    if not text.strip().lower().startswith("vpn://"):
        return None
    from .awgimport import ImportError_, decode_key

    try:
        data = decode_key(text)
    except ImportError_:
        return None
    default = data.get("defaultContainer")
    for c in sorted(data.get("containers") or [], key=lambda c: c.get("container") != default):
        if any(isinstance(c.get(p), dict) and c[p].get("last_config") for p in ("awg", "wireguard")):
            return "amneziawg_import"
        if any(isinstance(c.get(p), dict) and c[p].get("last_config") for p in ("xray", "ssxray")):
            return "xray"
    return None
