"""Ready AmneziaWG / WireGuard server as an exit: the entry becomes one of its clients.

Accepts what such a server hands out to a client:
  - an Amnezia key  vpn://…  (AmneziaVPN «Поделиться»: containers amnezia-awg, amnezia-awg2, amnezia-wireguard)
  - a client config file (.conf) of AmneziaWG (any version: 1.0, 1.5, 2.0, 3.x) or plain WireGuard
Nothing is installed on the server. The entry brings up kernel interface cxN with that client
config; traffic for the exit is NATed to the client address the server assigned.
"""
from __future__ import annotations

import ipaddress
import json

from . import awg

# awg-quick only, `awg setconf` does not take them
QUICK_ONLY = {"address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown", "saveconfig", "listenport"}
OBFUSCATION = {"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}


class ImportError_(ValueError):
    pass


def _sections(text: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    iface: list[tuple[str, str]] = []
    peer: list[tuple[str, str]] = []
    cur = None
    peers = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        low = line.lower()
        if low == "[interface]":
            cur = iface
            continue
        if low == "[peer]":
            peers += 1
            cur = peer if peers == 1 else None  # only the first peer (the server) matters
            continue
        if "=" not in line or cur is None:
            continue
        k, v = line.split("=", 1)
        cur.append((k.strip(), v.strip()))
    return iface, peer


# client-side AmneziaWG parameters as Amnezia stores them in last_config / the container (any version)
AWG_KEYS = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5"]


def decode_key(key: str) -> dict:
    """vpn:// key -> JSON, the way AmneziaVPN reads it: base64url, then qUncompress if it is compressed
    (older and some third-party keys are plain base64 JSON)."""
    import base64
    import zlib

    b = "".join(key.strip().split())
    if b[:6].lower() == "vpn://":
        b = b[6:]
    b = b.replace("+", "-").replace("/", "_").rstrip("=")
    try:
        raw = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
    except Exception:  # noqa: BLE001
        raise ImportError_("ключ vpn:// повреждён: это не base64") from None
    for attempt in (lambda d: zlib.decompress(d[4:]), zlib.decompress, lambda d: d):
        try:
            data = json.loads(attempt(raw).decode("utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(data, dict):
            return data
    raise ImportError_("не удалось разобрать ключ vpn:// (скопируйте его целиком, без обрезки)")


def _conf_from_fields(last: dict, srv: dict, data: dict) -> str:
    """Some keys carry only fields (no ready config text): build the client config like AmneziaVPN does."""
    host = last.get("hostName") or data.get("hostName") or ""
    port = last.get("port") or srv.get("port") or ""
    need = {"client_priv_key": last.get("client_priv_key"), "server_pub_key": last.get("server_pub_key"),
            "client_ip": last.get("client_ip"), "hostName": host, "port": port}
    miss = [k for k, v in need.items() if not v]
    if miss:
        return ""
    ip = str(last["client_ip"]).split("/")[0]
    lines = ["[Interface]", f"Address = {ip}/32", f"PrivateKey = {last['client_priv_key']}"]
    for k in AWG_KEYS:  # client-side values win over the server's
        v = last.get(k, srv.get(k, ""))
        if str(v).strip() != "":
            lines.append(f"{k} = {v}")
    lines += ["", "[Peer]", f"PublicKey = {last['server_pub_key']}"]
    if last.get("psk_key"):
        lines.append(f"PresharedKey = {last['psk_key']}")
    lines += ["AllowedIPs = 0.0.0.0/0", f"Endpoint = {host}:{port}"]
    return "\n".join(lines) + "\n"


def _from_vpn_key(key: str) -> tuple[str, str]:
    data = decode_key(key)
    if data.get("api_config") or data.get("auth_data") or data.get("api_key"):
        raise ImportError_("это ключ сервиса Amnezia (Amnezia Free / Premium): подключить можно только свой сервер")
    containers = data.get("containers") or []
    default = data.get("defaultContainer")
    containers = sorted(containers, key=lambda c: c.get("container") != default)  # the default one first
    for c in containers:
        for proto in ("awg", "wireguard"):
            srv = c.get(proto)
            if not isinstance(srv, dict):
                continue
            last = srv.get("last_config")
            if isinstance(last, str):
                try:
                    last = json.loads(last)
                except ValueError:
                    last = None
            if not isinstance(last, dict):
                continue
            host = last.get("hostName") or data.get("hostName") or ""
            conf = last.get("config") or ""
            if "[Interface]" not in conf:
                conf = _conf_from_fields(last, srv, data)
            if not conf:
                continue
            # AmneziaVPN fills these placeholders on the client side
            conf = conf.replace("$PRIMARY_DNS", "1.1.1.1").replace("$SECONDARY_DNS", "1.0.0.1")
            if host:
                conf = conf.replace("$SERVER_IP_ADDRESS", host)
            port = last.get("port") or srv.get("port")
            if port:
                conf = conf.replace("$AWG_SERVER_PORT", str(port)).replace("$WIREGUARD_SERVER_PORT", str(port))
            return conf, data.get("description") or ""
    kinds = [str(c.get("container")) for c in containers]
    if any("xray" in k or "reality" in k for k in kinds):
        raise ImportError_("в ключе сервер Xray: подключите его как «Готовый сервер Xray» по ссылке vless://")
    if any("awg" in k or "wireguard" in k for k in kinds):
        raise ImportError_("в ключе нет данных клиента. Похоже, это ключ полного доступа к серверу: "
                           "в AmneziaVPN выберите «Поделиться» → протокол AmneziaWG → ключ для подключения")
    raise ImportError_(f"в ключе нет AmneziaWG или WireGuard (есть: {', '.join(kinds) or 'ничего'})")


def parse(text: str) -> dict:
    """-> {"conf": text for `awg setconf`, "address": "10.8.1.5", "host", "port", "summary", "name"}"""
    text = (text or "").strip()
    name = ""
    if text[:6].lower() == "vpn://":
        text, name = _from_vpn_key(text)
    if "[Interface]" not in text and "[interface]" not in text.lower():
        raise ImportError_("нужен ключ vpn:// из AmneziaVPN или текст файла конфигурации (.conf) с [Interface] и [Peer]")
    iface, peer = _sections(text)
    ik = {k.lower(): v for k, v in iface}
    pk = {k.lower(): v for k, v in peer}
    if not ik.get("privatekey"):
        raise ImportError_("в конфигурации нет PrivateKey")
    if not pk.get("publickey"):
        raise ImportError_("в конфигурации нет [Peer] с PublicKey сервера")
    ep = pk.get("endpoint", "")
    if not ep or ":" not in ep:
        raise ImportError_("в конфигурации нет Endpoint сервера (адрес:порт)")
    host, port_s = ep.rsplit(":", 1)
    host = host.strip("[]")
    try:
        port = int(port_s)
    except ValueError:
        raise ImportError_(f"неверный порт в Endpoint: {ep}") from None
    if not host or host.startswith("$"):
        raise ImportError_("в Endpoint не подставлен адрес сервера")
    address = ""
    for a in ik.get("address", "").split(","):
        try:
            i = ipaddress.ip_interface(a.strip())
        except ValueError:
            continue
        if i.version == 4:
            address = str(i.ip)
            break
    if not address:
        raise ImportError_("в конфигурации нет IPv4-адреса клиента (Address)")

    lines = ["[Interface]"]
    for k, v in iface:
        if k.lower() not in QUICK_ONLY:
            lines.append(f"{k} = {v}")
    lines += ["", "[Peer]", f"PublicKey = {pk['publickey']}"]
    if pk.get("presharedkey"):
        lines.append(f"PresharedKey = {pk['presharedkey']}")
    lines += ["AllowedIPs = 0.0.0.0/0", f"Endpoint = {ep}", f"PersistentKeepalive = {awg.PERSISTENT_KEEPALIVE}"]
    kind = "AmneziaWG" if OBFUSCATION & set(ik) else "WireGuard"
    return {"conf": "\n".join(lines) + "\n", "address": address, "host": host, "port": port,
            "summary": f"{kind}, клиент {address}", "name": name}
