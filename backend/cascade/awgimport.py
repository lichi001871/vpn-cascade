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


def _from_vpn_key(key: str) -> tuple[str, str]:
    try:
        data = awg.decode_vpn_link(key.strip())
    except Exception:  # noqa: BLE001
        raise ImportError_("не удалось разобрать ключ vpn://") from None
    for c in data.get("containers") or []:
        for proto in ("awg", "wireguard"):
            srv = c.get(proto)
            if not isinstance(srv, dict) or not srv.get("last_config"):
                continue
            try:
                last = json.loads(srv["last_config"])
            except ValueError:
                continue
            conf = last.get("config") or ""
            if "[Interface]" not in conf:
                continue
            # Amnezia keeps DNS as placeholders in the text; the endpoint may be one too
            host = last.get("hostName") or data.get("hostName") or ""
            port = str(last.get("port") or srv.get("port") or "")
            conf = conf.replace("$PRIMARY_DNS", "1.1.1.1").replace("$SECONDARY_DNS", "1.0.0.1")
            if host:
                conf = conf.replace("$SERVER_IP_ADDRESS", host)
            return conf, data.get("description") or ""
    kinds = [c.get("container") for c in data.get("containers") or []]
    if any("xray" in str(k) for k in kinds):
        raise ImportError_("в ключе сервер Xray: подключите его как «Готовый сервер Xray» по ссылке vless://")
    raise ImportError_(f"в ключе нет AmneziaWG или WireGuard (есть: {', '.join(map(str, kinds)) or 'ничего'})")


def parse(text: str) -> dict:
    """-> {"conf": text for `awg setconf`, "address": "10.8.1.5", "host", "port", "summary", "name"}"""
    text = (text or "").strip()
    name = ""
    if text.startswith("vpn://"):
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
