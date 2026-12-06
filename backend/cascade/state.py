"""Node-wide settings kept in the KV table, plus small helpers over the models."""
from __future__ import annotations

import ipaddress
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import awg
from .models import KV, Client, Event

NODE_DEFAULTS: dict[str, Any] = {
    "public_host": "",  # IP or name clients use; filled by the installer
    "wan_iface": "eth0",
    "awg_port": 51820,
    "awg_subnet": "10.66.0.0/24",
    "upstream_dns": ["1.1.1.1", "8.8.8.8"],
    "mtu": awg.DEFAULT_MTU,
    # block QUIC (UDP/443) for destinations routed to exits, so browsers fall back to TCP
    "block_quic_via_exits": True,
    # exit id that carries all traffic no rule matched (None = straight from the entry)
    "default_exit": None,
    # if that exit is down: True = go direct meanwhile, False = traffic stops (no leak past the exit)
    "default_exit_fallback": True,
    # Russian sites (.ru/.рф/.su domains and Russian IP ranges) always go straight from the entry,
    # even if a broad list or the default exit would send them abroad
    "ru_direct": True,
    # TCP through kernel exits (AmneziaWG, ready AmneziaWG server, router) is re-opened by the entry, so sites
    # see a server's TCP stack (timestamps, options, window) instead of the client device's; TTL is evened out
    "exit_tcp_proxy": True,
    # Russian addresses that opened only through the «Для российских сайтов» exit: keep them there for good
    # (True) or for 24 hours, then re-check (False)
    "ru_via_forever": False,
    # where exit nodes download install.sh from
    "install_url": "https://github.com/lichi001871/vpn-cascade/releases/latest/download/install.sh",
}


def kv_get(s: Session, key: str, default: Any = None) -> Any:
    row = s.get(KV, key)
    return row.value if row is not None else default


def kv_set(s: Session, key: str, value: Any) -> None:
    row = s.get(KV, key)
    if row is None:
        s.add(KV(key=key, value=value))
    else:
        row.value = value


def node_settings(s: Session) -> dict[str, Any]:
    cur = kv_get(s, "node", {}) or {}
    out = {**NODE_DEFAULTS, **cur}
    return out


def ensure_initialized(s: Session) -> None:
    """Create server keys and AWG params once."""
    if kv_get(s, "awg_server_key") is None:
        kp = awg.KeyPair.new()
        kv_set(s, "awg_server_key", {"private": kp.private, "public": kp.public})
    if kv_get(s, "awg_params") is None:
        kv_set(s, "awg_params", awg.gen_params())
    if kv_get(s, "node") is None:
        kv_set(s, "node", dict(NODE_DEFAULTS))
    s.flush()


def server_side(s: Session) -> awg.ServerSide:
    ensure_initialized(s)
    node = node_settings(s)
    key = kv_get(s, "awg_server_key")
    net = ipaddress.ip_network(node["awg_subnet"], strict=False)
    gw = str(next(net.hosts()))
    return awg.ServerSide(
        private_key=key["private"],
        public_key=key["public"],
        address=gw,
        cidr=net.prefixlen,
        port=int(node["awg_port"]),
        host=node["public_host"] or "0.0.0.0",
        dns=gw,
        params=kv_get(s, "awg_params"),
        mtu=str(node.get("mtu") or awg.DEFAULT_MTU),
    )


def peer_of(c: Client) -> awg.Peer:
    return awg.Peer(name=c.name, ip=c.ip, private_key=c.private_key, public_key=c.public_key, psk=c.psk,
                    overrides=c.overrides or {})


def next_client_ip(s: Session) -> str:
    node = node_settings(s)
    net = ipaddress.ip_network(node["awg_subnet"], strict=False)
    used = set(s.scalars(select(Client.ip)).all())
    hosts = net.hosts()
    next(hosts)  # gateway
    for h in hosts:
        if str(h) not in used:
            return str(h)
    raise ValueError("no free addresses left in " + node["awg_subnet"])


def log(s: Session, kind: str, text: str) -> None:
    s.add(Event(kind=kind, text=text))
