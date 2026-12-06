"""AmneziaWG / WireGuard exits given by a name (KeenDNS, DDNS…): follow the server's address.

The kernel resolves an Endpoint name only once, when the interface is configured. If the server's
address changes (a home router with a dynamic IP), the link would stay dead. So the
panel resolves the name again (every 2 minutes) and, if the address changed, points the interface's peer at it.
sing-box exits (VLESS, Xray…) resolve names themselves on each connection and need nothing.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket

from sqlalchemy import select

from . import exits
from .config import settings
from .models import ExitNode
from .state import log

CHECK_EVERY_TICKS = 2  # monitor loop ticks are 1 minute: every 2 minutes
_log = logging.getLogger("cascade.endpoints")


def is_name(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return bool(host)


async def run(*args: str) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await p.communicate()
    return p.returncode or 0, (out or err).decode(errors="replace")


async def resolve(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
    return sorted({i[4][0] for i in infos})


async def current(iface: str) -> tuple[str, str] | None:
    """-> (peer public key, endpoint ip) of the interface's only peer."""
    rc, out = await run("awg", "show", iface, "endpoints")
    if rc != 0:
        return None
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1] not in ("(none)", ""):
            return parts[0], parts[1].rsplit(":", 1)[0].strip("[]")
    return None


async def router_via_client(s, e) -> str | None:
    """A router exit that reached the entry from inside the clients' tunnel: the router is itself a client
    of this entry and sends everything (the exit link too) through it. Returns the client's name."""
    import ipaddress as ip

    from .models import Client
    from .state import node_settings

    cur = await current(exits.iface(e.id))
    if cur is None:
        return None
    try:
        addr = ip.ip_address(cur[1])
        if addr not in ip.ip_network(node_settings(s)["awg_subnet"], strict=False):
            return None
    except ValueError:
        return None
    c = s.scalar(select(Client).where(Client.ip == str(addr)))
    return c.name if c else str(addr)


IP_ECHO = "https://api.ipify.org"


async def outward_ip(local: str) -> str | None:
    """The address a request sent through a kernel exit comes out from."""
    import httpx

    try:
        async with httpx.AsyncClient(timeout=8, transport=httpx.AsyncHTTPTransport(local_address=local)) as c:
            r = await c.get(IP_ECHO)
        txt = r.text.strip()
        ipaddress.ip_address(txt)
        return txt
    except Exception:  # noqa: BLE001
        return None


async def own_addresses(s) -> set[str]:
    """Addresses traffic leaves from when it is NOT through the router: the entry itself and the other exits."""
    from .state import node_settings

    out = set()
    node = node_settings(s)
    rc, txt = await run("ip", "-4", "-o", "address", "show", "dev", node.get("wan_iface") or "eth0")
    out |= {line.split()[3].split("/")[0] for line in txt.splitlines() if rc == 0 and len(line.split()) > 3}
    hosts = [node.get("public_host") or ""] + [x.host or "" for x in s.scalars(select(ExitNode)).all()]
    for h in hosts:
        if h and not is_name(h):
            out.add(h)
    return out


async def client_behind(s, public_ip: str) -> str | None:
    """Name of a client of this entry connecting from the same public address (the router's own VPN connection)."""
    from .models import Client

    rc, txt = await run("awg", "show", "awg0", "endpoints")
    if rc != 0:
        return None
    for line in txt.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1].rsplit(":", 1)[0].strip("[]") == public_ip:
            c = s.scalar(select(Client).where(Client.public_key == parts[0]))
            if c:
                return c.name
    return None


async def router_loopback(s, e) -> tuple[str, str] | None:
    """Traffic sent through the router comes back to the entry (the router's own internet goes through a VPN
    connection to this entry) -> (client name or "", address it came out from)."""
    ext = await outward_ip(exits.entry_src(e))
    if not ext or ext not in await own_addresses(s):
        return None
    cur = await current(exits.iface(e.id))
    name = (await client_behind(s, cur[1])) if cur else None
    return name or "", ext


async def refresh(s) -> list[str]:
    """Re-point kernel exits whose server is a name. Returns the names of exits that were changed."""
    if settings.dry_run:
        return []
    changed = []
    for e in s.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))).all():
        if not (exits.is_kernel(e.transport) and not exits.is_router(e.transport) and e.host and is_name(e.host)):
            continue
        try:
            ips = await resolve(e.host)
        except OSError as err:
            _log.warning("resolve %s: %s", e.host, err)
            continue
        cur = await current(exits.iface(e.id))
        if not ips or cur is None or cur[1] in ips:
            continue
        pub, old = cur
        rc, out = await run("awg", "set", exits.iface(e.id), "peer", pub, "endpoint", f"{ips[0]}:{e.port}")
        if rc == 0:
            log(s, "exit", f"Выход {e.name}: адрес {e.host} сменился {old} → {ips[0]}, подключение перенаправлено")
            changed.append(e.name)
        else:
            log(s, "exit", f"Выход {e.name}: не удалось сменить адрес на {ips[0]}: {out.strip()}")
    return changed
