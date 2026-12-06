"""Russian sites that don't open from the entry node go through the exit marked «Для российских сайтов».

Some Russian sites refuse data-centre or foreign addresses (regional government sites, for example),
so «Russian sites always direct» can't reach them from the entry's VPS. Detection works without
conntrack tools:

  nft (forward chain): a client's TCP SYN to a Russian address that leaves straight through the WAN
  is remembered in set syn_seen for a few seconds; if the same SYN comes again (the client retransmits
  because nothing answered), the address and port go into set ru_cand.

  this loop (every few seconds): takes ru_cand, tries a TCP connection to the address straight from
  the entry and through the marked exit. If only the exit gets through, the address goes into set v_ru
  for VIA_TTL; nft sends v_ru through that exit. Entries are kept in KV so a re-apply keeps them.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time

from .config import settings
from .render import RU_VIA_KV as KV
from .state import kv_get, kv_set, log

VIA_TTL = 24 * 3600
CHECK_EVERY = 5
RECHECK_AFTER = 600  # an address checked recently (either way) is not checked again for 10 minutes
CONNECT_TIMEOUT = 4
MAX_PER_TICK = 20
_log = logging.getLogger("cascade.rufallback")


def active(s) -> dict[str, dict]:
    """{ip: {"port", "exit", "since", "until"}} for entries that have not expired."""
    now = time.time()
    return {ip: v for ip, v in (kv_get(s, KV) or {}).items() if v.get("until", 0) > now}


def clear(s) -> None:
    kv_set(s, KV, {})


async def tcp_ok(ip: str, port: int, local: str | None = None) -> bool:
    try:
        _, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port, local_addr=(local, 0) if local else None), CONNECT_TIMEOUT)
    except Exception:  # noqa: BLE001
        return False
    w.close()
    return True


async def proxy_ok(proxy_port: int, ip: str, port: int) -> bool:
    """TCP connection through the exit's local check proxy (sing-box mixed inbound) via HTTP CONNECT."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", proxy_port), CONNECT_TIMEOUT)
    except Exception:  # noqa: BLE001
        return False
    try:
        w.write(f"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n\r\n".encode())
        await w.drain()
        line = await asyncio.wait_for(r.readline(), CONNECT_TIMEOUT * 2)
        return b" 200" in line
    except Exception:  # noqa: BLE001
        return False
    finally:
        w.close()


async def via_exit_ok(e, ip: str, port: int) -> bool:
    from . import exits
    from .render import check_proxy_port

    if exits.is_kernel(e.transport):
        return await tcp_ok(ip, port, local=exits.entry_src(e))
    return await proxy_ok(check_proxy_port(e.id), ip, port)


def parse_candidates(data: dict) -> list[tuple[str, int]]:
    """Elements of `nft -j list set inet cascade ru_cand` → [(ip, port)]."""
    out = []
    for item in data.get("nftables", []):
        for el in (item.get("set") or {}).get("elem") or []:
            val = el.get("elem", {}).get("val") if isinstance(el, dict) and "elem" in el else el
            if isinstance(val, dict) and "concat" in val:
                ip, port = val["concat"][:2]
                out.append((str(ip), int(port)))
    return out


async def _nft(*args: str) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec("nft", *args, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.PIPE)
    out, err = await p.communicate()
    return p.returncode or 0, (out or err).decode(errors="replace")


async def candidates() -> list[tuple[str, int]]:
    rc, out = await _nft("-j", "list", "set", "inet", "cascade", "ru_cand")
    if rc != 0:
        return []  # option off or no marked exit: the set does not exist
    try:
        return parse_candidates(json.loads(out))
    except ValueError:
        return []


async def tick(s, checked: dict[str, float], cands: list[tuple[str, int]]) -> list[str]:
    """Check candidates; returns the addresses sent through the exit."""
    from .render import pick_ru_exit

    e = pick_ru_exit(s)
    if e is None:
        return []
    now = time.time()
    via = kv_get(s, KV) or {}
    added = []
    for ip, port in cands[:MAX_PER_TICK]:
        if now - checked.get(ip, 0) < RECHECK_AFTER or via.get(ip, {}).get("until", 0) > now:
            continue
        checked[ip] = now
        if await tcp_ok(ip, port):
            continue  # opens from the entry: the client side lost packets, nothing to do
        if not await via_exit_ok(e, ip, port):
            log(s, "ru", f"Российский адрес {ip}:{port} не открывается ни с входного узла, ни через выход {e.name}")
            s.commit()  # don't hold the write lock while the next address is probed
            continue
        via[ip] = {"port": port, "exit": e.id, "since": now, "until": now + VIA_TTL}
        added.append(ip)
        if not settings.dry_run:
            await _nft("add", "element", "inet", "cascade", "v_ru", "{", f"{ip} timeout {VIA_TTL}s", "}")
        log(s, "ru", f"Российский адрес {ip}:{port} не открывается с входного узла — на 24 ч идёт через выход {e.name}")
        kv_set(s, KV, {k: v for k, v in via.items() if v.get("until", 0) > now})
        s.commit()
    return added


async def loop() -> None:
    from .db import session_scope

    checked: dict[str, float] = {}
    await asyncio.sleep(10)
    while True:
        try:
            cands = await candidates()
            if cands:
                with session_scope() as s:
                    await tick(s, checked, cands)
            if len(checked) > 5000:
                cut = time.time() - RECHECK_AFTER
                for k in [k for k, t in checked.items() if t < cut]:
                    del checked[k]
        except Exception:  # noqa: BLE001
            _log.exception("ru fallback loop")
        await asyncio.sleep(CHECK_EVERY)
