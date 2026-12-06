"""Traffic accounting: bytes per hour for every client and every exit, for the «Трафик» page.

Counters read every minute:
  clients        `awg show awg0 transfer`: per peer, received = client's upload, sent = download
  kernel exits   `awg show cxN transfer` (AmneziaWG, ready AmneziaWG server, router): sent = up, received = down
  sing-box exits sing-box dials them with fwmark ACCT_BASE+N; nft copies it to the connection mark and
                 counts bytes out (up_exN) and in (down_exN) of those connections (see render.nft_conf)

Counters are cumulative and restart from zero (interface re-created, nft table re-applied, reboot), so
the delta since the previous reading is `now - before`, or `now` when the counter went backwards. The
previous readings are kept in KV so a panel restart loses nothing; the very first reading is only a baseline.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import exits
from .config import settings
from .models import Client, ExitNode, TrafficHour
from .state import kv_get, kv_set

ACCT_BASE = 0x2000  # sing-box exit N dials with mark ACCT_BASE + N
SAMPLE_EVERY = 60
KEEP_DAYS = 400
LAST_KV = "traffic_last"
_log = logging.getLogger("cascade.traffic")


def acct_mark(exit_id: int) -> int:
    return ACCT_BASE + exit_id


async def _run(*args: str) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, _ = await p.communicate()
    return p.returncode or 0, out.decode(errors="replace")


def parse_transfer(text: str) -> dict[str, tuple[int, int]]:
    """`awg show IFACE transfer` -> {peer public key: (received, sent)}."""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            out[parts[0]] = (int(parts[1]), int(parts[2]))
    return out


def parse_nft_counters(data: dict) -> dict[str, int]:
    """`nft -j list counters table inet cascade` -> {counter name: bytes}."""
    out = {}
    for item in data.get("nftables", []):
        c = item.get("counter")
        if isinstance(c, dict) and "name" in c:
            out[c["name"]] = int(c.get("bytes", 0))
    return out


async def read_counters(s: Session) -> dict[str, tuple[int, int]]:
    """{"client:ID" | "exit:ID": (up, down)} cumulative byte counters as the system reports them now."""
    out: dict[str, tuple[int, int]] = {}
    rc, txt = await _run("awg", "show", "awg0", "transfer")
    if rc == 0:
        peers = parse_transfer(txt)
        for c in s.scalars(select(Client)).all():
            if c.public_key in peers:
                rx, tx = peers[c.public_key]
                out[f"client:{c.id}"] = (rx, tx)
    nft: dict[str, int] | None = None
    for e in s.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))).all():
        if exits.is_kernel(e.transport):
            rc, txt = await _run("awg", "show", exits.iface(e.id), "transfer")
            vals = list(parse_transfer(txt).values()) if rc == 0 else []
            if vals:
                rx, tx = vals[0]
                out[f"exit:{e.id}"] = (tx, rx)
        else:
            if nft is None:
                rc, txt = await _run("nft", "-j", "list", "counters", "table", "inet", "cascade")
                try:
                    nft = parse_nft_counters(json.loads(txt)) if rc == 0 else {}
                except ValueError:
                    nft = {}
            if f"up_ex{e.id}" in nft:
                out[f"exit:{e.id}"] = (nft[f"up_ex{e.id}"], nft.get(f"down_ex{e.id}", 0))
    return out


def add_sample(s: Session, now_counters: dict[str, tuple[int, int]], now: float | None = None) -> dict[str, tuple[int, int]]:
    """Turn cumulative counters into bytes for the current hour. Returns the deltas added."""
    now = time.time() if now is None else now
    last = kv_get(s, LAST_KV)
    kv_set(s, LAST_KV, {k: list(v) for k, v in now_counters.items()})
    if last is None:
        return {}  # first reading ever: only a baseline
    hour = int(now // 3600 * 3600)
    added = {}
    for key, (up, down) in now_counters.items():
        before = last.get(key)
        if before is None:
            d_up, d_down = up, down  # new client/exit: its counter started at zero
        else:
            d_up = up - before[0] if up >= before[0] else up
            d_down = down - before[1] if down >= before[1] else down
        if not d_up and not d_down:
            continue
        kind, ref = key.split(":")
        row = s.scalar(select(TrafficHour).where(TrafficHour.hour == hour, TrafficHour.kind == kind,
                                                 TrafficHour.ref == int(ref)))
        if row is None:
            row = TrafficHour(hour=hour, kind=kind, ref=int(ref), up=0, down=0)
            s.add(row)
        row.up += d_up
        row.down += d_down
        added[key] = (d_up, d_down)
    return added


def prune(s: Session, now: float | None = None) -> None:
    now = time.time() if now is None else now
    s.execute(delete(TrafficHour).where(TrafficHour.hour < now - KEEP_DAYS * 86400))


async def loop() -> None:
    from .db import session_scope

    await asyncio.sleep(15)
    n = 0
    while True:
        try:
            if not settings.dry_run:
                with session_scope() as s:
                    counters = await read_counters(s)
                    add_sample(s, counters)
                    if n % 1440 == 0:
                        prune(s)
            n += 1
        except Exception:  # noqa: BLE001
            _log.exception("traffic loop")
        await asyncio.sleep(SAMPLE_EVERY)


# ------------------------------------------------------------------ report

def bucket_of(hour: int, step: str, tz_offset_min: int) -> int:
    """Start (unix, UTC) of the hour or of the local day the hour belongs to.
    tz_offset_min: the browser's Date.getTimezoneOffset() (UTC - local, minutes)."""
    if step == "hour":
        return hour
    shift = -tz_offset_min * 60
    return (hour + shift) // 86400 * 86400 - shift


def report(s: Session, start: int, end: int, by: str, step: str, tz_offset_min: int = 0) -> dict:
    """Bytes per bucket and per client (by="client") or exit (by="exit") for [start, end)."""
    rows = s.scalars(select(TrafficHour).where(TrafficHour.kind == by, TrafficHour.hour >= start // 3600 * 3600,
                                               TrafficHour.hour < end)).all()
    buckets = []
    b = bucket_of(start // 3600 * 3600, step, tz_offset_min)
    size = 3600 if step == "hour" else 86400
    while b < end:
        buckets.append(b)
        b += size
    index = {b: i for i, b in enumerate(buckets)}
    model = Client if by == "client" else ExitNode
    names = {x.id: x.name for x in s.scalars(select(model)).all()}
    series: dict[int, dict] = {}
    for r in rows:
        i = index.get(bucket_of(r.hour, step, tz_offset_min))
        if i is None:
            continue
        sr = series.setdefault(r.ref, {"id": r.ref, "up": [0] * len(buckets), "down": [0] * len(buckets)})
        sr["up"][i] += r.up
        sr["down"][i] += r.down
    out = []
    for ref, sr in series.items():
        gone = ref not in names
        name = names.get(ref) or (f"удалённый клиент #{ref}" if by == "client" else f"удалённый выход #{ref}")
        out.append({**sr, "name": name, "deleted": gone, "total_up": sum(sr["up"]), "total_down": sum(sr["down"])})
    out.sort(key=lambda x: -(x["total_up"] + x["total_down"]))
    # all-time order: the page gives colours by it, so an entity keeps its colour whatever period is shown
    from sqlalchemy import func

    rank = [ref for ref, _ in s.execute(
        select(TrafficHour.ref, func.sum(TrafficHour.up + TrafficHour.down).label("t"))
        .where(TrafficHour.kind == by).group_by(TrafficHour.ref).order_by(func.sum(TrafficHour.up + TrafficHour.down).desc(),
                                                                          TrafficHour.ref)).all()]
    return {"by": by, "step": step, "start": start, "end": end, "buckets": buckets, "series": out, "rank": rank,
            "total_up": sum(x["total_up"] for x in out), "total_down": sum(x["total_down"] for x in out)}
