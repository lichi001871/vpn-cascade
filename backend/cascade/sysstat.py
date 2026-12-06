"""Entry node load: CPU, memory, disk. Read from /proc once a minute, kept 30 days, shown on «Обзор»."""
from __future__ import annotations

import asyncio
import logging
import os
import shutil
import time
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .models import ServerSample

SAMPLE_EVERY = 60
KEEP_DAYS = 30
PROC = Path(os.environ.get("CASCADE_PROC_DIR", "/proc"))  # another dir only for tests/demos
DISK_PATH = "/"
_log = logging.getLogger("cascade.sysstat")
_last_cpu: tuple[int, int] | None = None  # (busy, total) jiffies at the previous reading


def parse_cpu(stat_text: str) -> tuple[int, int]:
    """First line of /proc/stat -> (busy, total) jiffies. idle and iowait are not busy."""
    parts = stat_text.splitlines()[0].split()
    vals = [int(x) for x in parts[1:9]]  # user nice system idle iowait irq softirq steal
    total = sum(vals)
    return total - vals[3] - vals[4], total


def cpu_percent(before: tuple[int, int] | None, now: tuple[int, int]) -> float | None:
    if before is None or now[1] <= before[1]:
        return None
    return round(max(0.0, min(100.0, (now[0] - before[0]) / (now[1] - before[1]) * 100)), 1)


def parse_meminfo(text: str) -> dict[str, int]:
    """/proc/meminfo -> bytes for the fields we use."""
    out = {}
    for line in text.splitlines():
        k, _, rest = line.partition(":")
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            out[k] = int(rest.split()[0]) * 1024
    return out


def read_now(baseline: bool = True) -> dict | None:
    """Current values; None where /proc is missing (dry run on a non-Linux machine).
    CPU % is since the previous reading; baseline=False leaves that reading for the minute loop."""
    global _last_cpu
    try:
        cpu_raw = parse_cpu((PROC / "stat").read_text())
        mem = parse_meminfo((PROC / "meminfo").read_text())
        load = [float(x) for x in (PROC / "loadavg").read_text().split()[:3]]
        uptime = float((PROC / "uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None
    cpu = cpu_percent(_last_cpu, cpu_raw)
    if baseline:
        _last_cpu = cpu_raw
    du = shutil.disk_usage(DISK_PATH)  # used = blocks - free blocks; free = what non-root users can still write
    return {
        "cpu": cpu, "cores": os.cpu_count() or 1, "load": load, "uptime": int(uptime),
        "mem_total": mem.get("MemTotal", 0), "mem_used": mem.get("MemTotal", 0) - mem.get("MemAvailable", 0),
        "swap_total": mem.get("SwapTotal", 0), "swap_used": mem.get("SwapTotal", 0) - mem.get("SwapFree", 0),
        "disk_total": du.total, "disk_used": du.used, "disk_free": du.free,
    }


def store(s: Session, cur: dict, now: float | None = None) -> None:
    if cur.get("cpu") is None:
        return  # the first reading only gives the CPU baseline
    ts = int(time.time() if now is None else now)
    s.merge(ServerSample(ts=ts, cpu=cur["cpu"], load1=cur["load"][0], mem_used=cur["mem_used"],
                         mem_total=cur["mem_total"], disk_used=cur["disk_used"], disk_total=cur["disk_total"]))


async def loop() -> None:
    from .db import session_scope

    n = 0
    read_now()  # CPU baseline
    while True:
        await asyncio.sleep(SAMPLE_EVERY)
        try:
            cur = read_now()
            if cur:
                with session_scope() as s:
                    store(s, cur)
                    if n % 1440 == 0:
                        s.execute(delete(ServerSample).where(ServerSample.ts < time.time() - KEEP_DAYS * 86400))
            n += 1
        except Exception:  # noqa: BLE001
            _log.exception("sysstat loop")


def history(s: Session, start: int, end: int, step: int) -> dict:
    """Averages per `step` seconds: cpu %, memory % and disk % (of the total at that time), max cpu."""
    b = (ServerSample.ts // step) * step
    rows = s.execute(
        select(b.label("b"), func.avg(ServerSample.cpu), func.max(ServerSample.cpu),
               func.avg(ServerSample.mem_used * 100.0 / ServerSample.mem_total),
               func.avg(ServerSample.disk_used * 100.0 / ServerSample.disk_total))
        .where(ServerSample.ts >= start, ServerSample.ts < end).group_by(b).order_by(b)).all()
    return {"start": start, "end": end, "step": step,
            "points": [{"t": int(r[0]), "cpu": round(r[1], 1), "cpu_max": round(r[2], 1),
                        "mem": round(r[3], 1), "disk": round(r[4], 1)} for r in rows]}
