"""Entry node load on «Обзор»: CPU, memory, disk from /proc, history averages."""
from types import SimpleNamespace

from cascade import sysstat
from cascade.db import session_scope
from cascade.models import ServerSample

STAT1 = "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3\n"
STAT2 = "cpu  250 0 150 1100 100 0 0 0 0 0\n"  # +200 busy, +400 idle -> 33.3 %
MEMINFO = "MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:     500000 kB\n" \
          "SwapTotal:        1000000 kB\nSwapFree:          750000 kB\n"


def _proc(tmp_path, stat):
    (tmp_path / "stat").write_text(stat)
    (tmp_path / "meminfo").write_text(MEMINFO)
    (tmp_path / "loadavg").write_text("0.52 0.40 0.31 1/120 999\n")
    (tmp_path / "uptime").write_text("90061.5 80000.0\n")


def test_parsers():
    assert sysstat.parse_cpu(STAT1) == (200, 1000)
    assert sysstat.cpu_percent((200, 1000), sysstat.parse_cpu(STAT2)) == 33.3
    assert sysstat.cpu_percent(None, (1, 2)) is None
    m = sysstat.parse_meminfo(MEMINFO)
    assert m["MemTotal"] == 2000000 * 1024 and m["MemAvailable"] == 500000 * 1024


def test_now_and_history(app_client, tmp_path, monkeypatch):
    monkeypatch.setattr(sysstat, "PROC", tmp_path)
    monkeypatch.setattr(sysstat, "_last_cpu", None)
    monkeypatch.setattr(sysstat.shutil, "disk_usage", lambda p: SimpleNamespace(total=4096000, used=750 * 4096,
                                                                                free=200 * 4096))
    _proc(tmp_path, STAT1)
    assert sysstat.read_now()["cpu"] is None  # baseline
    _proc(tmp_path, STAT2)
    cur = sysstat.read_now(baseline=False)
    assert cur["cpu"] == 33.3 and cur["mem_used"] == 1500000 * 1024 and cur["swap_used"] == 250000 * 1024
    assert cur["disk_total"] == 4096000 and cur["disk_used"] == 750 * 4096 and cur["load"] == [0.52, 0.40, 0.31]
    assert cur["uptime"] == 90061
    assert sysstat.read_now(baseline=False)["cpu"] == 33.3  # the API does not move the minute loop's baseline

    with session_scope() as s:
        sysstat.store(s, {"cpu": None}, now=1)  # no CPU yet: nothing stored
        for i, cpu in enumerate([10, 30, 80]):
            sysstat.store(s, {**cur, "cpu": cpu}, now=7200 + i * 60)
        sysstat.store(s, {**cur, "cpu": 5}, now=7200 + 3600)
    with session_scope() as s:
        assert s.query(ServerSample).count() == 4

    with session_scope() as s:
        h = sysstat.history(s, 0, 20000, 3600)
    assert [p["t"] for p in h["points"]] == [7200, 10800]
    p = h["points"][0]
    assert p["cpu"] == 40.0 and p["cpu_max"] == 80.0 and p["mem"] == 75.0 and p["disk"] == 75.0

    r = app_client.get("/api/server", params={"period": "24h"}).json()
    assert r["now"]["cpu"] == 33.3 and r["history"]["step"] == 300
    assert app_client.get("/api/server", params={"period": "1y"}).status_code == 422
