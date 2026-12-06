"""Traffic accounting: counters -> bytes per hour -> report for the «Трафик» page."""
import json

from cascade import traffic
from cascade.db import session_scope
from cascade.models import TrafficHour

H = 1796569200  # an hour start (UTC)


def _counts(s):
    return {(r.kind, r.ref, r.hour): (r.up, r.down) for r in s.query(TrafficHour).all()}


def test_parsers():
    assert traffic.parse_transfer("PUBA=\t100\t200\nPUBB=\t5\t6\n") == {"PUBA=": (100, 200), "PUBB=": (5, 6)}
    data = {"nftables": [{"metainfo": {}}, {"counter": {"name": "up_ex2", "packets": 3, "bytes": 1500}},
                         {"counter": {"name": "down_ex2", "packets": 9, "bytes": 9000}}]}
    assert traffic.parse_nft_counters(data) == {"up_ex2": 1500, "down_ex2": 9000}


def test_deltas_baseline_and_counter_reset(app_client):
    with session_scope() as s:
        assert traffic.add_sample(s, {"client:1": (1000, 5000)}, now=H + 10) == {}  # first reading: baseline only
        assert traffic.add_sample(s, {"client:1": (1500, 9000), "exit:3": (70, 80)}, now=H + 70) == {
            "client:1": (500, 4000), "exit:3": (70, 80)}  # a new exit counts from zero
        # counter went backwards (interface re-created / nft re-applied): what it shows now is new traffic
        traffic.add_sample(s, {"client:1": (200, 300), "exit:3": (70, 80)}, now=H + 3600 + 5)
    with session_scope() as s:
        c = _counts(s)
    assert c[("client", 1, H)] == (500, 4000) and c[("exit", 3, H)] == (70, 80)
    assert c[("client", 1, H + 3600)] == (200, 300) and ("exit", 3, H + 3600) not in c  # no change -> no row


def test_report_by_day_in_local_time(app_client):
    c = app_client
    cl = c.post("/api/clients", json={"name": "phone"}).json()["client"]
    with session_scope() as s:
        # 20:00 and 22:00 UTC on one day: 23:00 and 01:00 next day in Moscow (UTC+3)
        day = H // 86400 * 86400
        s.add(TrafficHour(hour=day + 20 * 3600, kind="client", ref=cl["id"], up=10, down=100))
        s.add(TrafficHour(hour=day + 22 * 3600, kind="client", ref=cl["id"], up=1, down=1000))
        s.add(TrafficHour(hour=day + 22 * 3600, kind="client", ref=999, up=5, down=5))  # deleted client
        s.add(TrafficHour(hour=day + 22 * 3600, kind="exit", ref=1, up=7, down=7))
    start = day - 86400
    r = c.get("/api/traffic", params={"start": start, "end": day + 2 * 86400, "by": "client", "step": "day",
                                      "tz": -180}).json()
    assert r["total_down"] == 1105 and r["total_up"] == 16
    phone = r["series"][0]
    assert phone["name"] == "phone" and phone["total_down"] == 1100
    i23 = r["buckets"].index(day - 3 * 3600)  # local day starting at 00:00 Moscow = 21:00 UTC the day before
    assert phone["down"][i23] == 100 and phone["down"][i23 + 1] == 1000
    gone = r["series"][1]
    assert gone["deleted"] and "#999" in gone["name"]
    assert r["rank"] == [cl["id"], 999]  # all-time order, for colours that stay with the entity

    r = c.get("/api/traffic", params={"start": day + 20 * 3600, "end": day + 24 * 3600, "by": "exit",
                                      "step": "hour"}).json()
    assert len(r["buckets"]) == 4 and r["series"][0]["up"] == [0, 0, 7, 0]
    assert c.get("/api/traffic", params={"start": 10, "end": 5}).status_code == 400


def test_singbox_exits_counted_by_mark(app_client):
    c = app_client
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)
    link = "vless://11111111-2222-3333-4444-555555555555@198.51.100.5:443?type=tcp&security=reality&pbk=" \
           "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sni=www.microsoft.com&fp=chrome&sid=6ba85179e30d4fc2#x"
    e = c.post("/api/exits", json={"name": "x", "transport": "xray", "link": link}).json()
    pv = c.get("/api/preview").json()
    out = next(o for o in json.loads(pv["singbox"])["outbounds"] if o["tag"] == f"ex{e['id']}")
    mark = traffic.acct_mark(e["id"])
    assert out["routing_mark"] == mark
    nft = pv["nft"]
    assert f"counter up_ex{e['id']} {{" in nft and f"counter down_ex{e['id']} {{" in nft
    assert "meta mark 0x2000-0x20ff ct mark set meta mark" in nft
    assert f'ct mark {mark:#x} counter name "up_ex{e["id"]}"' in nft
    assert f'ct mark {mark:#x} counter name "down_ex{e["id"]}"' in nft.split("chain acct_in")[1]
