"""Exit «Для российских сайтов»: Russian addresses that don't open from the entry go through it."""
import asyncio
import base64
import json
import time

from cascade import lists, rufallback
from cascade.db import session_scope
from cascade.models import ExitNode

RU = "\n".join(f"{a}.{b}.0.0/16" for a in (5, 77, 87, 95) for b in range(256))


def _setup(c, monkeypatch, ru_fallback=True):
    async def fetch(url):
        return RU

    monkeypatch.setattr(lists, "fetch", fetch)
    n = c.get("/api/node").json()
    n.update(public_host="203.0.113.10", ru_direct=False)
    c.put("/api/node", json=n)
    n["ru_direct"] = True
    c.put("/api/node", json=n)  # downloads the Russian ranges
    e = c.post("/api/exits", json={"name": "home", "transport": "amneziawg"}).json()
    tok = json.loads(base64.urlsafe_b64decode(e["join_command"].split("--join ")[1]))
    assert c.post("/api/join", json={"token": tok["t"], "host": "198.51.100.7"}).status_code == 200
    r = c.patch(f"/api/exits/{e['id']}", json={"ru_fallback": ru_fallback})
    assert r.status_code == 200 and r.json()["exit"]["ru_fallback"] is ru_fallback
    return e["id"]


def _pre(nft):
    body = nft.split("chain pre {", 1)[1].split("\n\t}", 1)[0]
    return [x.strip() for x in body.splitlines() if x.strip().startswith("ip daddr")]


def test_nft_has_watch_and_via_set(app_client, monkeypatch):
    c = app_client
    eid = _setup(c, monkeypatch)
    nft = c.get("/api/preview").json()["nft"]
    pre = _pre(nft)
    assert pre.index(f"ip daddr @v_ru goto to_ex{eid}") == pre.index("ip daddr @d_ru return") - 1
    assert 'oifname "eth0" tcp flags & (syn | ack) == syn jump ru_watch' in nft
    assert "set syn_seen" in nft and "set ru_cand" in nft and "flags timeout" in nft
    assert "@syn_seen add @ru_cand { ip daddr . tcp dport }" in nft


def test_without_flag_nothing_extra(app_client, monkeypatch):
    c = app_client
    _setup(c, monkeypatch, ru_fallback=False)
    nft = c.get("/api/preview").json()["nft"]
    assert "v_ru" not in nft and "ru_watch" not in nft


def test_tick_routes_only_what_fails_direct(app_client, monkeypatch):
    c = app_client
    eid = _setup(c, monkeypatch)

    async def tcp_ok(ip, port, local=None):
        return ip == "5.1.1.1"  # this one opens from the entry

    async def via_ok(e, ip, port):
        return ip != "5.3.3.3"  # this one opens nowhere

    monkeypatch.setattr(rufallback, "tcp_ok", tcp_ok)
    monkeypatch.setattr(rufallback, "via_exit_ok", via_ok)
    checked: dict = {}
    with session_scope() as s:
        added = asyncio.run(rufallback.tick(s, checked, [("5.1.1.1", 443), ("77.241.16.23", 443), ("5.3.3.3", 80)]))
    assert added == ["77.241.16.23"]
    with session_scope() as s:  # checked recently: not again
        assert asyncio.run(rufallback.tick(s, checked, [("77.241.16.23", 443)])) == []

    via = c.get("/api/ru-via").json()
    assert [v["ip"] for v in via] == ["77.241.16.23"] and via[0]["exit_name"] == "home"
    nft = c.get("/api/preview").json()["nft"]
    assert "77.241.16.23 timeout" in nft
    ev = " ".join(x["text"] for x in c.get("/api/events").json())
    assert "77.241.16.23:443 не открывается с входного узла" in ev and "5.3.3.3:80 не открывается ни" in ev

    assert c.delete("/api/ru-via?ip=77.241.16.23").status_code == 200
    assert c.get("/api/ru-via").json() == []
    assert "77.241.16.23" not in c.get("/api/preview").json()["nft"]


def test_expired_entries_dropped_and_exit_down(app_client, monkeypatch):
    c = app_client
    eid = _setup(c, monkeypatch)
    with session_scope() as s:
        rufallback.kv_set(s, rufallback.KV, {"9.9.9.9": {"port": 443, "exit": eid, "since": 0, "until": time.time() - 5}})
    assert c.get("/api/ru-via").json() == []
    assert "9.9.9.9" not in c.get("/api/preview").json()["nft"]
    with session_scope() as s:
        s.get(ExitNode, eid).status = "down"
    pv = c.get("/api/preview").json()
    assert "v_ru" not in pv["nft"]
    assert any("Для российских сайтов" in w for w in c.get("/api/overview").json()["warnings"])


def test_parse_candidates():
    data = {"nftables": [{"metainfo": {}}, {"set": {"name": "ru_cand", "elem": [
        {"elem": {"val": {"concat": ["77.241.16.23", 443]}, "timeout": 120, "expires": 100}},
        {"concat": ["5.1.1.1", 80]},
    ]}}]}
    assert rufallback.parse_candidates(data) == [("77.241.16.23", 443), ("5.1.1.1", 80)]


def test_forever_option(app_client, monkeypatch):
    c = app_client
    eid = _setup(c, monkeypatch)
    assert c.get("/api/node").json()["ru_via_forever"] is False

    async def tcp_ok(ip, port, local=None):
        return False

    async def via_ok(e, ip, port):
        return True

    monkeypatch.setattr(rufallback, "tcp_ok", tcp_ok)
    monkeypatch.setattr(rufallback, "via_exit_ok", via_ok)
    with session_scope() as s:  # found while the option is off: 24 hours
        asyncio.run(rufallback.tick(s, {}, [("77.241.16.23", 443)]))
    assert "77.241.16.23 timeout" in c.get("/api/preview").json()["nft"]

    # switching on keeps what was already found for good
    r = c.put("/api/ru-via/mode", json={"forever": True})
    assert r.status_code == 200 and c.get("/api/node").json()["ru_via_forever"] is True
    with session_scope() as s:  # and new finds are for good too
        asyncio.run(rufallback.tick(s, {}, [("5.2.2.2", 443)]))
    via = {v["ip"]: v for v in c.get("/api/ru-via").json()}
    assert via["77.241.16.23"]["forever"] and via["5.2.2.2"]["forever"] and via["5.2.2.2"]["until"] is None
    nft = c.get("/api/preview").json()["nft"]
    assert "elements = { 5.2.2.2, 77.241.16.23 }" in nft and "timeout 86" not in nft
    ev = " ".join(x["text"] for x in c.get("/api/events").json())
    assert "5.2.2.2:443 не открывается с входного узла — теперь всегда идёт через выход home" in ev

    # saving the node settings page must not reset the option
    c.put("/api/node", json=c.get("/api/node").json())
    assert c.get("/api/node").json()["ru_via_forever"] is True

    # long after: still there
    real = time.time
    monkeypatch.setattr(rufallback.time, "time", lambda: real() + 400 * 86400)
    with session_scope() as s:
        assert set(rufallback.active(s)) == {"5.2.2.2", "77.241.16.23"}
    monkeypatch.setattr(rufallback.time, "time", real)

    # switching off: 24 hours from now, then re-checked
    c.put("/api/ru-via/mode", json={"forever": False})
    via = c.get("/api/ru-via").json()
    assert all(not v.get("forever") and v["until"] > time.time() + 86000 for v in via) and len(via) == 2
    assert "5.2.2.2 timeout" in c.get("/api/preview").json()["nft"]
