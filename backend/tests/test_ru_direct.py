"""«Russian sites always direct»: .ru domains and Russian ranges bypass broad lists and the default exit."""
import base64
import json

from cascade import lists

RU = "\n".join(f"{a}.{b}.0.0/16" for a in (5, 77, 87, 95) for b in range(0, 256, 1))  # > RU_MIN_NETS


def _node(c, **kw):
    n = c.get("/api/node").json()
    n.update(public_host="203.0.113.10", **kw)
    assert c.put("/api/node", json=n).status_code == 200


def _pre(nft: str) -> list[str]:
    body = nft.split("chain pre {", 1)[1].split("\n\t}", 1)[0]
    return [x.strip() for x in body.splitlines() if x.strip().startswith(("ip daddr", "goto"))]


def _setup(c, monkeypatch):
    async def fetch(url):
        if url in lists.RU_SOURCES:
            return RU
        return "youtube.com\n87.240.132.0/24\n0.0.0.0/1\n"

    monkeypatch.setattr(lists, "fetch", fetch)
    _node(c, ru_direct=False)
    e = c.post("/api/exits", json={"name": "es", "transport": "amneziawg"}).json()
    tok = json.loads(base64.urlsafe_b64decode(e["join_command"].split("--join ")[1]))
    assert c.post("/api/join", json={"token": tok["t"], "host": "198.51.100.1"}).status_code == 200
    c.post("/api/rules", json={"name": "big", "kind": "list", "list_url": "https://x/l.txt", "target": f"exit:{e['id']}"})
    c.post("/api/rules", json={"name": "bad", "kind": "cidr", "value": "5.1.0.0/16", "target": "block"})
    return e


def test_ru_direct_order_and_dnsmasq(app_client, monkeypatch):
    c = app_client
    e = _setup(c, monkeypatch)
    _node(c, ru_direct=True)  # turning it on downloads the ranges
    pv = c.get("/api/preview").json()
    pre = _pre(pv["nft"])
    tag = f"ex{e['id']}"
    assert pre.index(f"ip daddr @d_{tag} goto to_{tag}") < pre.index("ip daddr @d_ru return")
    assert pre.index("ip daddr @n_blk drop") < pre.index("ip daddr @n_ru return")
    assert pre.index("ip daddr @n_ru return") < pre.index(f"ip daddr @n_{tag} goto to_{tag}")
    assert "set n_ru" in pv["nft"] and "77.1.0.0/16" in pv["nft"]
    assert "nftset=/ru/su/xn--p1ai/" in pv["dnsmasq"] and "#d_ru" in pv["dnsmasq"]


def test_ru_direct_before_default_exit_and_off(app_client, monkeypatch):
    c = app_client
    e = _setup(c, monkeypatch)
    _node(c, ru_direct=True)
    c.patch(f"/api/exits/{e['id']}", json={"default_route": True})
    pre = _pre(c.get("/api/preview").json()["nft"])
    assert pre[-1] == f"goto to_ex{e['id']}" and "ip daddr @n_ru return" in pre

    _node(c, ru_direct=False)
    pv = c.get("/api/preview").json()
    assert "n_ru" not in pv["nft"] and "d_ru" not in pv["dnsmasq"]


def test_ru_download_failure_keeps_old(app_client, monkeypatch):
    c = app_client
    _setup(c, monkeypatch)
    _node(c, ru_direct=True)

    async def broken(url):
        raise RuntimeError("HTTP 503")

    monkeypatch.setattr(lists, "fetch", broken)
    import asyncio

    from cascade.db import session_scope

    with session_scope() as s:
        assert asyncio.run(lists.refresh_ru(s, force=True)) is False
        assert len(lists.ru_nets(s)) == 1024
    assert any("Российские адреса не скачаны" in ev["text"] for ev in c.get("/api/events").json())
