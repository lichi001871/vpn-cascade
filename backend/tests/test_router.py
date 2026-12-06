"""Router exit: the router (Keenetic / Netcraze…) dials in to the entry with a config the panel generates."""
import json

from cascade import exits


def _node(c):
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)


def _conf_dict(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k.strip(), v.strip())
    return out


def test_router_exit(app_client):
    c = app_client
    _node(c)
    r = c.post("/api/exits", json={"name": "Дом Netcraze", "transport": "router"})
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["router"] and e["obfuscation"] and e["join_command"] is None and e["host"] == exits.ROUTER_HOST
    assert 20000 <= e["port"] <= 60000 and e["port"] != 51820

    # the file for the router: client of the entry, only the entry's link address allowed
    r = c.get(f"/api/exits/{e['id']}/router.conf")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    conf = r.text
    d = _conf_dict(conf)
    net, router_ip, entry_ip = exits.link_addrs(e["id"])
    assert d["Address"] == f"{router_ip}/30" and d["AllowedIPs"] == f"{entry_ip}/32"
    assert d["Endpoint"] == f"203.0.113.10:{e['port']}" and d["PersistentKeepalive"] == "25"
    for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"):
        assert k in d, k
    for k in ("S3", "S4", "I1", "HeaderProtectionKey"):  # not supported by router firmwares
        assert k not in d, k
    assert len({d["H1"], d["H2"], d["H3"], d["H4"]}) == 4

    # entry side: listens on the port, the router's key as the peer, same obfuscation
    link = next(x for x in json.loads(c.get("/api/preview").json()["links"]) if x["id"] == e["id"])
    ld = _conf_dict(link["conf"])
    assert ld["ListenPort"] == str(e["port"]) and link["listen_port"] == e["port"]
    assert "Endpoint" not in ld and ld["S1"] == d["S1"] and ld["H3"] == d["H3"]
    assert link["address"] == f"{entry_ip}/30" and link["src"] == entry_ip

    # works with rules like any AmneziaWG exit; nothing to install
    c.post("/api/rules", json={"name": "r", "kind": "cidr", "value": "10.200.0.0/16", "target": f"exit:{e['id']}"})
    assert f"meta mark set {exits.mark(e['id'])}" in c.get("/api/preview").json()["nft"]
    assert c.post(f"/api/exits/{e['id']}/rejoin").status_code == 400
    assert c.post(f"/api/exits/{e['id']}/install", json={"host": "1.2.3.4", "password": "x"}).status_code == 400

    # obfuscation off -> plain WireGuard on both ends
    r = c.patch(f"/api/exits/{e['id']}", json={"obfuscation": False})
    assert r.json()["exit"]["obfuscation"] is False
    d2 = _conf_dict(c.get(f"/api/exits/{e['id']}/router.conf").text)
    assert "Jc" not in d2 and d2["PrivateKey"] == d["PrivateKey"]
    link = next(x for x in json.loads(c.get("/api/preview").json()["links"]) if x["id"] == e["id"])
    assert "Jc" not in _conf_dict(link["conf"])


def test_plain_wireguard_router_and_ports_unique(app_client):
    c = app_client
    _node(c)
    a = c.post("/api/exits", json={"name": "a", "transport": "router", "obfuscation": False}).json()
    b = c.post("/api/exits", json={"name": "b", "transport": "router"}).json()
    assert a["obfuscation"] is False and a["port"] != b["port"]
    assert "Jc" not in _conf_dict(c.get(f"/api/exits/{a['id']}/router.conf").text)
    assert c.get("/api/exits/999/router.conf").status_code == 404


def test_router_connected_through_a_client_tunnel(app_client, monkeypatch):
    """The router is itself a client of this entry: its exit link arrives from inside awg0."""
    import asyncio
    import dataclasses

    from cascade import endpoints, monitor
    from cascade.db import session_scope
    from cascade.models import ExitNode

    c = app_client
    _node(c)
    cl = c.post("/api/clients", json={"name": "home wifi"}).json()["client"]
    e = c.post("/api/exits", json={"name": "rout", "transport": "router"}).json()
    peer = {"ip": cl["ip"]}

    async def current(iface):
        return "PUB=", peer["ip"]

    async def probe(*a, **k):
        return "ok", "HTTP 204"

    async def no_loopback(s, e):
        return None

    monkeypatch.setattr(endpoints, "current", current)
    monkeypatch.setattr(endpoints, "router_loopback", no_loopback)
    monkeypatch.setattr(monitor, "probe", probe)
    monkeypatch.setattr(monitor, "settings", dataclasses.replace(monitor.settings, dry_run=False))
    with session_scope() as s:
        r = asyncio.run(monitor.check_exit(s, s.get(ExitNode, e["id"])))
    assert r["status"] == "down" and "клиента «home wifi»" in r["detail"]
    ex = next(x for x in c.get("/api/exits").json() if x["id"] == e["id"])
    assert ex["router_loop"] == "home wifi"
    assert "клиента «home wifi»" in " ".join(x["text"] for x in c.get("/api/events").json())

    peer["ip"] = "37.188.9.57"  # fixed on the router: comes from the provider's address
    with session_scope() as s:
        r = asyncio.run(monitor.check_exit(s, s.get(ExitNode, e["id"])))
    assert r["status"] == "ok"
    assert next(x for x in c.get("/api/exits").json() if x["id"] == e["id"])["router_loop"] is None


def test_router_traffic_coming_back(app_client, monkeypatch):
    """The link goes over the provider, but the router's own internet (and so the exit's traffic) goes
    through its VPN connection to this entry: it comes out from the entry or another exit."""
    import asyncio
    import dataclasses

    from cascade import endpoints, monitor
    from cascade.db import session_scope
    from cascade.models import Client, ExitNode

    c = app_client
    _node(c)
    c.post("/api/clients", json={"name": "home wifi"})
    e = c.post("/api/exits", json={"name": "rout", "transport": "router"}).json()
    out = {"ip": "203.0.113.10"}  # the entry's own address

    async def run(*args):
        if args[:3] == ("awg", "show", "awg0"):
            with session_scope() as s:
                pub = s.query(Client).first().public_key
            return 0, f"{pub}\t37.188.9.57:42936\n"
        if args[:2] == ("awg", "show"):
            return 0, "PUB=\t37.188.9.57:41526\n"
        return 0, ""

    async def outward_ip(local):
        return out["ip"]

    async def probe(*a, **k):
        return "ok", "HTTP 204"

    monkeypatch.setattr(endpoints, "run", run)
    monkeypatch.setattr(endpoints, "outward_ip", outward_ip)
    monkeypatch.setattr(monitor, "probe", probe)
    monkeypatch.setattr(monitor, "settings", dataclasses.replace(monitor.settings, dry_run=False))
    with session_scope() as s:
        r = asyncio.run(monitor.check_exit(s, s.get(ExitNode, e["id"])))
    assert r["status"] == "down" and "с адреса 203.0.113.10" in r["detail"] and "клиента «home wifi»" in r["detail"]
    assert next(x for x in c.get("/api/exits").json() if x["id"] == e["id"])["router_loop"] == "home wifi"

    out["ip"] = "37.188.9.57"  # fixed: comes out from the router's provider
    with session_scope() as s:
        r = asyncio.run(monitor.check_exit(s, s.get(ExitNode, e["id"])))
    assert r["status"] == "ok"
    assert next(x for x in c.get("/api/exits").json() if x["id"] == e["id"])["router_loop"] is None
