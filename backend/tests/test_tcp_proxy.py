"""TCP through kernel exits is re-opened by the entry: sites see a server's TCP stack, not the device's."""
import json

from cascade import exits


def _setup(c):
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)
    e = c.post("/api/exits", json={"name": "rout", "transport": "router"}).json()
    c.post("/api/rules", json={"name": "r", "kind": "cidr", "value": "10.200.0.0/16", "target": f"exit:{e['id']}"})
    return e["id"]


def test_on_by_default(app_client):
    c = app_client
    eid = _setup(c)
    assert c.get("/api/node").json()["exit_tcp_proxy"] is True
    pv = c.get("/api/preview").json()
    nft = pv["nft"]
    chain = nft.split(f"chain to_ex{eid} {{")[1].split("}")[0]
    tcp = f"meta l4proto tcp tproxy ip to 127.0.0.1:{exits.tproxy_port(eid)}"
    assert tcp in chain and chain.index(tcp) < chain.index(f"meta mark set {exits.mark(eid)}")
    assert 'oifname "cx*" ip ttl set 65' in nft
    sb = json.loads(pv["singbox"])
    inb = next(i for i in sb["inbounds"] if i["tag"] == f"in-ex{eid}")
    assert inb["type"] == "tproxy" and inb["listen_port"] == exits.tproxy_port(eid)
    out = next(o for o in sb["outbounds"] if o["tag"] == f"ex{eid}")
    assert out == {"type": "direct", "tag": f"ex{eid}", "routing_mark": int(exits.mark(eid), 16)}
    assert {"inbound": [f"in-ex{eid}"], "outbound": f"ex{eid}"} in sb["route"]["rules"]
    assert not any(i["tag"].startswith("chk-") for i in sb["inbounds"])  # kernel exits are checked from the link


def test_off_keeps_pure_kernel_path(app_client):
    c = app_client
    eid = _setup(c)
    n = c.get("/api/node").json()
    n["exit_tcp_proxy"] = False
    c.put("/api/node", json=n)
    pv = c.get("/api/preview").json()
    assert "tproxy" not in pv["nft"].split(f"chain to_ex{eid} {{")[1].split("}")[0]
    assert "ttl set" not in pv["nft"]
    assert not any(o["tag"] == f"ex{eid}" for o in json.loads(pv["singbox"])["outbounds"])
