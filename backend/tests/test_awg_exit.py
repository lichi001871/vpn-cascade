import base64
import json

from cascade import awg, exits


def _join(c, name, host):
    r = c.post("/api/exits", json={"name": name, "transport": "amneziawg"})
    assert r.status_code == 200, r.text
    ex = r.json()
    assert 20000 <= ex["port"] <= 60000
    tok = json.loads(base64.urlsafe_b64decode(ex["join_command"].split("--join ")[1]))
    assert tok["x"] == "amneziawg"  # install.sh installs the AWG module before the one-time join
    r = c.post("/api/join", json={"token": tok["t"], "host": host})
    assert r.status_code == 200, r.text
    return ex, r.json()


def _node(c):
    node = c.get("/api/node").json()
    node["public_host"] = "203.0.113.10"
    assert c.put("/api/node", json=node).status_code == 200


def _conf(text):
    out = {}
    for line in text.splitlines():
        if " = " in line:
            k, v = line.split(" = ", 1)
            out.setdefault(k, v)
    return out


def test_link_addressing():
    net, exit_ip, entry_ip = exits.link_addrs(1)
    assert (str(net), exit_ip, entry_ip) == ("10.67.0.4/30", "10.67.0.5", "10.67.0.6")
    assert exits.link_addrs(70)[0] != exits.link_addrs(71)[0]
    assert exits.mark(3) == "0x1003" and exits.table(3) == 1003 and exits.iface(3) == "cx3"


def test_awg_exit_flow(app_client):
    c = app_client
    _node(c)
    ex, joined = _join(c, "DE-awg", "198.51.100.20")
    eid = ex["id"]
    assert "singbox" not in joined

    # exit side: awg-quick config with the link address, its listen port and the entry as the only peer
    xc = _conf(joined["awg_conf"])
    _, exit_ip, entry_ip = exits.link_addrs(eid)
    assert xc["Address"] == f"{exit_ip}/30"
    assert xc["ListenPort"] == str(ex["port"])
    assert xc["AllowedIPs"] == f"{entry_ip}/32"
    assert xc["MTU"] == str(exits.LINK_MTU)
    assert "I1" not in xc and "Endpoint" not in xc
    assert joined["link_net"] == str(exits.link_addrs(eid)[0])
    assert "nat.nft" in xc["PostUp"]

    # rule through the AWG exit
    r = c.post("/api/rules", json={"name": "yt", "kind": "domain", "value": "youtube.com\n8.8.4.0/24",
                                   "target": f"exit:{eid}"})
    assert r.status_code == 200, r.text
    pv = c.get("/api/preview").json()

    # entry side: link description for cascade-links; keys and params match the exit side
    links = json.loads(pv["links"])
    assert len(links) == 1
    lk = links[0]
    assert lk["iface"] == f"cx{eid}" and lk["mark"] == exits.mark(eid) and lk["table"] == exits.table(eid)
    assert lk["address"] == f"{entry_ip}/30" and lk["src"] == entry_ip
    ec = _conf(lk["conf"])
    assert ec["Endpoint"] == f"198.51.100.20:{ex['port']}"
    assert ec["AllowedIPs"] == "0.0.0.0/0"
    assert awg.public_key(xc["PrivateKey"]) == ec["PublicKey"]
    assert awg.public_key(ec["PrivateKey"]) == xc["PublicKey"]
    assert ec["PresharedKey"] == xc["PresharedKey"]
    for k in awg.SHARED_KEYS:
        assert ec[k] == xc[k], k
    assert "I1" in ec  # the entry initiates, so it sends the I1 packet
    assert "Address" not in ec and "DNS" not in ec  # `awg setconf` format

    # nftables: TCP to the entry's sing-box (exit_tcp_proxy, on by default), the rest marked into the exit
    # table, no QUIC drop for this exit; NAT into cx*
    nft = pv["nft"]
    assert (f"chain to_ex{eid} {{\n\t\tmeta l4proto tcp tproxy ip to 127.0.0.1:{exits.tproxy_port(eid)} "
            f"meta mark set 0x1 accept\n\t\tmeta mark set {exits.mark(eid)} accept") in nft
    assert "8.8.4.0/24" in nft
    assert 'oifname "cx*" masquerade' in nft
    assert f"#d_ex{eid}" in pv["dnsmasq"]

    # sing-box only re-opens its TCP (exit_tcp_proxy): a direct outbound with the exit's fwmark, no check proxy
    sb = json.loads(pv["singbox"])
    assert next(o for o in sb["outbounds"] if o["tag"] == f"ex{eid}")["type"] == "direct"
    assert any(i["tag"] == f"in-ex{eid}" for i in sb["inbounds"])
    assert all(i["tag"] != f"chk-ex{eid}" for i in sb["inbounds"])

    # disabled exit: link removed, rule falls back to direct
    assert c.patch(f"/api/exits/{eid}", json={"enabled": False}).status_code == 200
    pv = c.get("/api/preview").json()
    assert json.loads(pv["links"]) == []
    assert f"to_ex{eid}" not in pv["nft"]


def test_awg_and_singbox_exits_together(app_client):
    c = app_client
    _node(c)
    a, _ = _join(c, "awg", "198.51.100.30")
    r = c.post("/api/exits", json={"name": "vless", "transport": "vless_reality"})
    tok = json.loads(base64.urlsafe_b64decode(r.json()["join_command"].split("--join ")[1]))
    j = c.post("/api/join", json={"token": tok["t"], "host": "198.51.100.31"}).json()
    assert "singbox" in j and "awg_conf" not in j
    v = r.json()["id"]
    c.post("/api/rules", json={"name": "a", "kind": "domain", "value": "a.example", "target": f"exit:{a['id']}"})
    c.post("/api/rules", json={"name": "v", "kind": "domain", "value": "v.example", "target": f"exit:{v}"})
    pv = c.get("/api/preview").json()
    assert f"meta mark set {exits.mark(a['id'])}" in pv["nft"]
    assert f"tproxy ip to 127.0.0.1:{exits.tproxy_port(v)}" in pv["nft"]
    assert [lk["id"] for lk in json.loads(pv["links"])] == [a["id"]]
    assert any(o["tag"] == f"ex{v}" for o in json.loads(pv["singbox"])["outbounds"])
