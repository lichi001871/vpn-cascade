"""Ready AmneziaWG / WireGuard server as an exit, connected by a vpn:// key or a client config."""
import json

import pytest

from cascade import awg, awgimport, exits

AWG_CONF = """[Interface]
Address = 10.8.1.7/32, fd00::7/128
DNS = $PRIMARY_DNS, $SECONDARY_DNS
PrivateKey = cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA=
Jc = 4
Jmin = 10
Jmax = 50
S1 = 117
S2 = 38
H1 = 1234567
H2 = 2345678
H3 = 3456789
H4 = 4567890
I1 = <b 0xc2000000>
MTU = 1376

[Peer]
PublicKey = c2VydmVycHVibGlja2V5c2VydmVycHVibGlja2V5MDA=
PresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrMDA=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.20:41111
PersistentKeepalive = 25

[Peer]
PublicKey = c2Vjb25kcGVlcnNlY29uZHBlZXJzZWNvbmRwZWVyMDA=
"""

WG_CONF = """[Interface]
PrivateKey = d2dwcml2YXRla2V5d2dwcml2YXRla2V5d2dwcml2MDA=
Address = 10.7.0.2/24
[Peer]
PublicKey = d2dzZXJ2ZXJrZXl3Z3NlcnZlcmtleXdnc2VydmVyMDA=
Endpoint = vpn.example.org:51820
AllowedIPs = 0.0.0.0/0
"""


def test_parse_awg_conf():
    r = awgimport.parse(AWG_CONF)
    assert r["address"] == "10.8.1.7" and r["host"] == "198.51.100.20" and r["port"] == 41111
    assert r["summary"] == "AmneziaWG, клиент 10.8.1.7"
    c = r["conf"]
    for bad in ("Address", "DNS", "MTU", "c2Vjb25k", "::/0"):
        assert bad not in c, bad
    for good in ("Jc = 4", "H4 = 4567890", "I1 = <b 0xc2000000>", "PresharedKey = cHNr",
                 "AllowedIPs = 0.0.0.0/0", "Endpoint = 198.51.100.20:41111", "PersistentKeepalive = 25"):
        assert good in c, good


def test_parse_plain_wireguard():
    r = awgimport.parse(WG_CONF)
    assert r["summary"].startswith("WireGuard") and r["host"] == "vpn.example.org" and r["address"] == "10.7.0.2"


def test_parse_amnezia_vpn_key():
    # a key in the format AmneziaVPN shares (built by our own encoder, which mirrors amnezia-client)
    kp = awg.KeyPair.new()
    ss = awg.ServerSide(private_key=kp.private, public_key=kp.public, address="10.9.9.1", cidr=24, port=40000,
                        host="198.51.100.30", dns="1.1.1.1", params=awg.gen_params())
    ck = awg.KeyPair.new()
    peer = awg.Peer(name="entry", ip="10.9.9.5", private_key=ck.private, public_key=ck.public, psk=awg.gen_psk())
    r = awgimport.parse(awg.vpn_link(ss, peer, "Мой сервер"))
    assert r["name"] == "Мой сервер" and r["address"] == "10.9.9.5" and r["host"] == "198.51.100.30"
    assert "S1 = " in r["conf"] and r["port"] == 40000 and f"PublicKey = {kp.public}" in r["conf"]


@pytest.mark.parametrize("text,err", [
    ("hello", "нужен ключ"),
    ("[Interface]\nAddress = 10.1.1.2/32\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:5", "PrivateKey"),
    ("[Interface]\nPrivateKey = k\nAddress = 10.1.1.2/32\n[Peer]\nPublicKey = x", "Endpoint"),
    ("[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:5", "IPv4"),
    ("vpn://AAAA", "vpn://"),
])
def test_bad_input(text, err):
    with pytest.raises(awgimport.ImportError_, match=err):
        awgimport.parse(text)


def _node(c):
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)


def test_api_import_exit(app_client):
    c = app_client
    _node(c)
    r = c.post("/api/exits", json={"name": "home", "transport": "amneziawg_import", "link": AWG_CONF})
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["external"] and e["host"] == "198.51.100.20" and e["port"] == 41111 and e["join_command"] is None
    assert e["summary"] == "AmneziaWG, клиент 10.8.1.7"

    pv = c.get("/api/preview").json()
    links = json.loads(pv["links"])
    lk = next(x for x in links if x["id"] == e["id"])
    assert lk["address"] == "10.8.1.7/32" and lk["src"] == "10.8.1.7" and lk["iface"] == f"cx{e['id']}"
    assert "Jc = 4" in lk["conf"]

    c.post("/api/rules", json={"name": "r", "kind": "cidr", "value": "10.200.0.0/16", "target": f"exit:{e['id']}"})
    nft = c.get("/api/preview").json()["nft"]
    assert f"meta mark set {exits.mark(e['id'])}" in nft and 'oifname "cx*" masquerade' in nft

    # the same key twice, or a client address inside the entry's own subnet, is refused
    r = c.post("/api/exits", json={"name": "dup", "transport": "amneziawg_import", "link": AWG_CONF})
    assert r.status_code == 400 and "уже подключён" in r.json()["detail"]
    clash = AWG_CONF.replace("10.8.1.7/32", "10.66.0.200/32")
    r = c.post("/api/exits", json={"name": "clash", "transport": "amneziawg_import", "link": clash})
    assert r.status_code == 400 and "подсетью входного узла" in r.json()["detail"]

    # new key on the same exit keeps its options; nothing to install
    c.patch(f"/api/exits/{e['id']}", json={"ru_fallback": True})
    r = c.patch(f"/api/exits/{e['id']}", json={"link": WG_CONF})
    out = r.json()["exit"]
    assert out["host"] == "vpn.example.org" and out["ru_fallback"] and out["summary"].startswith("WireGuard")
    assert c.post(f"/api/exits/{e['id']}/rejoin").status_code == 400

    from cascade.db import session_scope
    from cascade.models import ExitNode

    with session_scope() as s:
        assert exits.entry_src(s.get(ExitNode, e["id"])) == "10.7.0.2"
