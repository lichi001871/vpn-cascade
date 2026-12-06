"""Ready Xray server as an exit, connected by its client link."""
import base64
import json

import pytest

from cascade import xraylink

UUID = "11111111-2222-3333-4444-555555555555"
REALITY = (f"vless://{UUID}@203.0.113.5:443?type=tcp&security=reality&pbk=PUBKEY123&sid=ab12&sni=www.google.com"
           "&fp=firefox&flow=xtls-rprx-vision&encryption=none#%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0")


def test_vless_reality():
    ob, name = xraylink.parse(REALITY)
    assert name == "Москва"
    assert ob == {"type": "vless", "server": "203.0.113.5", "server_port": 443, "uuid": UUID,
                  "packet_encoding": "xudp", "flow": "xtls-rprx-vision",
                  "tls": {"enabled": True, "server_name": "www.google.com",
                          "reality": {"enabled": True, "public_key": "PUBKEY123", "short_id": "ab12"},
                          "utls": {"enabled": True, "fingerprint": "firefox"}}}
    assert xraylink.summary(ob) == "VLESS · Reality · TCP"


def test_vless_ws_tls_and_grpc():
    ob, _ = xraylink.parse(f"vless://{UUID}@ex.org:8443?type=ws&security=tls&path=%2Fws%3Fed%3D2048&host=cdn.ex.org&sni=cdn.ex.org&alpn=h2,http/1.1")
    assert ob["transport"] == {"type": "ws", "path": "/ws?ed=2048", "headers": {"Host": "cdn.ex.org"}}
    assert ob["tls"]["alpn"] == ["h2", "http/1.1"] and "flow" not in ob
    ob, _ = xraylink.parse(f"vless://{UUID}@ex.org:443?type=grpc&serviceName=svc&security=tls")
    assert ob["transport"] == {"type": "grpc", "service_name": "svc"}
    assert xraylink.summary(ob) == "VLESS · TLS · gRPC"


def test_vmess():
    j = {"v": "2", "ps": "vm", "add": "198.51.100.2", "port": "10086", "id": UUID, "aid": "0", "scy": "auto",
         "net": "ws", "type": "none", "host": "h.example", "path": "/v", "tls": "tls", "sni": "h.example"}
    ob, name = xraylink.parse("vmess://" + base64.b64encode(json.dumps(j).encode()).decode())
    assert name == "vm" and ob["type"] == "vmess" and ob["server_port"] == 10086
    assert ob["transport"]["path"] == "/v" and ob["tls"]["server_name"] == "h.example"


def test_trojan_ss_hy2():
    ob, _ = xraylink.parse("trojan://pa%40ss@t.example:443?sni=t.example#t")
    assert ob["password"] == "pa@ss" and ob["tls"]["enabled"]
    ob, _ = xraylink.parse("ss://" + base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:pw").decode().rstrip("=") + "@1.2.3.4:8388#s")
    assert ob == {"type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388,
                  "method": "chacha20-ietf-poly1305", "password": "pw"}
    ob, _ = xraylink.parse("ss://" + base64.b64encode(b"aes-256-gcm:pw@5.6.7.8:443").decode())
    assert ob["server"] == "5.6.7.8" and ob["method"] == "aes-256-gcm"
    ob, _ = xraylink.parse("hy2://secret@9.9.9.9:8443?sni=a.b&insecure=1&obfs=salamander&obfs-password=o")
    assert ob["tls"]["insecure"] and ob["obfs"]["password"] == "o"


@pytest.mark.parametrize("link,err", [
    ("http://x", "нужна ссылка"),
    (f"vless://{UUID}@h:443?type=xhttp&security=reality&pbk=k", "XHTTP"),
    (f"vless://{UUID}@h:443?security=reality", "pbk"),
    (f"vless://{UUID}@h?security=tls", "порт"),
    ("vmess://notbase64!!", "vmess"),
])
def test_bad_links(link, err):
    with pytest.raises(xraylink.LinkError, match=err):
        xraylink.parse(link)


def test_api_xray_exit(app_client):
    c = app_client
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)

    assert c.post("/api/exits", json={"name": "x", "transport": "xray", "link": "vless://bad"}).status_code == 400
    r = c.post("/api/exits", json={"name": "msk", "transport": "xray", "link": REALITY})
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["host"] == "203.0.113.5" and e["port"] == 443 and e["external"] and e["join_command"] is None
    assert e["summary"] == "VLESS · Reality · TCP"

    sb = json.loads(c.get("/api/preview").json()["singbox"])
    ob = next(o for o in sb["outbounds"] if o["tag"] == f"ex{e['id']}")
    assert ob["uuid"] == UUID and ob["tls"]["reality"]["public_key"] == "PUBKEY123"
    assert any(i["tag"] == f"chk-ex{e['id']}" for i in sb["inbounds"])  # health check proxy

    assert c.post(f"/api/exits/{e['id']}/rejoin").status_code == 400
    assert c.post(f"/api/exits/{e['id']}/install", json={"host": "1.2.3.4", "password": "x"}).status_code == 400

    r = c.patch(f"/api/exits/{e['id']}", json={"link": "trojan://pw@198.51.100.3:8443?sni=x.y", "ru_fallback": True})
    assert r.status_code == 200 and r.json()["exit"]["host"] == "198.51.100.3"
    assert r.json()["exit"]["ru_fallback"] and r.json()["exit"]["summary"] == "TROJAN · TLS · TCP"
    # a rule through it goes via TPROXY like any sing-box exit
    c.post("/api/rules", json={"name": "r", "kind": "cidr", "value": "10.200.0.0/16", "target": f"exit:{e['id']}"})
    assert f"chain to_ex{e['id']}" in c.get("/api/preview").json()["nft"]


def test_check_proxy_ports_open_on_loopback(app_client):
    """Regression: the input rule guarding TPROXY ports also dropped the panel's own health checks over lo."""
    nft = app_client.get("/api/preview").json()["nft"]
    assert 'iifname != "lo" meta l4proto { tcp, udp } th dport 12000-12999' in nft


# ---- AmneziaVPN keys (vpn://) with an Xray server, and raw Xray client configs

def _amnezia_key(container, proto, last_config, compress=True, **extra):
    from cascade import awg as _awg

    data = {"containers": [{"container": container, proto: {"port": "443", "transport_proto": "tcp",
                                                            "last_config": last_config}}],
            "defaultContainer": container, "description": "Xray дома", "hostName": "203.0.113.9", **extra}
    raw = json.dumps(data, ensure_ascii=False).encode()
    if compress:
        raw = _awg._q_compress(raw)
    return "vpn://" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


# the client config AmneziaVPN keeps for its Xray container (VLESS + Reality, Vision)
AMNEZIA_XRAY = {
    "log": {"loglevel": "error"},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}],
    "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "$SERVER_IP_ADDRESS", "port": 443, "users": [
        {"id": UUID, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "fingerprint": "chrome", "serverName": "www.googletagmanager.com", "publicKey": "PUBKEY123",
            "shortId": "a1b2", "spiderX": ""}}}],
}


def test_amnezia_xray_key():
    for k in (_amnezia_key("amnezia-xray", "xray", json.dumps(AMNEZIA_XRAY)),
              _amnezia_key("amnezia-xray", "xray", json.dumps(AMNEZIA_XRAY), compress=False),
              _amnezia_key("amnezia-xray", "xray", json.dumps({"config": json.dumps(AMNEZIA_XRAY)}))):
        ob, name = xraylink.parse(k)
        assert name == "Xray дома"
        assert ob["server"] == "203.0.113.9" and ob["server_port"] == 443 and ob["uuid"] == UUID
        assert ob["flow"] == "xtls-rprx-vision"
        assert ob["tls"]["reality"] == {"enabled": True, "public_key": "PUBKEY123", "short_id": "a1b2"}
        assert ob["tls"]["server_name"] == "www.googletagmanager.com"
        assert xraylink.summary(ob) == "VLESS · Reality · TCP"


def test_xray_json_variants():
    ws = {"outbounds": [{"protocol": "freedom"}, {"protocol": "trojan", "settings": {"servers": [
        {"address": "t.example", "port": 8443, "password": "pw"}]}, "streamSettings": {
        "network": "ws", "security": "tls", "tlsSettings": {"serverName": "t.example", "alpn": ["http/1.1"]},
        "wsSettings": {"path": "/tr", "headers": {"Host": "cdn.t.example"}}}}]}
    ob, _ = xraylink.parse(json.dumps(ws))
    assert ob["type"] == "trojan" and ob["transport"] == {"type": "ws", "path": "/tr", "headers": {"Host": "cdn.t.example"}}
    ss = {"outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "1.2.3.4", "port": 8388, "method": "chacha20-ietf-poly1305", "password": "p"}]}}]}
    assert xraylink.parse(json.dumps(ss))[0]["method"] == "chacha20-ietf-poly1305"
    flat = {"outbounds": [{"protocol": "vless", "settings": {"address": "f.example", "port": 443, "id": UUID,
                                                             "encryption": "none"},
                           "streamSettings": {"network": "grpc", "security": "tls", "grpcSettings": {"serviceName": "g"}}}]}
    ob, _ = xraylink.parse(json.dumps(flat))
    assert ob["server"] == "f.example" and ob["transport"] == {"type": "grpc", "service_name": "g"}
    with pytest.raises(xraylink.LinkError, match="XHTTP"):
        xraylink.parse(json.dumps({"outbounds": [{**AMNEZIA_XRAY["outbounds"][0],
                                                   "streamSettings": {"network": "xhttp", "security": "reality",
                                                                      "realitySettings": {"publicKey": "k"}}}]}))


def test_key_picks_transport_itself(app_client):
    from cascade import awg as _awg

    c = app_client
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)
    xkey = _amnezia_key("amnezia-xray", "xray", json.dumps(AMNEZIA_XRAY))
    # pasted into the AmneziaWG form: still becomes an Xray exit
    r = c.post("/api/exits", json={"name": "x", "transport": "amneziawg_import", "link": xkey})
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["transport"] == "xray" and e["summary"] == "VLESS · Reality · TCP" and e["host"] == "203.0.113.9"
    # and an AmneziaWG key pasted into the Xray form becomes an AmneziaWG exit
    kp, ck = _awg.KeyPair.new(), _awg.KeyPair.new()
    ss = _awg.ServerSide(private_key=kp.private, public_key=kp.public, address="10.9.9.1", cidr=24, port=40000,
                         host="198.51.100.30", dns="1.1.1.1", params=_awg.gen_params())
    peer = _awg.Peer(name="e", ip="10.9.9.5", private_key=ck.private, public_key=ck.public, psk=_awg.gen_psk())
    r = c.post("/api/exits", json={"name": "a", "transport": "xray", "link": _awg.vpn_link(ss, peer, "a")})
    assert r.status_code == 200 and r.json()["transport"] == "amneziawg_import"
    # a full-access key (no client data) is explained
    r = c.post("/api/exits", json={"name": "f", "transport": "xray",
                                   "link": _amnezia_key("amnezia-xray", "xray", "")})
    assert r.status_code == 400 and "полного доступа" in r.json()["detail"]
