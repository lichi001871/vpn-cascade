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
