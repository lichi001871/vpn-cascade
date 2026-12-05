import json

from cascade import render


def test_parse_entries():
    doms, nets = render.parse_entries(
        "# comment\nyoutube.com\n*.googlevideo.com\ndomain:discord.gg\nfull:a.b.c\nregexp:.*\n"
        "1.2.3.0/24\n2001:db8::/32\nnot a domain\n.ytimg.com\n")
    assert doms == ["youtube.com", "googlevideo.com", "discord.gg", "a.b.c", "ytimg.com"]
    assert nets == ["1.2.3.0/24"]


def test_full_flow(app_client, tmp_path):
    c = app_client
    node = c.get("/api/node").json()
    node["public_host"] = "203.0.113.5"
    r = c.put("/api/node", json=node)
    assert r.status_code == 200, r.text

    # client + configs
    r = c.post("/api/clients", json={"name": "phone"})
    assert r.status_code == 200, r.text
    cid = r.json()["client"]["id"]
    cfg = c.get(f"/api/clients/{cid}/config").json()
    assert cfg["vpn_link"].startswith("vpn://")
    assert c.get(f"/api/clients/{cid}/qr.png").headers["content-type"] == "image/png"

    # exit: create, join from the exit node
    r = c.post("/api/exits", json={"name": "NL", "transport": "vless_reality"})
    assert r.status_code == 200, r.text
    ex = r.json()
    assert "exit --join" in ex["join_command"]
    import base64

    tok = json.loads(base64.urlsafe_b64decode(ex["join_command"].split("--join ")[1]))
    r = c.post("/api/join", json={"token": tok["t"], "host": "198.51.100.7"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["singbox"]["inbounds"][0]["type"] == "vless"
    assert c.post("/api/join", json={"token": tok["t"]}).status_code == 403  # one-time
    assert c.post("/api/exit/heartbeat", json={"id": j["id"], "secret": j["agent_secret"]}).status_code == 200

    # hysteria2 exit
    r = c.post("/api/exits", json={"name": "FI", "transport": "hysteria2"})
    tok2 = json.loads(base64.urlsafe_b64decode(r.json()["join_command"].split("--join ")[1]))
    assert c.post("/api/join", json={"token": tok2["t"], "host": "198.51.100.8"}).status_code == 200

    # rules
    assert c.post("/api/rules", json={"name": "YouTube", "kind": "domain", "value": "youtube.com\ngooglevideo.com",
                                      "target": f"exit:{j['id']}", "priority": 10}).status_code == 200
    assert c.post("/api/rules", json={"name": "TG", "kind": "cidr", "value": "149.154.160.0/20\n91.108.4.0/22",
                                      "target": "exit:2", "priority": 20}).status_code == 200
    assert c.post("/api/rules", json={"name": "ads", "kind": "domain", "value": "ads.example.com",
                                      "target": "block", "priority": 5}).status_code == 200
    assert c.post("/api/rules", json={"name": "bad", "target": "exit:999"}).status_code == 400
    # same domain in a lower-priority rule must not override
    assert c.post("/api/rules", json={"name": "yt-direct", "kind": "domain", "value": "youtube.com",
                                      "target": "direct", "priority": 50}).status_code == 200

    pv = c.get("/api/preview").json()
    assert pv["_warnings"] == ""
    nft, dns, sb = pv["nft"], pv["dnsmasq"], json.loads(pv["singbox"])
    assert "tproxy ip to 127.0.0.1:12001" in nft and "tproxy ip to 127.0.0.1:12002" in nft
    assert "149.154.160.0/20" in nft
    assert 'ip saddr 10.66.0.0/24 oifname "eth0" masquerade' in nft
    assert "nftset=/googlevideo.com/youtube.com/4#inet#cascade#d_ex1" in dns
    assert "youtube.com" not in [ln for ln in dns.splitlines() if "d_dir" in ln][0] if "d_dir" in dns else True
    assert "address=/ads.example.com/#" in dns
    tags = {o["tag"] for o in sb["outbounds"]}
    assert tags == {"direct", "ex1", "ex2"}
    assert {"inbound": ["in-ex1"], "outbound": "ex1"} in sb["route"]["rules"]
    assert (tmp_path / "render" / "awg0.conf").exists()

    # cannot delete exit in use
    assert c.delete(f"/api/exits/{j['id']}").status_code == 400

    # backup / restore roundtrip
    b = c.get("/api/backup").json()
    assert c.post("/api/restore", json=b).status_code == 200
    assert len(c.get("/api/clients").json()) == 1

    # disabling client removes the peer
    c.patch(f"/api/clients/{cid}", json={"enabled": False})
    assert "[Peer]" not in c.get("/api/preview").json()["awg"]


def test_auth_required(app_client):
    app_client.cookies.clear()
    assert app_client.get("/api/clients").status_code == 401
    assert app_client.get("/api/health").status_code == 200
