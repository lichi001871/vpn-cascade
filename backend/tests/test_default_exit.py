import base64
import json

from cascade import exits


def _node(c):
    node = c.get("/api/node").json()
    node["public_host"] = "203.0.113.10"
    assert c.put("/api/node", json=node).status_code == 200


def _exit(c, name, transport, host):
    r = c.post("/api/exits", json={"name": name, "transport": transport})
    ex = r.json()
    tok = json.loads(base64.urlsafe_b64decode(ex["join_command"].split("--join ")[1]))
    assert c.post("/api/join", json={"token": tok["t"], "host": host}).status_code == 200
    return ex["id"]


def _pre(nft: str) -> list[str]:
    body = nft.split("chain pre {", 1)[1].split(chr(10) + chr(9) + "}", 1)[0]
    return [ln.strip() for ln in body.splitlines() if ln.strip()]


def test_default_exit_and_always_nets(app_client):
    c = app_client
    _node(c)
    a = _exit(c, "awg", "amneziawg", "198.51.100.40")
    v = _exit(c, "vless", "vless_reality", "198.51.100.41")
    c.post("/api/rules", json={"name": "ru", "kind": "domain", "value": "yandex.ru\n77.88.0.0/18", "target": "direct"})

    # nothing set: no catch-all, no pinned sets
    pre = _pre(c.get("/api/preview").json()["nft"])
    assert not any(ln.startswith("goto") for ln in pre)
    assert not any("@a_" in ln for ln in pre)

    # all traffic via the AWG exit + pinned subnets on the VLESS exit
    r = c.patch(f"/api/exits/{a}", json={"default_route": True})
    assert r.status_code == 200 and r.json()["exit"]["default_route"] is True
    r = c.patch(f"/api/exits/{v}", json={"always_nets": "91.108.4.0/22\n149.154.160.1  # tg\n\n91.108.4.0/22"})
    assert r.status_code == 200, r.text
    assert r.json()["exit"]["always_nets"] == "91.108.4.0/22\n149.154.160.1/32"

    pv = c.get("/api/preview").json()
    pre = _pre(pv["nft"])
    i_always = pre.index(f"ip daddr @a_ex{v} goto to_ex{v}")
    i_direct = pre.index("ip daddr @n_dir return")
    assert i_always < i_direct  # pinned subnets win over rules
    assert pre[-1] == f"goto to_ex{a}"  # the rest goes to the default exit
    assert "elements = { 91.108.4.0/22, 149.154.160.1 }" in pv["nft"] or "149.154.160.1" in pv["nft"]
    assert f"\t\tmeta mark set {exits.mark(a)} accept\n\t}}" in pv["nft"].split(f"chain to_ex{a} {{")[1]
    # sing-box gets a TPROXY inbound for the VLESS exit even though no rule points at it
    sb = json.loads(pv["singbox"])
    assert any(i["tag"] == f"in-ex{v}" for i in sb["inbounds"])

    # only one default exit: moving it clears the previous one
    c.patch(f"/api/exits/{v}", json={"default_route": True})
    lst = {e["id"]: e for e in c.get("/api/exits").json()}
    assert lst[v]["default_route"] and not lst[a]["default_route"]
    assert _pre(c.get("/api/preview").json()["nft"])[-1] == f"goto to_ex{v}"


def test_default_exit_down_fallback(app_client):
    c = app_client
    _node(c)
    a = _exit(c, "awg", "amneziawg", "198.51.100.50")
    c.patch(f"/api/exits/{a}", json={"default_route": True})

    from cascade import db
    from cascade.models import ExitNode

    with db.session_scope() as s:
        s.get(ExitNode, a).status = "down"
    ov = c.get("/api/overview").json()
    assert any("временно идёт напрямую" in w for w in ov["warnings"])
    assert not any(ln.startswith("goto") for ln in _pre(c.get("/api/preview").json()["nft"]))

    # no fallback: traffic stays pinned to the exit even while it is down
    c.patch(f"/api/exits/{a}", json={"default_fallback": False})
    assert _pre(c.get("/api/preview").json()["nft"])[-1] == f"goto to_ex{a}"


def test_validation_and_delete(app_client):
    c = app_client
    _node(c)
    a = _exit(c, "awg", "amneziawg", "198.51.100.60")
    assert c.patch(f"/api/exits/{a}", json={"always_nets": "10.0.0.0/8\nnot-a-net"}).status_code == 400
    assert c.patch(f"/api/exits/{a}", json={"always_nets": "0.0.0.0/0"}).status_code == 400
    assert c.patch(f"/api/exits/{a}", json={"always_nets": "2001:db8::/32"}).status_code == 400
    c.patch(f"/api/exits/{a}", json={"default_route": True})
    assert c.delete(f"/api/exits/{a}").status_code == 200
    assert c.get("/api/node").json()["default_exit"] is None
    assert not any(ln.startswith("goto") for ln in _pre(c.get("/api/preview").json()["nft"]))


def test_disabled_default_exit_goes_direct(app_client):
    c = app_client
    _node(c)
    a = _exit(c, "awg", "amneziawg", "198.51.100.70")
    c.patch(f"/api/exits/{a}", json={"default_route": True, "always_nets": "8.8.8.8"})
    c.patch(f"/api/exits/{a}", json={"enabled": False})
    pv = c.get("/api/preview").json()
    assert not any(ln.startswith("goto") or "@a_" in ln for ln in _pre(pv["nft"]))
    assert json.loads(pv["links"]) == []
