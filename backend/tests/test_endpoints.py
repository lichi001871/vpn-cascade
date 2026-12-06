"""Exits given by a name: the panel follows a changed address (home router with a dynamic IP)."""
import asyncio

from cascade import endpoints
from cascade.db import session_scope
from tests.test_awg_import import WG_CONF  # Endpoint = vpn.example.org:51820


def _setup(c):
    n = c.get("/api/node").json()
    n["public_host"] = "203.0.113.10"
    c.put("/api/node", json=n)
    return c.post("/api/exits", json={"name": "router", "transport": "amneziawg_import", "link": WG_CONF}).json()


def _fake(monkeypatch, ips, cur_ip):
    calls = []

    async def resolve(host):
        assert host == "vpn.example.org"
        return ips

    async def run(*args):
        calls.append(args)
        if args[:2] == ("awg", "show"):
            return 0, f"SERVERPUB=\t{cur_ip}:51820\n"
        return 0, ""

    monkeypatch.setattr(endpoints, "resolve", resolve)
    monkeypatch.setattr(endpoints, "run", run)
    import dataclasses

    monkeypatch.setattr(endpoints, "settings", dataclasses.replace(endpoints.settings, dry_run=False))
    return calls


def test_follows_new_address(app_client, monkeypatch):
    e = _setup(app_client)
    calls = _fake(monkeypatch, ["198.51.100.99"], "198.51.100.1")
    with session_scope() as s:
        assert asyncio.run(endpoints.refresh(s)) == ["router"]
    assert ("awg", "set", f"cx{e['id']}", "peer", "SERVERPUB=", "endpoint", "198.51.100.99:51820") in calls
    ev = " ".join(x["text"] for x in app_client.get("/api/events").json())
    assert "198.51.100.1 → 198.51.100.99" in ev


def test_same_address_untouched(app_client, monkeypatch):
    _setup(app_client)
    calls = _fake(monkeypatch, ["198.51.100.1", "198.51.100.2"], "198.51.100.1")
    with session_scope() as s:
        assert asyncio.run(endpoints.refresh(s)) == []
    assert not any(a[:2] == ("awg", "set") for a in calls)


def test_ip_hosts_are_skipped():
    assert not endpoints.is_name("83.147.243.100") and endpoints.is_name("myrouter.keenetic.pro")
