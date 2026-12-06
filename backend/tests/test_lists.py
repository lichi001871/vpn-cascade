from urllib.parse import parse_qs, urlparse

from cascade import lists

YT_DOMAINS = "googlevideo.com\nytimg.com\nyoutube.com\n"
YT_CIDR = "64.233.160.0/19\n142.250.0.0/15\n"
X_DOMAINS = "x.com\ntwimg.com\n"
X_CIDR = "104.244.42.0/24\n"


def _fake_fetch(monkeypatch, fail: set[str] | None = None, calls: list | None = None):
    async def fetch(url: str) -> str:
        if calls is not None:
            calls.append(url)
        q = parse_qs(urlparse(url).query)
        if fail and any(f in url for f in fail):
            raise RuntimeError("HTTP 503")
        if q.get("data") == ["group"]:
            return '{"youtube.com": "youtube", "x.com": "socials", "instagram.com": "socials"}'
        who = (q.get("group") or q.get("site"))[0]
        data = q["data"][0]
        return {("youtube", "domains"): YT_DOMAINS, ("youtube", "cidr4"): YT_CIDR,
                ("x.com", "domains"): X_DOMAINS, ("x.com", "cidr4"): X_CIDR}[(who, data)]

    monkeypatch.setattr(lists, "fetch", fetch)


def test_iplist_urls():
    urls = lists.iplist_urls(["youtube"], ["x.com"])
    assert len(urls) == 4
    q = [parse_qs(urlparse(u).query) for u in urls]
    assert all(u.startswith("https://iplist.opencck.org/?") for u in urls)
    assert q[0] == {"format": ["text"], "data": ["domains"], "group": ["youtube"], "wildcard": ["1"]}
    assert q[1] == {"format": ["text"], "data": ["cidr4"], "group": ["youtube"]}
    assert q[2]["site"] == ["x.com"] and q[3]["data"] == ["cidr4"]


def test_catalog_and_rule_from_iplist(app_client, monkeypatch):
    calls: list[str] = []
    _fake_fetch(monkeypatch, calls=calls)
    c = app_client
    cat = c.get("/api/lists/iplist").json()
    assert cat["groups"] == {"socials": ["instagram.com", "x.com"], "youtube": ["youtube.com"]}
    c.get("/api/lists/iplist")
    assert sum("data=group" in u for u in calls) == 1  # cached

    lu = c.post("/api/lists/iplist/urls", json={"groups": ["youtube"], "sites": ["x.com"]}).json()["list_url"]
    assert len(lu.split("\n")) == 4
    assert c.post("/api/lists/iplist/urls", json={}).status_code == 400

    r = c.post("/api/rules", json={"name": "yt+x", "kind": "list", "list_url": lu, "target": "direct"})
    assert r.status_code == 200, r.text
    rule = r.json()["rule"]
    assert rule["domains"] == 5 and rule["nets"] == 3  # merged from all four links
    pv = c.get("/api/preview").json()
    assert "googlevideo.com" in pv["dnsmasq"] and "twimg.com" in pv["dnsmasq"]
    assert "104.244.42.0/24" in pv["nft"] and "142.250.0.0/15" in pv["nft"]


def test_one_link_failing_keeps_previous_list(app_client, monkeypatch):
    _fake_fetch(monkeypatch)
    c = app_client
    lu = "\n".join(lists.iplist_urls(["youtube"], ["x.com"]))
    rid = c.post("/api/rules", json={"name": "l", "kind": "list", "list_url": lu, "target": "direct"}).json()["rule"]["id"]

    _fake_fetch(monkeypatch, fail={"site=x.com&data=cidr4", "data=cidr4&site=x.com"})
    rule = c.post(f"/api/rules/{rid}/refresh").json()["rule"]
    assert rule["domains"] == 5 and rule["nets"] == 3  # nothing lost
    ev = c.get("/api/events").json()
    assert any("оставлена прошлая версия" in e["text"] for e in ev)


def test_single_url_rules_still_work(app_client, monkeypatch):
    async def fetch(url):
        assert url == "https://example.org/list.txt"
        return "example.com\n10.20.0.0/16\n"

    monkeypatch.setattr(lists, "fetch", fetch)
    r = app_client.post("/api/rules", json={"name": "one", "kind": "list", "list_url": "https://example.org/list.txt",
                                            "target": "direct"}).json()["rule"]
    assert r["domains"] == 1 and r["nets"] == 1
