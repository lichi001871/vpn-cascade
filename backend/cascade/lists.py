"""Download subscription lists (domains / CIDRs) for rules of kind 'list'.

A rule's list_url may hold several links, one per line: they are downloaded and merged.
iplist.opencck.org is supported directly: the panel offers its groups and sites and builds
two links per choice (wildcard domains + IPv4 subnets).
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Rule
from .render import RU_KV, parse_entries
from .state import kv_get, kv_set, log, node_settings

MAX_BYTES = 20 * 1024 * 1024
REFRESH_EVERY = timedelta(hours=12)

# ready-made sources offered in the UI
PRESETS = [
    {"name": "itdoginfo: заблокированные в РФ домены", "url": "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"},
    {"name": "itdoginfo: YouTube", "url": "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst"},
    {"name": "itdoginfo: Discord", "url": "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst"},
    {"name": "itdoginfo: Meta (Instagram, Facebook, WhatsApp)", "url": "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/meta.lst"},
    {"name": "itdoginfo: Telegram (подсети)", "url": "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Subnets/IPv4/telegram.lst"},
    {"name": "antifilter: подсети (агрегированные)", "url": "https://antifilter.download/list/allyouneed.lst"},
]


IPLIST = "https://iplist.opencck.org"
CATALOG_TTL = 12 * 3600


def urls_of(list_url: str) -> list[str]:
    return [u for u in (list_url or "").split() if u.startswith(("http://", "https://"))]


def iplist_urls(groups: list[str], sites: list[str]) -> list[str]:
    """Two links per group or site: wildcard domains (dnsmasq matches subdomains) and IPv4 subnets."""
    out = []
    for key, values in (("group", groups), ("site", sites)):
        for v in values:
            out.append(f"{IPLIST}/?" + urlencode({"format": "text", "data": "domains", key: v, "wildcard": 1}))
            out.append(f"{IPLIST}/?" + urlencode({"format": "text", "data": "cidr4", key: v}))
    return out


async def iplist_catalog(s: Session, force: bool = False) -> dict[str, list[str]]:
    """{group: [sites]} from iplist.opencck.org, cached for 12 hours."""
    cached = kv_get(s, "iplist_catalog")
    if cached and not force and time.time() - cached.get("at", 0) < CATALOG_TTL:
        return cached["groups"]
    import json

    try:
        site_group = json.loads(await fetch(f"{IPLIST}/?format=json&data=group"))
    except Exception:  # noqa: BLE001
        if cached:
            return cached["groups"]
        raise
    groups: dict[str, list[str]] = {}
    for site, group in site_group.items():
        groups.setdefault(str(group), []).append(str(site))
    groups = {g: sorted(v) for g, v in sorted(groups.items())}
    kv_set(s, "iplist_catalog", {"at": time.time(), "groups": groups})
    return groups


async def fetch(url: str) -> str:
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
        async with c.stream("GET", url) as r:
            r.raise_for_status()
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise ValueError("список больше 20 МБ")
    return buf.decode("utf-8", errors="replace")


async def refresh_rule(s: Session, r: Rule) -> bool:
    parts = []
    for url in urls_of(r.list_url):
        try:
            parts.append(await fetch(url))
        except Exception as e:  # noqa: BLE001
            # one link failed: keep the previous version of the whole list rather than lose part of it
            log(s, "list", f"Список «{r.name}» не скачан ({url}): {e} — оставлена прошлая версия")
            return False
        if sum(map(len, parts)) > MAX_BYTES:
            log(s, "list", f"Список «{r.name}» больше 20 МБ — оставлена прошлая версия")
            return False
    text = "\n".join(parts)
    doms, nets = parse_entries(text)
    if not doms and not nets:
        log(s, "list", f"Список «{r.name}» пуст или в неизвестном формате — оставлена прошлая версия")
        return False
    changed = text != r.list_cache
    r.list_cache = text
    r.list_updated = datetime.now(timezone.utc)
    if changed:
        log(s, "list", f"Список «{r.name}» обновлён: {len(doms)} доменов, {len(nets)} подсетей")
    return changed


# Russian IPv4 ranges (by RIR registration), for the «Russian sites always direct» option.
# The first source that answers wins.
RU_SOURCES = [
    "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt",
    "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone",
]
RU_MIN_NETS = 1000  # a real list has ~9000 prefixes; anything far smaller is a broken download


def ru_nets(s: Session) -> list[str]:
    return (kv_get(s, RU_KV) or {}).get("nets") or []


async def refresh_ru(s: Session, force: bool = False) -> bool:
    """Download Russian IPv4 ranges every 12 hours. On failure the previous list stays."""
    cached = kv_get(s, RU_KV) or {}
    if not force and cached.get("nets") and time.time() - cached.get("at", 0) < REFRESH_EVERY.total_seconds():
        return False
    errors = []
    for url in RU_SOURCES:
        try:
            _, nets = parse_entries(await fetch(url))
        except Exception as e:  # noqa: BLE001
            errors.append(f"{url}: {e}")
            continue
        if len(nets) < RU_MIN_NETS:
            errors.append(f"{url}: только {len(nets)} подсетей")
            continue
        nets = sorted(set(nets))
        changed = nets != cached.get("nets")
        kv_set(s, RU_KV, {"at": time.time(), "nets": nets, "source": url})
        if changed:
            log(s, "list", f"Российские адреса обновлены: {len(nets)} подсетей")
        return changed
    if cached.get("nets"):
        # remember the attempt so a dead source is not hammered every 10 minutes
        kv_set(s, RU_KV, {**cached, "at": time.time() - REFRESH_EVERY.total_seconds() + 3600})
    log(s, "list", "Российские адреса не скачаны (" + "; ".join(errors) + ")"
        + (" — оставлена прошлая версия" if cached.get("nets") else " — пока работают только домены .ru/.рф/.su"))
    return False


async def refresh_due(s: Session) -> bool:
    now = datetime.now(timezone.utc)
    changed = False
    if node_settings(s).get("ru_direct", True):
        changed |= await refresh_ru(s)
    for r in s.scalars(select(Rule).where(Rule.kind == "list", Rule.enabled.is_(True))).all():
        upd = r.list_updated
        if upd is not None and upd.tzinfo is None:
            upd = upd.replace(tzinfo=timezone.utc)
        if r.list_url and (upd is None or now - upd > REFRESH_EVERY):
            changed |= await refresh_rule(s, r)
    return changed
