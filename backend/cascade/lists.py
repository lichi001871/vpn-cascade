"""Download subscription lists (domains / CIDRs) for rules of kind 'list'."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Rule
from .render import parse_entries
from .state import log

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
    try:
        text = await fetch(r.list_url)
    except Exception as e:  # noqa: BLE001
        log(s, "list", f"Список «{r.name}» не скачан: {e}")
        return False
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


async def refresh_due(s: Session) -> bool:
    now = datetime.now(timezone.utc)
    changed = False
    for r in s.scalars(select(Rule).where(Rule.kind == "list", Rule.enabled.is_(True))).all():
        upd = r.list_updated
        if upd is not None and upd.tzinfo is None:
            upd = upd.replace(tzinfo=timezone.utc)
        if r.list_url and (upd is None or now - upd > REFRESH_EVERY):
            changed |= await refresh_rule(s, r)
    return changed
