"""Service monitors and exit health checks.

A monitor fetches its URL directly from the entry node (the node's own traffic is never
routed to exits). If the service is blocked (connection/TLS failure) or slower than
min_speed_kbps several times in a row, the linked rule is switched to fallback_target
(stored in Rule.auto_target, the configured target is kept). After several good checks
in a row the rule returns to its configured target.
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import exits
from .config import settings
from .models import ExitNode, Monitor, Rule
from .render import check_proxy_port
from .state import log, node_settings

FAILS_TO_SWITCH = 2
OKS_TO_RETURN = 3
READ_LIMIT = 2 * 1024 * 1024
TIMEOUT = 10
PROBE_URL = "https://www.gstatic.com/generate_204"
_log = logging.getLogger("cascade.monitor")


def _aware(d: datetime | None) -> datetime | None:
    if d is not None and d.tzinfo is None:
        return d.replace(tzinfo=timezone.utc)
    return d


async def probe(url: str, proxy: str | None = None, min_speed_kbps: int = 0,
                local_address: str | None = None) -> tuple[str, str]:
    """-> (state, detail). state: ok | blocked | slow.
    local_address: source IP to bind (an AmneziaWG exit link address routes the request through that exit)."""
    t0 = time.monotonic()
    transport = httpx.AsyncHTTPTransport(local_address=local_address) if local_address else None
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, proxy=proxy, transport=transport, follow_redirects=True,
                                     verify=True, headers={"User-Agent": "Mozilla/5.0"}) as c:
            async with c.stream("GET", url) as r:
                ttfb = time.monotonic() - t0
                got = 0
                t1 = time.monotonic()
                async for chunk in r.aiter_bytes():
                    got += len(chunk)
                    if got >= READ_LIMIT or time.monotonic() - t1 > TIMEOUT:
                        break
                dt = max(time.monotonic() - t1, 0.001)
    except httpx.ConnectTimeout:
        return "blocked", "таймаут соединения"
    except httpx.ConnectError as e:
        return "blocked", f"ошибка соединения: {e}"
    except httpx.ReadTimeout:
        return "blocked", "таймаут чтения (похоже на блокировку по SNI или замедление)"
    except (httpx.RemoteProtocolError, httpx.ReadError) as e:
        return "blocked", f"соединение сброшено: {e}"
    except Exception as e:  # noqa: BLE001
        return "blocked", f"{type(e).__name__}: {e}"
    speed = got / 1024 / dt
    detail = f"HTTP {r.status_code}, ответ {ttfb * 1000:.0f} мс, {got // 1024} КБ, {speed:.0f} КБ/с"
    if r.status_code >= 500:
        return "blocked", detail
    if min_speed_kbps and got > 64 * 1024 and speed < min_speed_kbps:
        return "slow", detail
    return "ok", detail


async def run_one(s: Session, m: Monitor, force: bool = False) -> None:
    now = datetime.now(timezone.utc)
    last = _aware(m.last_check)
    if not force and last and now - last < timedelta(seconds=m.interval_s):
        return
    state, detail = await probe(m.url, min_speed_kbps=m.min_speed_kbps)
    m.last_check, m.last_detail = now, detail
    prev = m.state
    m.state = state
    if state == "ok":
        m.ok_count, m.fail_count = m.ok_count + 1, 0
    else:
        m.fail_count, m.ok_count = m.fail_count + 1, 0
    if prev != state:
        log(s, "monitor", f"«{m.name}»: {prev} → {state} ({detail})")

    rule = s.get(Rule, m.rule_id) if m.rule_id else None
    if not (m.auto_switch and rule and m.fallback_target):
        return
    changed = False
    if state != "ok" and m.fail_count >= FAILS_TO_SWITCH and rule.auto_target != m.fallback_target \
            and rule.target != m.fallback_target:
        rule.auto_target = m.fallback_target
        log(s, "monitor", f"«{m.name}» недоступен напрямую — правило «{rule.name}» переключено на {m.fallback_target}")
        changed = True
    elif state == "ok" and m.ok_count >= OKS_TO_RETURN and rule.auto_target:
        rule.auto_target = None
        log(s, "monitor", f"«{m.name}» снова доступен — правило «{rule.name}» вернулось к {rule.target}")
        changed = True
    if changed:
        from .apply import apply

        s.flush()
        apply(s, f"монитор {m.name}")


async def check_exit(s: Session, e: ExitNode) -> dict:
    if settings.dry_run or not e.host or not e.enabled:
        return {"status": e.status, "latency_ms": e.latency_ms, "detail": "проверка недоступна"}
    t0 = time.monotonic()
    loop_client = None
    if exits.is_router(e.transport):
        from . import endpoints

        loop_client = await endpoints.router_via_client(s, e)
    if loop_client:
        state, detail = "blocked", (
            f"роутер подключился к входному узлу через VPN-подключение клиента «{loop_client}», то есть он сам клиент "
            "этого узла и пускает весь свой трафик через него. Выход так не работает: на роутере его подключение и трафик "
            "должны идти через провайдера (см. «Настройка роутера»)")
    elif exits.is_kernel(e.transport):
        state, detail = await probe(PROBE_URL, local_address=exits.entry_src(e))
        if state == "ok" and exits.is_router(e.transport):
            from . import endpoints

            back = await endpoints.router_loopback(s, e)
            if back:
                name, ext = back
                loop_client = name or "VPN"
                via = f"VPN-подключение клиента «{name}»" if name else "VPN-подключение к этому узлу"
                state, detail = "blocked", (
                    f"трафик через роутер возвращается на входной узел и выходит в интернет с адреса {ext}, а не с адреса "
                    f"роутера: сам роутер ходит в интернет через {via}. Подключение выхода уже идёт через провайдера, "
                    "осталось и трафик выхода пустить через провайдера (см. «Настройка роутера»)")
    else:
        state, detail = await probe(PROBE_URL, proxy=f"http://127.0.0.1:{check_proxy_port(e.id)}")
    new = "ok" if state == "ok" else "down"
    e.latency_ms = int((time.monotonic() - t0) * 1000) if new == "ok" else None
    old = e.status
    if new != old or (loop_client and not (e.params or {}).get("router_loop")):
        log(s, "exit", f"Выход {e.name}: {old} → {new} ({detail})")
    if exits.is_router(e.transport) and bool(loop_client) != bool((e.params or {}).get("router_loop")):
        e.params = {**(e.params or {}), "router_loop": loop_client or None}
    e.status = new
    node = node_settings(s)
    is_default = node.get("default_exit") == e.id and node.get("default_exit_fallback", True)
    is_ru = bool((e.params or {}).get("ru_fallback")) and node.get("ru_direct", True)
    if (old == "down") != (new == "down") and (is_default or is_ru):
        # the default exit or the exit for Russian sites went down or came back: re-route around it
        from .apply import apply

        s.flush()
        apply(s, f"выход {e.name}: {new}")
    return {"status": e.status, "latency_ms": e.latency_ms, "detail": detail}


async def loop() -> None:
    """Background loop: lists, monitors, exit health. Runs inside the panel process."""
    from . import endpoints, lists
    from .apply import apply
    from .db import session_scope

    await asyncio.sleep(5)
    tick = 0
    while True:
        try:
            # commit after every step: a write must not stay open while the next check waits on the
            # network, or the panel's own requests get «database is locked»
            with session_scope() as s:
                if tick % 10 == 0 and await lists.refresh_due(s):
                    s.flush()
                    apply(s, "обновление списков")
                s.commit()
                for m in s.scalars(select(Monitor).where(Monitor.enabled.is_(True))).all():
                    await run_one(s, m)
                    s.commit()
                if tick % endpoints.CHECK_EVERY_TICKS == 0:
                    await endpoints.refresh(s)  # exits given by a name whose address changed
                    s.commit()
                for e in s.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))).all():
                    await check_exit(s, e)
                    s.commit()
        except Exception:  # noqa: BLE001
            _log.exception("monitor loop")
        tick += 1
        await asyncio.sleep(60)
