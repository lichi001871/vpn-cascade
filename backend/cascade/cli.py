"""Command line for install scripts and automation.

All commands are non-interactive, print JSON with --json and return 0 on success.
Secrets are read from stdin (--password-stdin), never from arguments.

  python -m cascade.cli init --public-host 1.2.3.4 --wan-iface eth0 [--awg-port 51820] [--login admin] [--password-stdin]
  python -m cascade.cli apply
  python -m cascade.cli client-add NAME            -> prints vpn:// link and .conf
  python -m cascade.cli exit-add NAME [--transport vless_reality|hysteria2|amneziawg|xray|amneziawg_import] [--port N] [--sni HOST]
      (xray, amneziawg_import: ready server, link / key / config on stdin)
  python -m cascade.cli serve
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys

from sqlalchemy import select


def _out(args, data: dict, text: str) -> None:
    print(json.dumps(data, ensure_ascii=False, default=str) if args.json else text)


def cmd_init(args) -> int:
    from .auth import ensure_api_token, set_admin
    from .db import init_engine, session_scope
    from .state import ensure_initialized, kv_get, kv_set, node_settings

    init_engine()
    with session_scope() as s:
        ensure_initialized(s)
        node = node_settings(s)
        for k in ("public_host", "wan_iface", "awg_port", "install_url"):
            v = getattr(args, k)
            if v not in (None, ""):
                node[k] = v
        kv_set(s, "node", node)
        password = None
        if args.password_stdin:
            password = sys.stdin.readline().strip()
        created = False
        if kv_get(s, "admin") is None or password:
            password = password or secrets.token_urlsafe(12)
            set_admin(s, args.login, password)
            created = True
        token = ensure_api_token(s)
        data = {"ok": True, "login": args.login if created else None, "password": password if created else None,
                "api_token": token, "node": node}
    _out(args, data, (f"login: {args.login}\npassword: {password}\n" if created else "admin unchanged\n")
         + f"api token: {token}")
    return 0


def cmd_apply(args) -> int:
    from .apply import apply
    from .db import init_engine, session_scope

    init_engine()
    with session_scope() as s:
        r = apply(s, "cli")
    _out(args, r.as_dict(), json.dumps(r.as_dict(), ensure_ascii=False, indent=1))
    return 0 if r.ok else 1


def cmd_client_add(args) -> int:
    from . import awg
    from .apply import apply
    from .db import init_engine, session_scope
    from .models import Client
    from .state import next_client_ip, peer_of, server_side

    init_engine()
    with session_scope() as s:
        kp = awg.KeyPair.new()
        c = Client(name=args.name, ip=next_client_ip(s), private_key=kp.private, public_key=kp.public,
                   psk=awg.gen_psk(), overrides={})
        s.add(c)
        s.flush()
        r = apply(s, f"клиент {c.name}")
        ss = server_side(s)
        conf, link = awg.client_conf(ss, peer_of(c)), awg.vpn_link(ss, peer_of(c), c.name)
        data = {"ok": r.ok, "id": c.id, "ip": c.ip, "vpn_link": link, "conf": conf, "apply": r.as_dict()}
    _out(args, data, f"{link}\n\n{conf}")
    return 0 if r.ok else 1


def cmd_exit_add(args) -> int:
    from . import exits
    from .api import join_command
    from .db import init_engine, session_scope
    from .models import ExitNode

    init_engine()
    if exits.is_router(args.transport):
        # router dials in: prints the WireGuard config to load into the router
        from .api import _free_router_port, now
        from .apply import apply
        from .state import node_settings

        with session_scope() as s:
            host = node_settings(s)["public_host"]
            e = ExitNode(name=args.name, transport="router", host=exits.ROUTER_HOST, port=_free_router_port(s),
                         params=exits.gen_params("router"), joined_at=now(), status="pending")
            s.add(e)
            s.flush()
            res = apply(s, f"выход {e.name}")
            conf = exits.router_conf(e.id, host, e.port, e.params)
            data = {"ok": res.ok, "errors": res.errors, "id": e.id, "listen_port": e.port, "router_conf": conf}
        _out(args, data, conf)
        return 0 if data["ok"] else 1
    if exits.is_external(args.transport):
        # ready server: Xray link or AmneziaWG/WireGuard key/config is read from stdin (it carries secrets)
        import sys

        from fastapi import HTTPException

        from .api import _external, now
        from .apply import apply

        with session_scope() as s:
            try:
                text = sys.stdin.read()
                args.transport = exits.ready_transport(args.transport, text)
                params, host, port, summary = _external(s, args.transport, text)
            except HTTPException as err:
                _out(args, {"ok": False, "error": err.detail}, err.detail)
                return 2
            e = ExitNode(name=args.name, transport=args.transport, host=host, port=port, params=params,
                         joined_at=now(), status="pending")
            s.add(e)
            s.flush()
            res = apply(s, f"выход {e.name}")
            data = {"ok": res.ok, "errors": res.errors, "id": e.id, "summary": summary}
        _out(args, data, f"Выход {data['id']}: {data['summary']}")
        return 0 if data["ok"] else 1
    with session_scope() as s:
        e = ExitNode(name=args.name, transport=args.transport, port=args.port or exits.default_port(args.transport),
                     params=exits.gen_params(args.transport, args.sni or ""), join_token=secrets.token_urlsafe(24))
        s.add(e)
        s.flush()
        cmd = join_command(s, e)
        data = {"ok": True, "id": e.id, "join_command": cmd}
    _out(args, data, cmd)
    return 0


def exits_transports():
    from .exits import TRANSPORTS

    return TRANSPORTS


def cmd_list(args) -> int:
    from .db import init_engine, session_scope
    from .models import Client, ExitNode

    init_engine()
    with session_scope() as s:
        data = {
            "clients": [{"id": c.id, "name": c.name, "ip": c.ip, "enabled": c.enabled}
                        for c in s.scalars(select(Client)).all()],
            "exits": [{"id": e.id, "name": e.name, "host": e.host, "status": e.status}
                      for e in s.scalars(select(ExitNode)).all()],
        }
    _out(args, data, json.dumps(data, ensure_ascii=False, indent=1))
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from .config import settings
    from .main import create_app

    tls = settings.data_dir / "tls"
    kw = {}
    if (tls / "cert.pem").exists():
        kw = {"ssl_certfile": str(tls / "cert.pem"), "ssl_keyfile": str(tls / "key.pem")}
    uvicorn.run(create_app(), host=settings.listen, port=settings.port, proxy_headers=False, **kw)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cascade")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init")
    i.add_argument("--public-host", dest="public_host")
    i.add_argument("--wan-iface", dest="wan_iface")
    i.add_argument("--awg-port", dest="awg_port", type=int)
    i.add_argument("--install-url", dest="install_url")
    i.add_argument("--login", default="admin")
    i.add_argument("--password-stdin", action="store_true")
    i.set_defaults(fn=cmd_init)

    sub.add_parser("apply").set_defaults(fn=cmd_apply)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    sub.add_parser("serve").set_defaults(fn=cmd_serve)

    c = sub.add_parser("client-add")
    c.add_argument("name")
    c.set_defaults(fn=cmd_client_add)

    e = sub.add_parser("exit-add")
    e.add_argument("name")
    e.add_argument("--transport", default="vless_reality", choices=list(exits_transports()),
                   help="xray / amneziawg_import: ready server, its link / vpn:// key / config is read from stdin")
    e.add_argument("--port", type=int)
    e.add_argument("--sni")
    e.set_defaults(fn=cmd_exit_add)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except Exception as ex:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(ex)}, ensure_ascii=False))
        else:
            print(f"error: {ex}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
