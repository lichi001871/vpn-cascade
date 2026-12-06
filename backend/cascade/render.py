"""Compile the database into system configs: awg0.conf, nftables, dnsmasq and sing-box.

Data path on the entry node:
  client --AWG--> awg0 --> dnsmasq (on awg0 address) fills nft sets with resolved IPs
  prerouting(awg0): local nets -> as is; direct set -> as is; block set -> drop;
                    exit N set -> TPROXY to 127.0.0.1:12000+N -> sing-box inbound in-exN -> outbound exN
                    (AmneziaWG exit N: fwmark 0x1000+N -> routing table 1000+N -> kernel interface cxN)
  everything else -> plain kernel forwarding + masquerade out of the WAN interface
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import awg, exits, traffic
from .models import Client, ExitNode, Rule
from .state import kv_get, node_settings, peer_of, server_side

TABLE = "cascade"
TPROXY_MARK = "0x1"
LOCAL_NETS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"]
# «Russian sites always direct»: these top-level domains (рф, москва, дети, рус in punycode)
# and the Russian IP ranges downloaded by lists.refresh_ru, stored in KV under RU_KV
RU_TLDS = ["ru", "su", "xn--p1ai", "xn--80adxhks", "xn--d1acj3b", "xn--p1acf", "moscow", "tatar"]
RU_KV = "ru_nets"
RU_VIA_KV = "ru_via"  # see rufallback.py
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9-]{1,63}$")


def parse_entries(text: str) -> tuple[list[str], list[str]]:
    """Split list text into (domains, ipv4 networks). Understands v2fly-style prefixes and comments."""
    domains: list[str] = []
    nets: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        line = line.split()[0]
        if line.startswith(("regexp:", "keyword:", "include:")):
            continue
        for pref in ("full:", "domain:", "domain-suffix:"):
            if line.startswith(pref):
                line = line[len(pref):]
        line = line.split("@", 1)[0]  # v2fly attributes
        line = line.lstrip("*").lstrip(".").rstrip(".")
        if not line:
            continue
        try:
            n = ipaddress.ip_network(line, strict=False)
            if n.version == 4:
                nets.append(str(n))
            continue
        except ValueError:
            pass
        if _DOMAIN_RE.match(line) and "." in line:
            domains.append(line)
    return domains, nets


@dataclass
class Target:
    name: str  # set suffix: dir | blk | ex<id>
    priority: int
    exit: ExitNode | None = None
    domains: set[str] = field(default_factory=set)
    nets: set[str] = field(default_factory=set)


@dataclass
class Compiled:
    targets: dict[str, Target]
    warnings: list[str]
    # (target name, nets) that always go to that exit, checked before any rule
    always: list[tuple[str, list[str]]] = field(default_factory=list)
    # target name for everything no rule matched (None = direct)
    default: str | None = None
    # Russian IP ranges that go direct (None = option off)
    ru_nets: list[str] | None = None
    # exit marked «Для российских сайтов» and the Russian addresses found unreachable from the entry
    # [(ip, seconds left)] that go through it
    ru_exit: str | None = None
    ru_via: list[tuple[str, int | None]] = field(default_factory=list)  # (ip, seconds left | None = for good)

    def ordered(self) -> list[Target]:
        return sorted(self.targets.values(), key=lambda t: (t.priority, t.name))


def compile_rules(s: Session) -> Compiled:
    warnings: list[str] = []
    exits_by_id = {e.id: e for e in s.scalars(select(ExitNode)).all()}
    rules = s.scalars(select(Rule).where(Rule.enabled.is_(True)).order_by(Rule.priority, Rule.id)).all()
    targets: dict[str, Target] = {}
    domain_owner: dict[str, str] = {}
    for r in rules:
        tgt = r.effective_target
        exit_node = None
        if tgt == "direct":
            name = "dir"
        elif tgt == "block":
            name = "blk"
        elif tgt.startswith("exit:"):
            e = exits_by_id.get(int(tgt.split(":", 1)[1]))
            if e is None or not e.enabled or not e.host:
                warnings.append(f"Правило «{r.name}»: выход {tgt} недоступен (выключен или не подключён), трафик пойдёт напрямую")
                name = "dir"
            else:
                name, exit_node = exits.tag(e.id), e
        else:
            warnings.append(f"Правило «{r.name}»: неизвестная цель {tgt}")
            continue
        t = targets.get(name)
        if t is None:
            t = targets[name] = Target(name=name, priority=r.priority, exit=exit_node)
        t.priority = min(t.priority, r.priority)
        text = r.value if r.kind in ("domain", "cidr") else r.list_cache
        doms, nets = parse_entries(text)
        for d in doms:
            if d not in domain_owner:  # rules are sorted by priority: first one wins
                domain_owner[d] = name
                t.domains.add(d)
        t.nets.update(nets)

    def ensure(e: ExitNode) -> str:
        name = exits.tag(e.id)
        if name not in targets:
            targets[name] = Target(name=name, priority=10**9, exit=e)
        return name

    always: list[tuple[str, list[str]]] = []
    for e in sorted(exits_by_id.values(), key=lambda x: x.id):
        nets = (e.params or {}).get("always_nets") or []
        if not nets:
            continue
        if not (e.enabled and e.host):
            warnings.append(f"Выход «{e.name}» выключен или не подключён: его подсети «всегда через выход» идут по общим правилам")
            continue
        always.append((ensure(e), list(nets)))

    node = node_settings(s)
    default = None
    did = node.get("default_exit")
    if did:
        e = exits_by_id.get(int(did))
        if e is None or not e.enabled or not e.host:
            warnings.append("Выход для всего трафика выключен или не подключён: остальной трафик идёт напрямую")
        elif e.status == "down" and node.get("default_exit_fallback", True):
            warnings.append(f"Выход «{e.name}» недоступен: остальной трафик временно идёт напрямую")
        else:
            default = ensure(e)
    ru = None
    ru_exit = None
    ru_via: list[tuple[str, int | None]] = []
    if node.get("ru_direct", True):
        ru = list((kv_get(s, RU_KV) or {}).get("nets") or [])
        e = pick_ru_exit(s)
        if e is not None:
            ru_exit = ensure(e)
            now = time.time()
            ru_via = [(ip, None if v.get("forever") else int(v["until"] - now))
                      for ip, v in sorted((kv_get(s, RU_VIA_KV) or {}).items())
                      if v.get("forever") or (v.get("until") or 0) - now > 60]
        elif any((x.params or {}).get("ru_fallback") for x in exits_by_id.values()):
            warnings.append("Выход «Для российских сайтов» выключен или недоступен: недоступные российские сайты пока не открываются")
    return Compiled(targets, warnings, always, default, ru, ru_exit, ru_via)


def pick_ru_exit(s: Session) -> ExitNode | None:
    """The first working exit marked «Для российских сайтов»."""
    for e in s.scalars(select(ExitNode).order_by(ExitNode.id)).all():
        if (e.params or {}).get("ru_fallback") and e.enabled and e.host and e.status != "down":
            return e
    return None


# ------------------------------------------------------------------ nftables

def _set(name: str, elements: list[str], interval: bool) -> str:
    flags = "\n\t\tflags interval\n\t\tauto-merge" if interval else ""
    elems = ""
    if elements:
        elems = "\n\t\telements = { " + ", ".join(elements) + " }"
    return f"\tset {name} {{\n\t\ttype ipv4_addr{flags}{elems}\n\t}}\n"


def nft_conf(s: Session, comp: Compiled) -> str:
    node = node_settings(s)
    subnet = node["awg_subnet"]
    wan = node["wan_iface"]
    out = [f"#!/usr/sbin/nft -f\n# generated by cascade - do not edit\n",
           f"table inet {TABLE}\ndelete table inet {TABLE}\n\n", f"table inet {TABLE} {{\n"]
    out.append(_set("local_nets", LOCAL_NETS, True))
    for t in comp.ordered():
        out.append(_set(f"d_{t.name}", [], False))
        out.append(_set(f"n_{t.name}", sorted(t.nets, key=lambda n: ipaddress.ip_network(n)), True))
    for name, nets in comp.always:
        out.append(_set(f"a_{name}", sorted(set(nets), key=lambda n: ipaddress.ip_network(n)), True))
    if comp.ru_nets is not None:
        out.append(_set("d_ru", [], False))
        out.append(_set("n_ru", sorted(set(comp.ru_nets), key=lambda n: ipaddress.ip_network(n)), True))
    if comp.ru_exit:
        elems = ""
        if comp.ru_via:
            elems = "\n\t\telements = { " + ", ".join(ip if sec is None else f"{ip} timeout {sec}s" for ip, sec in comp.ru_via) + " }"
        out.append(f"\tset v_ru {{\n\t\ttype ipv4_addr\n\t\tflags timeout{elems}\n\t}}\n")
        # see rufallback.py: a repeated SYN to a Russian address means nothing answered
        out.append("\tset syn_seen {\n\t\ttype ipv4_addr . inet_service . ipv4_addr . inet_service\n"
                   "\t\tflags dynamic,timeout\n\t\ttimeout 15s\n\t\tsize 65535\n\t}\n")
        out.append("\tset ru_cand {\n\t\ttype ipv4_addr . inet_service\n"
                   "\t\tflags dynamic,timeout\n\t\ttimeout 2m\n\t\tsize 4096\n\t}\n")

    pre = ['\tchain pre {', '\t\ttype filter hook prerouting priority mangle; policy accept;',
           '\t\tiifname != "awg0" return',
           '\t\tip daddr @local_nets return',
           f'\t\tmeta l4proto {{ tcp, udp }} socket transparent 1 meta mark set {TPROXY_MARK} accept']
    chains = []
    actions: dict[str, str] = {}
    dom_lines: list[str] = []
    net_lines: list[str] = []
    for t in comp.ordered():
        if t.name == "dir":
            action = "return"
        elif t.name == "blk":
            action = "drop"
        elif exits.is_kernel(t.exit.transport):  # type: ignore[union-attr]
            # AmneziaWG exit: mark, the routing table for the mark sends it into cxN. With exit_tcp_proxy, TCP
            # goes to sing-box first, which opens its own connection through cxN (see singbox_entry_conf)
            action = f"goto to_{t.name}"
            body = []
            if node.get("exit_tcp_proxy", True):
                port = exits.tproxy_port(t.exit.id)  # type: ignore[union-attr]
                body.append(f"\t\tmeta l4proto tcp tproxy ip to 127.0.0.1:{port} meta mark set {TPROXY_MARK} accept")
            body.append(f"\t\tmeta mark set {exits.mark(t.exit.id)} accept")  # type: ignore[union-attr]
            chains.append(f"\tchain to_{t.name} {{\n" + "\n".join(body) + "\n\t}\n")
        else:
            action = f"goto to_{t.name}"
            port =exits.tproxy_port(t.exit.id)  # type: ignore[union-attr]
            body = []
            if node.get("block_quic_via_exits", True):
                body.append("\t\tudp dport 443 drop")
            body += [f"\t\tmeta l4proto tcp tproxy ip to 127.0.0.1:{port} meta mark set {TPROXY_MARK} accept",
                     f"\t\tmeta l4proto udp tproxy ip to 127.0.0.1:{port} meta mark set {TPROXY_MARK} accept"]
            chains.append(f"\tchain to_{t.name} {{\n" + "\n".join(body) + "\n\t}\n")
        actions[t.name] = action
        dom_lines.append(f"\t\tip daddr @d_{t.name} {action}")
        net_lines.append(f"\t\tip daddr @n_{t.name} {action}")
    # order: subnets pinned to an exit, then rules by priority, then the default exit for the rest
    pre += [f"\t\tip daddr @a_{name} {actions[name]}" for name, _ in comp.always]
    if comp.ru_nets is None:
        pre += [x for pair in zip(dom_lines, net_lines) for x in pair]
    else:
        # domains named in rules win (YouTube cached inside a Russian ISP still goes to its exit);
        # then Russian domains and addresses go direct, so broad subnet lists can't take them abroad
        pre += dom_lines
        pre += [x for x in net_lines if "@n_blk " in x]
        if comp.ru_exit:
            pre.append(f"\t\tip daddr @v_ru {actions[comp.ru_exit]}")
        pre += ["\t\tip daddr @d_ru return", "\t\tip daddr @n_ru return"]
        pre += [x for x in net_lines if "@n_blk " not in x]
    if comp.default:
        pre.append(f"\t\t{actions[comp.default]}")
    pre.append("\t}\n")
    out.append("\n".join(pre) + "\n")
    out.extend(chains)
    lo, hi = exits.TPROXY_BASE_PORT, exits.TPROXY_BASE_PORT + 999
    # what still goes through kernel exits as is (UDP): the device's TTL (128 on Windows…) would show; after the
    # exit's own hop it reads 64, like traffic the exit server sends itself
    ttl = '\t\tiifname "awg0" oifname "cx*" ip ttl set 65\n' if node.get("exit_tcp_proxy", True) else ""
    watch = ""
    if comp.ru_exit:
        tuple_ = "ip saddr . tcp sport . ip daddr . tcp dport"
        watch = (f'\t\tiifname "awg0" oifname "{wan}" tcp flags & (syn | ack) == syn jump ru_watch\n')
        out.append("\tchain ru_watch {\n\t\tip daddr @n_ru goto ru_syn\n\t\tip daddr @d_ru goto ru_syn\n\t}\n")
        out.append(f"\tchain ru_syn {{\n\t\t{tuple_} @syn_seen add @ru_cand {{ ip daddr . tcp dport }}\n"
                   f"\t\tupdate @syn_seen {{ {tuple_} }}\n\t}}\n")
    # traffic of sing-box exits (VLESS, Hysteria2, Xray): sing-box dials exit N with mark ACCT_BASE+N; the
    # connection keeps it as ct mark, so replies coming in are counted too (traffic.py reads the counters)
    acct = sorted(e.id for e in s.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))).all()
                  if e.host and not exits.is_kernel(e.transport))
    if acct:
        lo_m, hi_m = traffic.ACCT_BASE, traffic.ACCT_BASE + 0xff
        for i in acct:
            out.append(f"\tcounter up_ex{i} {{\n\t}}\n\tcounter down_ex{i} {{\n\t}}\n")
        out.append("\tchain acct_out {\n\t\ttype filter hook output priority mangle; policy accept;\n"
                   f"\t\tmeta mark {lo_m:#x}-{hi_m:#x} ct mark set meta mark\n"
                   + "".join(f'\t\tct mark {traffic.acct_mark(i):#x} counter name "up_ex{i}"\n' for i in acct)
                   + "\t}\n")
        out.append("\tchain acct_in {\n\t\ttype filter hook input priority mangle; policy accept;\n"
                   + "".join(f'\t\tct mark {traffic.acct_mark(i):#x} counter name "down_ex{i}"\n' for i in acct)
                   + "\t}\n")
    out.append(
        "\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n"
        # tproxy/check ports: only TPROXY-marked packets or the node itself (health checks over lo)
        f'\t\tiifname != "lo" meta l4proto {{ tcp, udp }} th dport {lo}-{hi} meta mark != {TPROXY_MARK} drop\n\t}}\n\n'
        "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n"
        f"\t\ttcp flags syn tcp option maxseg size set rt mtu\n{ttl}{watch}\t}}\n\n"
        "\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
        f'\t\tip saddr {subnet} oifname "{wan}" masquerade\n'
        f'\t\tip saddr {subnet} oifname "cx*" masquerade\n\t}}\n'
    )
    out.append("}\n")
    return "".join(out)


# ------------------------------------------------------------------ dnsmasq

def dnsmasq_conf(s: Session, comp: Compiled) -> str:
    node = node_settings(s)
    ss = server_side(s)
    lines = ["# generated by cascade - do not edit",
             f"listen-address={ss.address}", "bind-dynamic", "except-interface=lo", "no-resolv", "no-hosts",
             "cache-size=10000", "min-cache-ttl=300", "filter-AAAA"]
    lines += [f"server={d}" for d in node["upstream_dns"]]
    for t in comp.ordered():
        doms = sorted(t.domains)
        for i in range(0, len(doms), 50):
            chunk = "/".join(doms[i:i + 50])
            if t.name == "blk":
                lines.append(f"address=/{chunk}/#")
            else:
                lines.append(f"nftset=/{chunk}/4#inet#{TABLE}#d_{t.name}")
    if comp.ru_nets is not None:
        # dnsmasq adds a .ru domain named in a rule to both sets; d_<rule> is checked first in nft, so the rule wins
        lines.append(f"nftset=/{'/'.join(RU_TLDS)}/4#inet#{TABLE}#d_ru")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ sing-box (entry)

def singbox_entry_conf(s: Session, comp: Compiled) -> dict:
    inbounds, outbounds, rules = [], [{"type": "direct", "tag": "direct"}], []
    tcp_proxy = node_settings(s).get("exit_tcp_proxy", True)
    for t in comp.ordered():
        e = t.exit
        if e is None:
            continue
        if exits.is_kernel(e.transport):
            if tcp_proxy:
                # the client's TCP ends here; sing-box opens a new connection with the exit's fwmark, so the
                # routing table for that mark sends it into cxN and the exit NATs it like any other packet
                tag = exits.tag(e.id)
                inbounds.append({"type": "tproxy", "tag": f"in-{tag}", "listen": "127.0.0.1",
                                 "listen_port": exits.tproxy_port(e.id)})
                outbounds.append({"type": "direct", "tag": tag, "routing_mark": int(exits.mark(e.id), 16)})
                rules.append({"inbound": [f"in-{tag}"], "outbound": tag})
            continue
        tag = exits.tag(e.id)
        inbounds.append({"type": "tproxy", "tag": f"in-{tag}", "listen": "127.0.0.1",
                         "listen_port": exits.tproxy_port(e.id)})
        outbounds.append(exits.entry_outbound(e.id, e.transport, e.host, e.port, e.params))
        rules.append({"inbound": [f"in-{tag}"], "outbound": tag})
    # all enabled exits get an outbound so the monitor can test them even when no rule uses them
    used = {o["tag"] for o in outbounds}
    for e in s.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))).all():
        if e.host and not exits.is_kernel(e.transport) and exits.tag(e.id) not in used:
            outbounds.append(exits.entry_outbound(e.id, e.transport, e.host, e.port, e.params))
    # traffic accounting: nft counts the connections sing-box opens to each exit by this mark (traffic.py)
    for o in outbounds:
        if o["type"] != "direct":
            o["routing_mark"] = traffic.acct_mark(int(o["tag"][2:]))
    # local mixed proxy per exit for health checks (127.0.0.1 only)
    for o in list(outbounds):
        if o["type"] == "direct":
            continue  # kernel exits are checked straight from their link address
        eid = int(o["tag"][2:])
        inbounds.append({"type": "mixed", "tag": f"chk-{o['tag']}", "listen": "127.0.0.1",
                         "listen_port": exits.TPROXY_BASE_PORT + 500 + eid})
        rules.append({"inbound": [f"chk-{o['tag']}"], "outbound": o["tag"]})
    return {"log": {"level": "warn"}, "inbounds": inbounds, "outbounds": outbounds,
            "route": {"rules": rules, "final": "direct"}}


def check_proxy_port(exit_id: int) -> int:
    return exits.TPROXY_BASE_PORT + 500 + exit_id


# ------------------------------------------------------------------ AmneziaWG exit links

def links_conf(s: Session) -> list[dict]:
    """Kernel interfaces towards AmneziaWG exits, applied by /usr/local/sbin/cascade-links.
    Every enabled and joined exit gets its link, used by rules or not, so it can be health-checked."""
    q = select(ExitNode).where(ExitNode.enabled.is_(True)).order_by(ExitNode.id)
    return [exits.awg_entry_link(e.id, e.host, e.port, e.params)
            for e in s.scalars(q).all() if e.host and exits.is_kernel(e.transport)]


# ------------------------------------------------------------------ all

def render_all(s: Session) -> dict[str, str]:
    comp = compile_rules(s)
    ss = server_side(s)
    clients = s.scalars(select(Client).where(Client.enabled.is_(True)).order_by(Client.id)).all()
    return {
        "awg": awg.server_conf(ss, [peer_of(c) for c in clients]),
        "links": json.dumps(links_conf(s), indent=2),
        "nft": nft_conf(s, comp),
        "dnsmasq": dnsmasq_conf(s, comp),
        "singbox": json.dumps(singbox_entry_conf(s, comp), indent=2, ensure_ascii=False),
        "_warnings": "\n".join(comp.warnings),
    }
