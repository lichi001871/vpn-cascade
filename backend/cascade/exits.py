"""Exit node transports: secrets generation and sing-box config fragments for both ends."""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import secrets
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID

from . import awg

TRANSPORTS = {
    "vless_reality": "VLESS + Reality (TCP, маскировка под TLS чужого сайта)",
    "hysteria2": "Hysteria2 (QUIC/UDP, для каналов с потерями)",
    "amneziawg": "AmneziaWG 3.1 (UDP, через ядро — самый быстрый)",
    "xray": "Готовый сервер Xray по ключу vpn:// из AmneziaVPN или ссылке (vless://, vmess://, trojan://, ss://, hysteria2://)",
    "amneziawg_import": "Готовый сервер AmneziaWG / WireGuard по ключу vpn:// или конфигу",
    "router": "Роутер с WireGuard (Keenetic, Netcraze и др.): роутер сам подключается ко входу",
}
# exits that are not installed by us: a ready server connected by its client link / config
EXTERNAL_TRANSPORTS = {"xray", "amneziawg_import"}
DEFAULT_PORTS = {"vless_reality": 443, "hysteria2": 8443}  # amneziawg: random, see default_port()
TPROXY_BASE_PORT = 12000

# AmneziaWG exits do not go through sing-box: each one is a kernel interface cx<N> on the entry node.
# Traffic for the exit is marked in nftables and routed by its own table; a /30 per exit links both ends.
KERNEL_TRANSPORTS = {"amneziawg", "amneziawg_import", "router"}
# a router dials in itself: the entry listens, the router's address is not needed (CGNAT, dynamic IP are fine)
ROUTER = "router"
ROUTER_HOST = "роутер"  # stored in ExitNode.host: the exit is "connected" as soon as it is created
LINK_NET = ipaddress.ip_network("10.67.0.0/16")
LINK_MTU = 1340  # inner 1280 from clients + AWG overhead and padding stays under 1500 outside
MARK_BASE = 0x1000
TABLE_BASE = 1000
RULE_PREF_MARK = 1000  # ip rule priorities: fwmark rules 1000+N, source rules 3000+N
RULE_PREF_SRC = 3000


def is_kernel(transport: str) -> bool:
    return transport in KERNEL_TRANSPORTS


def is_external(transport: str) -> bool:
    return transport in EXTERNAL_TRANSPORTS


def is_router(transport: str) -> bool:
    return transport == ROUTER


def installable(transport: str) -> bool:
    """Exits that our install.sh sets up (SSH install, join command)."""
    return not (is_external(transport) or is_router(transport))


class ExternalError(ValueError):
    pass


def external_params(transport: str, text: str) -> tuple[dict, str, int, str]:
    """Ready server: client link/config -> (params, server host, server port, short description)."""
    text = (text or "").strip()
    if transport == "xray":
        from . import xraylink

        try:
            ob, _ = xraylink.parse(text)
        except xraylink.LinkError as e:
            raise ExternalError(str(e)) from None
        return {"link": text, "outbound": ob}, ob["server"], ob["server_port"], xraylink.summary(ob)
    if transport == "amneziawg_import":
        from . import awgimport

        try:
            r = awgimport.parse(text)
        except awgimport.ImportError_ as e:
            raise ExternalError(str(e)) from None
        return ({"link": text, "import": {"conf": r["conf"], "address": r["address"]}, "summary": r["summary"]},
                r["host"], r["port"], r["summary"])
    raise ExternalError(f"неизвестный транспорт {transport}")


def ready_transport(transport: str, text: str) -> str:
    """A vpn:// key decides itself whether it is an Xray or an AmneziaWG server,
    whichever of the two «ready server» kinds was picked in the form."""
    if transport in EXTERNAL_TRANSPORTS:
        from .xraylink import key_kind

        return key_kind(text or "") or transport
    return transport


def entry_src(e) -> str:
    """Source address on the entry that routes into a kernel exit's table (for health checks)."""
    imp = (e.params or {}).get("import")
    return imp["address"] if imp else link_addrs(e.id)[2]


def default_port(transport: str) -> int:
    if transport in ("amneziawg", ROUTER):
        return secrets.SystemRandom().randint(20000, 60000)
    return DEFAULT_PORTS.get(transport, 443)


def iface(exit_id: int) -> str:
    return f"cx{exit_id}"


def mark(exit_id: int) -> str:
    return hex(MARK_BASE + exit_id)


def table(exit_id: int) -> int:
    return TABLE_BASE + exit_id


def link_addrs(exit_id: int) -> tuple[ipaddress.IPv4Network, str, str]:
    """-> (/30 network, exit side address, entry side address)"""
    net = ipaddress.ip_network(f"{LINK_NET.network_address + 4 * exit_id}/30")
    return net, str(net.network_address + 1), str(net.network_address + 2)


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def reality_keypair() -> tuple[str, str]:
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64url(priv), _b64url(pub)


def self_signed(cn: str) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode(),
    )


def gen_params(transport: str, sni: str = "") -> dict:
    p: dict = {"agent_secret": secrets.token_urlsafe(32)}
    if transport == "vless_reality":
        priv, pub = reality_keypair()
        p.update(uuid=str(uuid.uuid4()), private_key=priv, public_key=pub, short_id=secrets.token_hex(8),
                 sni=sni or "www.microsoft.com")
    elif transport == "amneziawg":
        e, x = awg.KeyPair.new(), awg.KeyPair.new()
        p.update(entry_private=e.private, entry_public=e.public, exit_private=x.private, exit_public=x.public,
                 psk=awg.gen_psk(), awg=awg.gen_params())
    elif transport == ROUTER:
        e, x = awg.KeyPair.new(), awg.KeyPair.new()
        p.update(entry_private=e.private, entry_public=e.public, router_private=x.private, router_public=x.public,
                 psk=awg.gen_psk(), awg=router_awg_params())
    elif transport in EXTERNAL_TRANSPORTS:
        pass  # filled from the link / config: see external_params()
    elif transport == "hysteria2":
        name = sni or "www.bing.com"
        cert, key = self_signed(name)
        p.update(password=secrets.token_urlsafe(24), obfs_password=secrets.token_urlsafe(16), sni=name,
                 cert_pem=cert, key_pem=key)
    else:
        raise ValueError(f"unknown transport {transport}")
    return p


def tag(exit_id: int) -> str:
    return f"ex{exit_id}"


def tproxy_port(exit_id: int) -> int:
    return TPROXY_BASE_PORT + exit_id


def entry_outbound(exit_id: int, transport: str, host: str, port: int, p: dict) -> dict:
    """Outbound on the entry node towards an exit."""
    if transport == "xray":
        return {**p["outbound"], "tag": tag(exit_id)}
    if transport == "vless_reality":
        return {
            "type": "vless", "tag": tag(exit_id), "server": host, "server_port": port,
            "uuid": p["uuid"], "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
            "tls": {
                "enabled": True, "server_name": p["sni"],
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": p["public_key"], "short_id": p["short_id"]},
            },
        }
    if transport == "hysteria2":
        return {
            "type": "hysteria2", "tag": tag(exit_id), "server": host, "server_port": port,
            "password": p["password"],
            "obfs": {"type": "salamander", "password": p["obfs_password"]},
            "tls": {"enabled": True, "server_name": p["sni"], "certificate": [p["cert_pem"]]},
        }
    raise ValueError(transport)


def exit_singbox_config(transport: str, port: int, p: dict) -> dict:
    """Complete sing-box config for the exit node itself."""
    if transport == "vless_reality":
        inbound = {
            "type": "vless", "tag": "in", "listen": "::", "listen_port": port,
            "users": [{"uuid": p["uuid"], "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True, "server_name": p["sni"],
                "reality": {
                    "enabled": True,
                    "handshake": {"server": p["sni"], "server_port": 443},
                    "private_key": p["private_key"],
                    "short_id": [p["short_id"]],
                },
            },
        }
    elif transport == "hysteria2":
        inbound = {
            "type": "hysteria2", "tag": "in", "listen": "::", "listen_port": port,
            "users": [{"password": p["password"]}],
            "obfs": {"type": "salamander", "password": p["obfs_password"]},
            "tls": {"enabled": True, "server_name": p["sni"], "certificate": [p["cert_pem"]], "key": [p["key_pem"]]},
        }
    else:
        raise ValueError(transport)
    return {
        "log": {"level": "warn"},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }


# ------------------------------------------------------------------ AmneziaWG exits

def awg_entry_link(exit_id: int, host: str, port: int, p: dict) -> dict:
    """Entry side of an AmneziaWG exit: interface settings + `awg setconf` text (the entry initiates)."""
    if p.get("router_public"):  # a router dials in: the entry listens on its own port, no endpoint
        net, _, entry_ip = link_addrs(exit_id)
        conf = "\n".join([
            "[Interface]",
            f"PrivateKey = {p['entry_private']}",
            f"ListenPort = {port}",
            *awg._param_lines(p.get("awg") or {}, ROUTER_AWG_KEYS),
            "",
            "[Peer]",
            f"PublicKey = {p['router_public']}",
            f"PresharedKey = {p['psk']}",
            "AllowedIPs = 0.0.0.0/0",
        ]) + "\n"
        return {"id": exit_id, "iface": iface(exit_id), "address": f"{entry_ip}/{net.prefixlen}", "src": entry_ip,
                "mtu": LINK_MTU, "table": table(exit_id), "mark": mark(exit_id), "listen_port": port,
                "pref_mark": RULE_PREF_MARK + exit_id, "pref_src": RULE_PREF_SRC + exit_id, "conf": conf}
    if p.get("import"):  # ready server: the entry is its client with the address the server gave
        a = p["import"]["address"]
        return {"id": exit_id, "iface": iface(exit_id), "address": f"{a}/32", "src": a,
                "mtu": LINK_MTU, "table": table(exit_id), "mark": mark(exit_id),
                "pref_mark": RULE_PREF_MARK + exit_id, "pref_src": RULE_PREF_SRC + exit_id,
                "conf": p["import"]["conf"]}
    net, _, entry_ip = link_addrs(exit_id)
    conf = "\n".join([
        "[Interface]",
        f"PrivateKey = {p['entry_private']}",
        *awg._param_lines(p["awg"], awg.ORDER),
        "",
        "[Peer]",
        f"PublicKey = {p['exit_public']}",
        f"PresharedKey = {p['psk']}",
        "AllowedIPs = 0.0.0.0/0",
        f"Endpoint = {host}:{port}",
        f"PersistentKeepalive = {awg.PERSISTENT_KEEPALIVE}",
    ]) + "\n"
    return {"id": exit_id, "iface": iface(exit_id), "address": f"{entry_ip}/{net.prefixlen}", "src": entry_ip,
            "mtu": LINK_MTU, "table": table(exit_id), "mark": mark(exit_id),
            "pref_mark": RULE_PREF_MARK + exit_id, "pref_src": RULE_PREF_SRC + exit_id, "conf": conf}


def awg_exit_conf(exit_id: int, port: int, p: dict) -> str:
    """awg-quick config for the exit node itself (interface awg0). NAT rules come from /etc/cascade-exit/nat.nft."""
    net, exit_ip, entry_ip = link_addrs(exit_id)
    keys = [k for k in awg.ORDER if k not in awg.SERVER_SKIP]
    return "\n".join([
        "# generated by cascade entry node - reinstall the exit to change",
        "[Interface]",
        f"PrivateKey = {p['exit_private']}",
        f"Address = {exit_ip}/{net.prefixlen}",
        f"ListenPort = {port}",
        f"MTU = {LINK_MTU}",
        *awg._param_lines(p["awg"], keys),
        "PostUp = nft -f /etc/cascade-exit/nat.nft",
        "PostDown = nft delete table ip cascade_exit",
        "",
        "[Peer]",
        f"PublicKey = {p['entry_public']}",
        f"PresharedKey = {p['psk']}",
        f"AllowedIPs = {entry_ip}/32",
    ]) + "\n"


# ------------------------------------------------------------------ router exits

# AmneziaWG 1.0 parameters: what router firmwares support (KeeneticOS 4.2+ «ASC»), no I1-I5/S3/S4
ROUTER_AWG_KEYS = ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"]


def router_awg_params() -> dict[str, str]:
    r = secrets.SystemRandom()
    s1 = r.randint(15, 150)
    while True:
        s2 = r.randint(15, 150)
        if s1 + 56 != s2:
            break
    hs: set[int] = set()
    while len(hs) < 4:
        hs.add(r.randint(5, 2**31 - 1))
    h = sorted(hs)
    r.shuffle(h)
    return {"Jc": str(r.randint(3, 6)), "Jmin": "10", "Jmax": "50", "S1": str(s1), "S2": str(s2),
            "H1": str(h[0]), "H2": str(h[1]), "H3": str(h[2]), "H4": str(h[3])}


def router_conf(exit_id: int, entry_host: str, port: int, p: dict) -> str:
    """WireGuard client config for the router («Загрузить из файла» in Keenetic / Netcraze)."""
    net, router_ip, entry_ip = link_addrs(exit_id)
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {p['router_private']}",
        f"Address = {router_ip}/{net.prefixlen}",
        f"MTU = {LINK_MTU}",
        *awg._param_lines(p.get("awg") or {}, ROUTER_AWG_KEYS),
        "",
        "[Peer]",
        f"PublicKey = {p['entry_public']}",
        f"PresharedKey = {p['psk']}",
        f"AllowedIPs = {entry_ip}/32",
        f"Endpoint = {entry_host}:{port}",
        "PersistentKeepalive = 25",  # a plain number: router firmwares do not take AmneziaWG 3.1 ranges
    ]) + "\n"
