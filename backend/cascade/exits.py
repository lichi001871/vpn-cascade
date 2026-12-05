"""Exit node transports: secrets generation and sing-box config fragments for both ends."""
from __future__ import annotations

import base64
import datetime as dt
import secrets
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID

TRANSPORTS = {
    "vless_reality": "VLESS + Reality (TCP, маскировка под TLS чужого сайта)",
    "hysteria2": "Hysteria2 (QUIC/UDP, для каналов с потерями)",
}
DEFAULT_PORTS = {"vless_reality": 443, "hysteria2": 8443}
TPROXY_BASE_PORT = 12000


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
