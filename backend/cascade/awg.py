"""AmneziaWG 3.1: keys, obfuscation parameters, server/client configs and the Amnezia vpn:// link.

Key names, defaults and the vpn:// layout follow amnezia-vpn/amnezia-client
(client/core/utils/constants/protocolConstants.h, installers/awgInstaller.cpp,
controllers/selfhosted/exportController.cpp) and amneziawg-tools (src/config.c).
Validation mirrors amneziawg-go device/uapi.go: H1..H4 ranges must not overlap,
S1..S4 >= 12 when HeaderProtectionKey is set, Jmin <= Jmax.
"""
from __future__ import annotations

import base64
import json
import secrets
import struct
import zlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL_VERSION = "3.1"
CONTAINER = "amnezia-awg2"  # DockerContainer::Awg2 in the Amnezia client
HEADER_NONCE = 12  # amneziawg-go HeaderCipherNonceSize

# Amnezia client defaults for 3.1 (protocolConstants.h)
DEFAULT_I1 = "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
DEFAULTS_31 = {
    "ContentPaddingAddition": "10-100",
    "RekeyAfterTime": "100-120",
    "RekeyTimeout": "3-7",
    "RejectAfterTime": "150-180",
    "KeepaliveTimeout": "5-15",
    "MaxHandshakeAttempts": "15-20",
    "RandomTrailers": "on",
    "DisableCookies": "on",
}
PERSISTENT_KEEPALIVE = "25-35"
DEFAULT_MTU = "1280"  # recommended for 3.1

# must match on both sides
SHARED_KEYS = ["S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "HeaderProtectionKey", "RandomTrailers"]
# client side only, may differ per device
CLIENT_KEYS = ["Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5", "ContentPaddingAddition"]
# local timers
TIMER_KEYS = ["RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "DisableCookies"]
ORDER = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
         "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
         "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"]
SERVER_SKIP = {"I1", "I2", "I3", "I4", "I5"}  # Amnezia keeps I* only on the client side


# ---------------------------------------------------------------- keys

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def gen_private_key() -> str:
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    return _b64(bytes(raw))


def public_key(private_b64: str) -> str:
    priv = X25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))
    return _b64(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def gen_psk() -> str:
    return _b64(secrets.token_bytes(32))


@dataclass
class KeyPair:
    private: str
    public: str

    @classmethod
    def new(cls) -> "KeyPair":
        p = gen_private_key()
        return cls(p, public_key(p))


# ---------------------------------------------------------------- params

def _range_of(v: str) -> tuple[int, int]:
    v = str(v).strip()
    if "-" in v:
        a, b = v.split("-", 1)
        return int(a), int(b)
    return int(v), int(v)


def gen_params(rng: secrets.SystemRandom | None = None) -> dict[str, str]:
    """Fresh server-wide AWG 3.1 parameter set.

    Amnezia itself uses S1..S4 = 12 and H1..H4 = 1..4 together with header
    protection; we randomise the paddings a little so that all our nodes do not
    share one packet-size fingerprint, staying inside the client's limits
    (S1,S2 <= 150, S3 <= 64; S4 kept small because it is added to every data packet).
    """
    r = rng or secrets.SystemRandom()
    s1 = r.randint(15, 64)
    while True:
        s2 = r.randint(15, 64)
        if s1 + 56 != s2:  # S1 + 56 = S2 recreates the WireGuard size relation
            break
    p = {
        "Jc": str(r.randint(4, 6)),
        "Jmin": "10",
        "Jmax": "50",
        "S1": str(s1),
        "S2": str(s2),
        "S3": str(r.randint(12, 32)),
        "S4": str(r.randint(12, 20)),
        "H1": "1", "H2": "2", "H3": "3", "H4": "4",
        "I1": DEFAULT_I1, "I2": "", "I3": "", "I4": "", "I5": "",
        "HeaderProtectionKey": gen_private_key(),
    }
    p.update(DEFAULTS_31)
    validate_params(p)
    return p


def validate_params(p: dict[str, str]) -> None:
    jmin, jmax = int(p.get("Jmin") or 0), int(p.get("Jmax") or 0)
    if jmin > jmax:
        raise ValueError(f"Jmin ({jmin}) must not be greater than Jmax ({jmax})")
    hs = [_range_of(p[k]) for k in ("H1", "H2", "H3", "H4") if p.get(k)]
    for i, (a1, b1) in enumerate(hs):
        if a1 > b1:
            raise ValueError("wrong H range")
        for a2, b2 in hs[i + 1:]:
            if a1 <= b2 and a2 <= b1:
                raise ValueError("H1..H4 ranges must not overlap")
    if p.get("HeaderProtectionKey"):
        if len(base64.b64decode(p["HeaderProtectionKey"])) != 32:
            raise ValueError("HeaderProtectionKey must be a base64 32-byte key")
        for k in ("S1", "S2", "S3", "S4"):
            if int(p.get(k) or 0) < HEADER_NONCE:
                raise ValueError(f"{k} must be at least {HEADER_NONCE} to use header protection")
    for k in ("S1", "S2", "S3", "S4", "Jc", "Jmin", "Jmax"):
        if p.get(k) and not (0 <= int(p[k]) <= 65535):
            raise ValueError(f"{k} out of range")


def _param_lines(p: dict[str, str], keys: list[str]) -> list[str]:
    return [f"{k} = {p[k]}" for k in keys if str(p.get(k, "")).strip() != ""]


# ---------------------------------------------------------------- configs

@dataclass
class ServerSide:
    private_key: str
    public_key: str
    address: str  # e.g. 10.66.0.1
    cidr: int  # e.g. 24
    port: int
    host: str  # public host/IP clients connect to
    dns: str  # DNS given to clients (the entry node's resolver on awg0)
    params: dict[str, str]
    mtu: str = DEFAULT_MTU


@dataclass
class Peer:
    name: str
    ip: str
    private_key: str
    public_key: str
    psk: str
    overrides: dict[str, str] | None = None


def server_conf(s: ServerSide, peers: list[Peer]) -> str:
    keys = [k for k in ORDER if k not in SERVER_SKIP]
    lines = [
        "# generated by cascade - do not edit, changes are overwritten",
        "[Interface]",
        f"PrivateKey = {s.private_key}",
        f"Address = {s.address}/{s.cidr}",
        f"ListenPort = {s.port}",
        f"MTU = {s.mtu}",
        *_param_lines(s.params, keys),
    ]
    for p in peers:
        lines += ["", f"# {p.name}", "[Peer]", f"PublicKey = {p.public_key}", f"PresharedKey = {p.psk}",
                  f"AllowedIPs = {p.ip}/32"]
    return "\n".join(lines) + "\n"


def client_params(s: ServerSide, peer: Peer) -> dict[str, str]:
    p = dict(s.params)
    for k, v in (peer.overrides or {}).items():
        if k in CLIENT_KEYS:
            p[k] = v
    return p


def client_conf(s: ServerSide, peer: Peer) -> str:
    p = client_params(s, peer)
    lines = [
        "[Interface]",
        f"Address = {peer.ip}/32",
        f"DNS = {s.dns}",
        f"PrivateKey = {peer.private_key}",
        f"MTU = {s.mtu}",
        *_param_lines(p, ORDER),
        "",
        "[Peer]",
        f"PublicKey = {s.public_key}",
        f"PresharedKey = {peer.psk}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {s.host}:{s.port}",
        f"PersistentKeepalive = {PERSISTENT_KEEPALIVE}",
    ]
    return "\n".join(lines) + "\n"


def _q_compress(data: bytes) -> bytes:
    """Qt qCompress(): 4-byte big-endian uncompressed length + zlib stream."""
    return struct.pack(">I", len(data)) + zlib.compress(data, 8)


def _q_uncompress(data: bytes) -> bytes:
    (n,) = struct.unpack(">I", data[:4])
    out = zlib.decompress(data[4:])
    if len(out) != n:
        raise ValueError("length mismatch")
    return out


def amnezia_json(s: ServerSide, peer: Peer, description: str) -> dict:
    p = client_params(s, peer)
    client = {
        "config": client_conf(s, peer),
        "hostName": s.host,
        "port": s.port,
        "client_ip": peer.ip,
        "client_priv_key": peer.private_key,
        "client_pub_key": peer.public_key,
        "server_pub_key": s.public_key,
        "psk_key": peer.psk,
        "clientId": peer.public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keep_alive": PERSISTENT_KEEPALIVE,
        "mtu": s.mtu,
        **{k: p.get(k, "") for k in ORDER},
    }
    server = {
        "port": str(s.port),
        "transport_proto": "udp",
        "protocol_version": PROTOCOL_VERSION,
        "subnet_address": s.address,
        "subnet_cidr": str(s.cidr),
        **{k: s.params.get(k, "") for k in ORDER if s.params.get(k, "") != "" or k.startswith("I")},
        "last_config": json.dumps(client, separators=(",", ":"), ensure_ascii=False),
    }
    return {
        "format_version": 1,
        "description": description,
        "hostName": s.host,
        "containers": [{"container": CONTAINER, "awg": server}],
        "defaultContainer": CONTAINER,
        "dns1": s.dns,
        "dns2": s.dns,
    }


def vpn_link(s: ServerSide, peer: Peer, description: str) -> str:
    raw = json.dumps(amnezia_json(s, peer, description), separators=(",", ":"), ensure_ascii=False).encode()
    b = base64.urlsafe_b64encode(_q_compress(raw)).decode().rstrip("=")
    return "vpn://" + b


def decode_vpn_link(link: str) -> dict:
    b = link.removeprefix("vpn://")
    b += "=" * (-len(b) % 4)
    return json.loads(_q_uncompress(base64.urlsafe_b64decode(b)))
