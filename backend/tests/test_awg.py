import base64

import pytest

from cascade import awg


def server():
    kp = awg.KeyPair.new()
    return awg.ServerSide(private_key=kp.private, public_key=kp.public, address="10.66.0.1", cidr=24, port=51820,
                          host="203.0.113.5", dns="10.66.0.1", params=awg.gen_params())


def peer():
    kp = awg.KeyPair.new()
    return awg.Peer(name="phone", ip="10.66.0.2", private_key=kp.private, public_key=kp.public, psk=awg.gen_psk())


def test_keys_are_wireguard_compatible():
    kp = awg.KeyPair.new()
    raw = base64.b64decode(kp.private)
    assert len(raw) == 32 and raw[0] & 7 == 0 and raw[31] & 128 == 0 and raw[31] & 64
    assert awg.public_key(kp.private) == kp.public


def test_params_31_valid_and_complete():
    for _ in range(200):
        p = awg.gen_params()
        awg.validate_params(p)
        assert int(p["S1"]) + 56 != int(p["S2"])
        for k in ("HeaderProtectionKey", "RandomTrailers", "DisableCookies", "ContentPaddingAddition", "I1"):
            assert p[k]


@pytest.mark.parametrize("bad", [
    {"H1": "1-10", "H2": "5-20"},
    {"Jmin": "60", "Jmax": "50"},
    {"S3": "8"},
    {"HeaderProtectionKey": base64.b64encode(b"x" * 16).decode()},
])
def test_validation_rejects(bad):
    p = awg.gen_params()
    p.update(bad)
    with pytest.raises(ValueError):
        awg.validate_params(p)


def test_server_conf_has_no_I_and_has_peers():
    s, pe = server(), peer()
    conf = awg.server_conf(s, [pe])
    assert "I1 =" not in conf
    assert "HeaderProtectionKey = " + s.params["HeaderProtectionKey"] in conf
    assert f"PublicKey = {pe.public_key}" in conf and "AllowedIPs = 10.66.0.2/32" in conf


def test_client_conf_shared_params_match_server():
    s, pe = server(), peer()
    pe.overrides = {"Jc": "9", "S1": "99"}  # S1 is shared: override must be ignored
    conf = awg.client_conf(s, pe)
    vals = dict(line.split(" = ", 1) for line in conf.splitlines() if " = " in line)
    for k in awg.SHARED_KEYS:
        assert vals[k] == s.params[k]
    assert vals["Jc"] == "9"
    assert vals["Endpoint"] == "203.0.113.5:51820"
    assert vals["PersistentKeepalive"] == "25-35"


def test_vpn_link_roundtrip_and_layout():
    s, pe = server(), peer()
    link = awg.vpn_link(s, pe, "phone")
    assert link.startswith("vpn://") and "=" not in link
    data = awg.decode_vpn_link(link)
    assert data["defaultContainer"] == "amnezia-awg2"
    c = data["containers"][0]
    assert c["container"] == "amnezia-awg2"
    a = c["awg"]
    assert a["protocol_version"] == "3.1" and a["port"] == "51820"
    import json

    last = json.loads(a["last_config"])
    assert last["client_ip"] == "10.66.0.2" and last["hostName"] == "203.0.113.5"
    assert last["HeaderProtectionKey"] == s.params["HeaderProtectionKey"]
    assert "[Interface]" in last["config"]
