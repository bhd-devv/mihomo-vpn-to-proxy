import base64
import json
import os
import uuid
from ipaddress import IPv4Address, IPv4Interface

import pytest
from pydantic import SecretStr, ValidationError

os.environ.setdefault("ADMIN_USERNAME", "admin")
os.environ.setdefault("ADMIN_PASSWORD", "admin")
os.environ.setdefault("SECRET_KEY", "x" * 40)

from app.crypto import Cipher  # noqa: E402
from app.mihomo.client import _get_observation, _get_retired_connections  # noqa: E402
from app.mihomo.config import (  # noqa: E402
    MihomoConfigError,
    Socks5Binding,
    WireguardBinding,
    binding_from_dict,
    binding_to_dict,
    render_config,
)
from app.providers import surfshark  # noqa: E402
from app.services import allocate_ports  # noqa: E402

KEY_A = base64.b64encode(bytes(range(1, 33))).decode()
KEY_B = base64.b64encode(bytes(range(33, 65))).decode()


def wg(port: int = 20000, **kw) -> WireguardBinding:
    data = dict(
        proxy_id=uuid.uuid4(),
        listen_port=port,
        username=SecretStr("user"),
        password=SecretStr("pass"),
        endpoint=IPv4Address("185.1.2.3"),
        endpoint_port=51820,
        address=IPv4Interface("10.14.0.2/16"),
        dns=(IPv4Address("162.252.172.57"),),
        private_key=SecretStr(KEY_A),
        public_key=SecretStr(KEY_B),
    )
    data.update(kw)
    return WireguardBinding(**data)


def socks(port: int = 20001, **kw) -> Socks5Binding:
    data = dict(
        proxy_id=uuid.uuid4(),
        listen_port=port,
        username=SecretStr("user"),
        password=SecretStr("pass"),
        server="nl.socks.nordhold.net",
        server_port=1080,
        upstream_username=SecretStr("svc"),
        upstream_password=SecretStr("svcpass"),
    )
    data.update(kw)
    return Socks5Binding(**data)


def test_render_config_is_deterministic_and_reject_only():
    boot, op = uuid.uuid4(), uuid.uuid4()
    bindings = [wg(), socks()]
    first = render_config(bindings, controller_socket="/run/mihomo/x.sock", boot_id=boot, operation_id=op)
    second = render_config(list(reversed(bindings)), controller_socket="/run/mihomo/x.sock", boot_id=boot, operation_id=op)
    assert first.yaml.get_secret_value() == second.yaml.get_secret_value()
    config = json.loads(first.yaml.get_secret_value())
    assert config["rules"] == ["MATCH,REJECT"]
    assert {l["type"] for l in config["listeners"]} == {"mixed"}
    assert all(l["users"] for l in config["listeners"])
    assert config["mixed-port"] == 0 and config["external-controller"] == ""
    kinds = {p["type"] for p in config["proxies"]}
    assert kinds == {"reject", "wireguard", "socks5"}
    assert first.outbound_names == {b.outbound_name for b in bindings}


def test_render_rejects_duplicate_ports():
    with pytest.raises(MihomoConfigError):
        render_config([wg(20000), socks(20000)], controller_socket="/run/m/x.sock", boot_id=uuid.uuid4(), operation_id=uuid.uuid4())


def test_secrets_hidden_from_repr():
    binding = wg()
    assert KEY_A not in repr(binding) and "pass" not in repr(binding)


@pytest.mark.parametrize(
    "override",
    [
        {"private_key": SecretStr("short")},
        {"endpoint": IPv4Address("127.0.0.1")},
        {"username": SecretStr("")},
    ],
)
def test_invalid_wireguard_binding(override):
    with pytest.raises(ValidationError):
        wg(**override)


def test_invalid_socks_server():
    with pytest.raises(ValidationError):
        socks(server="1.2.3.4")


def test_binding_roundtrip():
    for binding in (wg(), socks()):
        restored = binding_from_dict(json.loads(json.dumps(binding_to_dict(binding))))
        assert restored == binding


def test_cipher_roundtrip():
    cipher = Cipher("k" * 40)
    token = cipher.encrypt_json({"a": 1})
    assert cipher.decrypt_json(token) == {"a": 1}
    with pytest.raises(ValueError):
        Cipher("z" * 40).decrypt(token)


def test_allocate_ports():
    assert allocate_ports([20000, 20002], 20000, 20005, 3) == [20001, 20003, 20004]
    assert allocate_ports(range(20000, 20003), 20000, 20002, 1) == []


PROFILE = f"""
[Interface]
Address = 10.14.0.2/16
PrivateKey = {KEY_A}
DNS = 162.252.172.57, 149.154.159.92

[Peer]
PublicKey = {KEY_B}
AllowedIPs = 0.0.0.0/0
Endpoint = nl-ams.prod.surfshark.com:51820
"""


def test_parse_surfshark_profile():
    source = surfshark.parse_source(None, PROFILE)
    assert source.port == 51820
    assert str(source.address) == "10.14.0.2/16"
    assert len(source.dns) == 2
    # clamped key derives a public key
    assert len(source.public_key) == 44


def test_parse_surfshark_key_only():
    source = surfshark.parse_source(KEY_A, None)
    assert source.address == surfshark.DEFAULT_ADDRESS


def test_surfshark_profile_rejects_split_tunnel():
    with pytest.raises(surfshark.SurfsharkError):
        surfshark.parse_source(None, PROFILE.replace("0.0.0.0/0", "10.0.0.0/8"))


def test_surfshark_profile_key_mismatch():
    with pytest.raises(surfshark.SurfsharkError):
        surfshark.parse_source(KEY_B, PROFILE)


def test_parse_catalog():
    raw = json.dumps(
        {
            "version": 4,
            "timestamp": 1764547200,
            "servers": [
                {"vpn": "openvpn", "hostname": "x"},
                {"vpn": "wireguard", "hostname": "nl-ams.prod.surfshark.com", "country": "Netherlands", "city": "Amsterdam", "wgpubkey": KEY_B, "ips": ["5.6.7.9", "5.6.7.8", "10.0.0.1", "5.6.7.8", "2001:db8::1", "junk"]},
                {"vpn": "wireguard", "hostname": "bad host", "country": "X", "wgpubkey": KEY_B},
            ],
        }
    ).encode()
    snapshot = surfshark.parse_catalog(raw)
    assert [p.hostname for p in snapshot.peers] == ["nl-ams.prod.surfshark.com"]
    # Only public IPv4s, deduplicated and sorted.
    peer = snapshot.peers[0]
    assert [str(ip) for ip in peer.ips] == ["5.6.7.8", "5.6.7.9"]
    # Live DNS answers come first, then the rest of the catalog, without duplicates.
    live = (IPv4Address("5.6.7.9"), IPv4Address("1.2.3.4"))
    assert [str(ip) for ip in surfshark.peer_endpoints(peer, live)] == [
        "5.6.7.9",
        "1.2.3.4",
        "5.6.7.8",
    ]


def test_observation_parsing():
    boot, op = uuid.uuid4(), uuid.uuid4()
    pid = uuid.uuid4()
    body = {
        "proxies": {
            f"farm-boot-{boot.hex}": {"type": "Reject"},
            f"farm-apply-{op.hex}": {"type": "Reject"},
            f"farm-wg-{pid.hex}": {"type": "WireGuard"},
            "DIRECT": {"type": "Direct"},
        }
    }
    obs = _get_observation(body)
    assert obs is not None and obs.boot_id == boot and obs.operation_id == op
    assert obs.outbound_names == {f"farm-wg-{pid.hex}"}


def test_retired_connections():
    keep, drop = uuid.uuid4(), uuid.uuid4()
    conn = str(uuid.uuid4())
    body = {
        "connections": [
            {"id": conn, "chains": [f"farm-wg-{drop.hex}"], "metadata": {"inboundName": f"farm-socks-{drop.hex}"}},
            {"id": str(uuid.uuid4()), "chains": [f"farm-wg-{keep.hex}"], "metadata": {}},
        ]
    }
    retired = _get_retired_connections(body, frozenset({f"farm-wg-{keep.hex}"}))
    assert retired == (uuid.UUID(conn),)
