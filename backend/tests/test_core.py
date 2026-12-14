import base64
import json
import os
import uuid
from datetime import UTC, datetime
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
from app.providers import nordlynx, nordvpn, surfshark  # noqa: E402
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


def test_parse_api_merges_gluetun_ips():
    gluetun = surfshark.SurfsharkSnapshot(
        datetime(2026, 11, 1, tzinfo=UTC),
        (
            surfshark.SurfsharkPeer(
                "ua-iev.prod.surfshark.com", "Ukraine", "Kyiv", KEY_B, (IPv4Address("5.6.7.8"),)
            ),
        ),
    )
    generic = [
        {"connectionName": "ua-iev.prod.surfshark.com", "country": "Ukraine",
         "location": "Kyiv", "pubKey": KEY_B, "load": 16, "tags": ["p2p"]},
        {"connectionName": "al-tia.prod.surfshark.com", "country": "Albania",
         "location": "Tirana", "pubKey": KEY_B, "load": 19, "tags": ["virtual"]},
        {"connectionName": "xx-mp001.prod.surfshark.com", "country": "X", "pubKey": None},
        {"connectionName": "evil.example.com", "country": "X", "pubKey": KEY_B},
    ]
    static = [{"connectionName": "de-fra-st001.prod.surfshark.com", "country": "Germany",
               "location": "Frankfurt", "pubKey": KEY_B, "load": 500}]
    now = datetime(2026, 12, 4, tzinfo=UTC)
    snapshot = surfshark.parse_api([generic, static], gluetun, now)
    assert snapshot.source == "surfshark" and snapshot.updated_at == now
    peers = {p.hostname: p for p in snapshot.peers}
    assert set(peers) == {
        "ua-iev.prod.surfshark.com",
        "al-tia.prod.surfshark.com",
        "de-fra-st001.prod.surfshark.com",
    }
    assert peers["ua-iev.prod.surfshark.com"].ips == (IPv4Address("5.6.7.8"),)
    assert peers["ua-iev.prod.surfshark.com"].load == 16
    assert peers["al-tia.prod.surfshark.com"].virtual
    assert peers["al-tia.prod.surfshark.com"].ips == ()
    assert peers["de-fra-st001.prod.surfshark.com"].load is None  # out of range
    with pytest.raises(ValueError):
        surfshark.parse_api([{"not": "a list"}], None, now)


def test_parse_nord_api():
    def row(host, status="online", tech="socks", load=5, country="United States", city="Chicago"):
        return {
            "hostname": host, "status": status, "load": load,
            "technologies": [{"identifier": tech, "pivot": {"status": "online"}}],
            "locations": [{"country": {"name": country, "city": {"name": city}}}],
        }

    raw = json.dumps([
        row("socks-us34.nordvpn.com", load=3),
        row("socks-us35.nordvpn.com", status="offline"),
        row("us1234.nordvpn.com"),
        row("socks-nl1.nordvpn.com", tech="openvpn_udp"),
        row("socks-se8.nordvpn.com", load=900, country="Sweden", city="Stockholm"),
        row("evil.example.com"),
    ]).encode()
    now = datetime(2026, 12, 4, tzinfo=UTC)
    snapshot = nordvpn.parse_api(raw, now)
    assert snapshot.source == "nordvpn"
    assert [(s.hostname, s.country, s.city, s.load) for s in snapshot.servers] == [
        ("socks-se8.nordvpn.com", "Sweden", "Stockholm", None),
        ("socks-us34.nordvpn.com", "United States", "Chicago", 3),
    ]
    with pytest.raises(ValueError):
        nordvpn.parse_api(b"[]", now)
    assert nordvpn.NordCatalog().snapshot.source == "builtin"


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


# ---------------------------------------------------------------- self-healing


def _manager():
    from app.config import get_settings
    from app.services import ProxyManager

    return ProxyManager(get_settings())


def _row(manager, binding, **kw):
    from app.db import Proxy

    data = dict(
        id=binding.proxy_id,
        source_id=uuid.uuid4(),
        provider="surfshark" if binding.kind == "wireguard" else "nordvpn",
        name="",
        server="",
        endpoint="",
        country="Ukraine",
        city="Kyiv",
        port=binding.listen_port,
        username="user",
        password=manager.cipher.encrypt("pass"),
        binding=manager.cipher.encrypt_json(binding_to_dict(binding)),
        status="failed",
        failures=2,
        moves=0,
        last_ok_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    data.update(kw)
    return Proxy(**data)


def test_record_counts_failures_and_resets_on_success():
    from app.mihomo.probe import ProbeResult
    from app.services import _due

    manager = _manager()
    row = _row(manager, wg(), failures=0, moves=1, last_ok_at=None, status="pending")
    manager._record(row, ProbeResult(None, None, "Timed out"), outage=False)
    assert (row.status, row.failures) == ("failed", 1)
    assert "did not help" in row.error  # it was already moved once
    manager._record(row, ProbeResult(None, None, "Timed out"), outage=True)
    assert row.failures == 1 and "not moving" in row.error
    assert not _due(row, row.checked_at.replace(year=2000))  # re-checked too recently
    assert _due(row, row.checked_at)
    manager._record(row, ProbeResult("1.2.3.4", 50, None), outage=False)
    assert (row.status, row.failures, row.moves, row.error) == ("ready", 0, 0, None)
    assert row.last_ok_at == row.checked_at


async def test_move_surfshark_keeps_login_and_prefers_same_location(monkeypatch):
    from app.db import Source

    async def no_dns(hostname):
        return ()

    monkeypatch.setattr(surfshark, "resolve_peer", no_dns)
    manager = _manager()
    kyiv = surfshark.SurfsharkPeer(
        "ua-iev.prod.surfshark.com",
        "Ukraine",
        "Kyiv",
        KEY_B,
        (IPv4Address("185.1.2.3"), IPv4Address("185.1.2.4")),
        load=90,
    )
    other = surfshark.SurfsharkPeer(
        "ua-xxx.prod.surfshark.com", "Ukraine", "Lviv", KEY_A, (IPv4Address("185.9.9.9"),), load=1
    )
    manager.catalog._snapshot = surfshark.SurfsharkSnapshot(
        datetime.now(UTC), (kyiv, other), "surfshark"
    )
    source = Source(id=uuid.uuid4(), provider="surfshark", name="S", secret="", fingerprint="f")
    binding = wg(endpoint=IPv4Address("185.1.2.3"))
    row = _row(
        manager,
        binding,
        source_id=source.id,
        server=kyiv.hostname,
        endpoint="185.1.2.3",
        name="S · ua-iev 185.1.2.3",
    )
    assert await manager._move(row, source, {"185.1.2.3"})
    assert (row.server, row.endpoint, row.status, row.moves) == (kyiv.hostname, "185.1.2.4", "pending", 1)
    assert row.name == "S · ua-iev 185.1.2.4"
    moved = binding_from_dict(manager.cipher.decrypt_json(row.binding))
    assert str(moved.endpoint) == "185.1.2.4"
    assert moved.listen_port == binding.listen_port
    assert moved.username.get_secret_value() == "user"
    # Same location full: the least loaded other location, with its own server key.
    assert await manager._move(row, source, {"185.1.2.3", "185.1.2.4"})
    moved = binding_from_dict(manager.cipher.decrypt_json(row.binding))
    assert (row.server, row.city, moved.public_key.get_secret_value()) == (other.hostname, "Lviv", KEY_A)
    assert not await manager._move(row, source, {"185.1.2.3", "185.1.2.4", "185.9.9.9"})


async def test_move_nord_prefers_same_city_then_load():
    from app.db import Source

    manager = _manager()
    servers = (
        nordvpn.NordServer("socks-us1.nordvpn.com", "United States", "Chicago", load=50),
        nordvpn.NordServer("socks-us2.nordvpn.com", "United States", "Chicago", load=10),
        nordvpn.NordServer("socks-us3.nordvpn.com", "United States", "Dallas", load=1),
    )
    manager.nord_catalog._snapshot = nordvpn.NordSnapshot(datetime.now(UTC), servers, "nordvpn")
    source = Source(id=uuid.uuid4(), provider="nordvpn", name="N", secret="", fingerprint="f")
    row = _row(
        manager,
        socks(server="socks-us1.nordvpn.com"),
        source_id=source.id,
        server="socks-us1.nordvpn.com",
        country="United States",
        city="Chicago",
    )
    assert await manager._move(row, source, {"socks-us1.nordvpn.com"})
    assert row.server == "socks-us2.nordvpn.com"
    moved = binding_from_dict(manager.cipher.decrypt_json(row.binding))
    assert moved.server == "socks-us2.nordvpn.com"
    assert moved.upstream_username.get_secret_value() == "svc"
    assert await manager._move(row, source, {"socks-us1.nordvpn.com", "socks-us2.nordvpn.com"})
    assert (row.server, row.city) == ("socks-us3.nordvpn.com", "Dallas")


def test_schedule_staggers_new_proxies():
    from datetime import timedelta

    from app.services import utcnow

    manager = _manager()
    new = [_row(manager, wg(20000 + i), status="pending", activate_at=None) for i in range(4)]
    manager._schedule([], new)
    times = [p.activate_at for p in new]
    assert all(p.status == "queued" for p in new)
    assert abs((times[0] - utcnow()).total_seconds()) < 2  # the first goes live at once
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
    assert all(5 <= g <= 30 for g in gaps)
    # A later batch queues after the last scheduled proxy.
    later = [_row(manager, wg(20010), activate_at=None)]
    manager._schedule(new, later)
    assert 5 <= (later[0].activate_at - times[-1]).total_seconds() <= 30
    # Long after the last activation a new proxy starts right away.
    old = [_row(manager, wg(20020), activate_at=utcnow() - timedelta(hours=1))]
    fresh = [_row(manager, wg(20021), activate_at=None)]
    manager._schedule(old, fresh)
    assert abs((fresh[0].activate_at - utcnow()).total_seconds()) < 2


def test_record_reports_recovery_and_ip_change():
    from app.mihomo.probe import ProbeResult

    manager = _manager()
    row = _row(manager, wg(), status="ready", failures=0, last_exit_ip="1.1.1.1")
    events = manager._record(row, ProbeResult("1.1.1.1", 50, None), outage=False)
    assert events == []
    events = manager._record(row, ProbeResult("2.2.2.2", 50, None), outage=False)
    assert [(e.kind, json.loads(e.data)) for e in events] == [
        ("ip_changed", {"old": "1.1.1.1", "new": "2.2.2.2"})
    ]
    # A single failed check is not reported; coming back after a reported outage is.
    assert manager._record(row, ProbeResult(None, None, "Timed out"), outage=False) == []
    assert manager._record(row, ProbeResult("2.2.2.2", 50, None), outage=False) == []
    row.status, row.failures = "failed", 2
    events = manager._record(row, ProbeResult("2.2.2.2", 50, None), outage=False)
    assert [e.kind for e in events] == ["recovered"]
    assert events[0].proxy_id == row.id


def test_down_event_reasons():
    manager = _manager()
    row = _row(manager, wg(), server="ua-iev", endpoint="185.1.2.4", name="S · ua-iev")
    moved = manager._down_event(row, ("ua-iev", "185.1.2.3", "Timed out"))
    assert moved.kind == "moved" and moved.proxy_name == "S · ua-iev"
    assert json.loads(moved.data) == {
        "from_server": "ua-iev",
        "from_endpoint": "185.1.2.3",
        "to_server": "ua-iev",
        "to_endpoint": "185.1.2.4",
        "error": "Timed out",
    }
    assert json.loads(manager._down_event(row, None).data)["reason"] == "moves_exhausted"
    row.error = "Timed out. No other free server in Ukraine."
    assert json.loads(manager._down_event(row, None).data)["reason"] == "no_free_server"
    row.last_ok_at = None
    assert json.loads(manager._down_event(row, None).data)["reason"] == "never_worked"


def test_outage_reported_once_until_it_ends():
    from app.mihomo.probe import ProbeResult

    manager = _manager()
    dead = [ProbeResult(None, None, "Timed out")] * 3
    assert [e.kind for e in manager._outage_events(dead, True, 3)] == ["outage"]
    assert manager._outage_events(dead, True, 3) == []
    assert manager._outage_events(dead, False, 3) == []  # nothing works yet
    alive = [ProbeResult("1.2.3.4", 50, None)]
    assert [e.kind for e in manager._outage_events(alive, False, 1)] == ["outage_over"]
    assert manager._outage_events(alive, False, 1) == []


def test_port_range_is_capped_at_50() -> None:
    import pytest
    from pydantic import ValidationError

    from app.config import Settings

    base = dict(admin_username="a", admin_password="b", secret_key="x" * 32)
    ok = Settings(**base, port_range_start=20000, port_range_end=20049)
    assert ok.port_range_end - ok.port_range_start + 1 == 50
    with pytest.raises(ValidationError, match="at most 50"):
        Settings(**base, port_range_start=20000, port_range_end=20050)


def _lynx_row(host, ip, key=KEY_B, status="online", tech_status="online", load=5,
              country="Germany", city="Frankfurt"):
    return {
        "hostname": host, "station": ip, "status": status, "load": load,
        "technologies": [
            {"identifier": "openvpn_udp", "metadata": [], "pivot": {"status": "online"}},
            {"identifier": "wireguard_udp", "pivot": {"status": tech_status},
             "metadata": [{"name": "public_key", "value": key}]},
        ],
        "locations": [{"country": {"name": country, "city": {"name": city}}}],
    }


def test_parse_nordlynx_api():
    raw = json.dumps([
        _lynx_row("de1.nordvpn.com", "185.1.1.1", load=7),
        _lynx_row("de2.nordvpn.com", "185.1.1.2", status="offline"),
        _lynx_row("de3.nordvpn.com", "185.1.1.3", tech_status="offline"),
        _lynx_row("de4.nordvpn.com", "185.1.1.4", key="not-a-key"),
        _lynx_row("de5.nordvpn.com", "10.0.0.5"),
        _lynx_row("de-onion1.nordvpn.com", "185.1.1.6"),
        _lynx_row("evil.example.com", "185.1.1.7"),
        _lynx_row("us-ca9.nordvpn.com", "185.1.1.8", country="United States", city="Los Angeles"),
    ]).encode()
    snapshot = nordlynx.parse_api(raw, datetime(2026, 12, 14, tzinfo=UTC))
    assert [(s.hostname, str(s.ip), s.city, s.load) for s in snapshot.servers] == [
        ("de1.nordvpn.com", "185.1.1.1", "Frankfurt", 7),
        ("us-ca9.nordvpn.com", "185.1.1.8", "Los Angeles", 5),
    ]
    assert snapshot.servers[0].public_key == KEY_B
    with pytest.raises(ValueError):
        nordlynx.parse_api(b"[]", datetime.now(UTC))
    with pytest.raises(nordlynx.NordLynxError):
        nordlynx.NordLynxCatalog().require()


async def test_nordlynx_source_from_key_or_token(monkeypatch):
    assert await nordlynx.parse_source(None, f" {KEY_A} ") == {"private_key": KEY_A}
    seen = []

    async def fake_fetch(token):
        seen.append(token)
        return KEY_B

    monkeypatch.setattr(nordlynx, "fetch_private_key", fake_fetch)
    assert await nordlynx.parse_source("a" * 64, None) == {"private_key": KEY_B}
    assert seen == ["a" * 64]
    for token, key in ((None, None), ("bad token!", None), (None, "short")):
        with pytest.raises(nordlynx.NordLynxError):
            await nordlynx.parse_source(token, key)


class _FakeSession:
    def __init__(self):
        self.added = []

    def add(self, obj):
        self.added.append(obj)


def _lynx(host, ip, city, load, key=KEY_B):
    return nordlynx.NordLynxServer(host, IPv4Address(ip), key, "Germany", city, load=load)


def test_create_nordlynx_spreads_cities_and_skips_used():
    from app.db import Source

    manager = _manager()
    manager.nordlynx_catalog._snapshot = nordlynx.NordLynxSnapshot(
        datetime.now(UTC),
        (
            _lynx("de1.nordvpn.com", "185.1.1.1", "Frankfurt", 1),
            _lynx("de2.nordvpn.com", "185.1.1.2", "Frankfurt", 2),
            _lynx("de3.nordvpn.com", "185.1.1.3", "Berlin", 50),
            _lynx("de4.nordvpn.com", "185.1.1.4", "Frankfurt", 0),
        ),
    )
    source = Source(id=uuid.uuid4(), provider="nordvpn_wg", name="L", secret="", fingerprint="f")
    session = _FakeSession()
    result = manager._create_nordlynx(
        session, source, {"private_key": KEY_A}, {"185.1.1.4"}, "germany", 3, [20000, 20001, 20002]
    )
    assert len(result.created) == 3 and not result.failed
    assert [(p.server, p.endpoint) for p in session.added] == [
        ("de1.nordvpn.com", "185.1.1.1"),
        ("de3.nordvpn.com", "185.1.1.3"),
        ("de2.nordvpn.com", "185.1.1.2"),
    ]
    binding = binding_from_dict(manager.cipher.decrypt_json(session.added[0].binding))
    assert isinstance(binding, WireguardBinding)
    assert binding.private_key.get_secret_value() == KEY_A
    assert binding.address == nordlynx.ADDRESS and binding.endpoint_port == 51820
    more = manager._create_nordlynx(
        _FakeSession(), source, {"private_key": KEY_A}, {"185.1.1.1", "185.1.1.2", "185.1.1.3",
                                                       "185.1.1.4"}, "Germany", 1, [20003]
    )
    assert more.failed == ["not enough unused NordVPN servers in this country"]


async def test_move_nordlynx_prefers_same_city():
    from app.db import Source

    manager = _manager()
    manager.nordlynx_catalog._snapshot = nordlynx.NordLynxSnapshot(
        datetime.now(UTC),
        (
            _lynx("de1.nordvpn.com", "185.1.1.1", "Frankfurt", 1),
            _lynx("de2.nordvpn.com", "185.1.1.2", "Frankfurt", 90, key=KEY_A),
            _lynx("de3.nordvpn.com", "185.1.1.3", "Berlin", 0),
        ),
    )
    source = Source(id=uuid.uuid4(), provider="nordvpn_wg", name="L", secret="", fingerprint="f")
    binding = wg(endpoint=IPv4Address("185.1.1.1"), address=nordlynx.ADDRESS, dns=nordlynx.DNS)
    row = _row(
        manager, binding, provider="nordvpn_wg", source_id=source.id, server="de1.nordvpn.com",
        endpoint="185.1.1.1", country="Germany", city="Frankfurt",
    )
    assert await manager._move(row, source, {"185.1.1.1"})
    moved = binding_from_dict(manager.cipher.decrypt_json(row.binding))
    assert (row.server, row.endpoint) == ("de2.nordvpn.com", "185.1.1.2")
    assert str(moved.endpoint) == "185.1.1.2"
    assert moved.public_key.get_secret_value() == KEY_A
    assert moved.private_key.get_secret_value() == KEY_A
    assert moved.listen_port == binding.listen_port
    assert await manager._move(row, source, {"185.1.1.1", "185.1.1.2"})
    assert (row.server, row.city) == ("de3.nordvpn.com", "Berlin")


class _FakeRuntime:
    def __init__(self, boot, running=frozenset()):
        self.boot, self.running = boot, running

    def boot_id(self):
        return self.boot

    async def running_outbounds(self, boot):
        return self.running


async def test_restore_after_mihomo_start_is_one_by_one():
    from datetime import timedelta

    manager = _manager()
    manager.runtime = _FakeRuntime(uuid.uuid4())
    decoded = {b.proxy_id: b for b in (wg(20000 + i) for i in range(3))}
    ids = list(decoded)
    now = datetime(2026, 12, 14, tzinfo=UTC)
    assert await manager._live_set(decoded, set(), now) == {ids[0]}
    pause = (manager._restore_at - now).total_seconds()
    assert 3 <= pause <= 15
    # Not yet time: nothing new, but a just-activated new proxy goes in at once.
    new = wg(20010)
    decoded[new.proxy_id] = new
    assert await manager._live_set(decoded, {new.proxy_id}, now) == {ids[0], new.proxy_id}
    later = now + timedelta(seconds=16)
    assert await manager._live_set(decoded, set(), later) == {ids[0], ids[1], new.proxy_id}
    final = later + timedelta(seconds=16)
    assert await manager._live_set(decoded, set(), final) == set(decoded)
    assert manager._restore_at is None
    # Deleted proxies leave the live set.
    del decoded[ids[2]]
    assert ids[2] not in await manager._live_set(decoded, set(), final)


async def test_restore_keeps_what_running_mihomo_already_has():
    manager = _manager()
    decoded = {b.proxy_id: b for b in (wg(20000), socks(20001))}
    manager.runtime = _FakeRuntime(
        uuid.uuid4(), frozenset(b.outbound_name for b in decoded.values())
    )
    # A fresh API next to a Mihomo that kept running: nothing is taken down.
    assert await manager._live_set(decoded, set(), datetime.now(UTC)) == set(decoded)
    assert manager._restore_at is None
    # Mihomo restarts empty: everything is restored again, one by one.
    manager.runtime = _FakeRuntime(uuid.uuid4())
    assert len(await manager._live_set(decoded, set(), datetime.now(UTC))) == 1
