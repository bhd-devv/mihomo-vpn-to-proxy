"""Deterministic Mihomo config generator (ported from jrd-tg-farm TF-17/TF-21).

Every proxy is one authenticated `mixed` (SOCKS5 + HTTP) listener routed to exactly one
outbound. The only rule is `MATCH,REJECT`: a listener never falls back to a direct or
foreign exit when its own outbound fails.
"""

import base64
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from pathlib import PurePosixPath
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

BOOT_PREFIX = "farm-boot-"
OPERATION_PREFIX = "farm-apply-"
WG_OUTBOUND_PREFIX = "farm-wg-"
SOCKS5_OUTBOUND_PREFIX = "farm-upstream-socks-"
LISTENER_PREFIX = "farm-socks-"

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

type Port = Annotated[int, Field(strict=True, ge=1, le=65535)]


class MihomoConfigError(ValueError):
    pass


def valid_credential(value: str) -> bool:
    return 1 <= len(value) <= 255 and value.isascii() and value.isprintable()


def valid_wireguard_key(value: str) -> bool:
    if len(value) != 44:
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    return len(decoded) == 32 and any(decoded) and base64.b64encode(decoded).decode() == value


def _is_unicast(ip: IPv4Address) -> bool:
    return not (
        ip.is_unspecified
        or ip.is_multicast
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.packed[0] == 0
    )


class _Binding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    proxy_id: UUID
    listen_port: Port
    username: SecretStr = Field(repr=False)
    password: SecretStr = Field(repr=False)

    @property
    def listener_name(self) -> str:
        return f"{LISTENER_PREFIX}{self.proxy_id.hex}"

    def _check_listener(self) -> None:
        if not (
            valid_credential(self.username.get_secret_value())
            and valid_credential(self.password.get_secret_value())
        ):
            raise MihomoConfigError("Invalid proxy credentials")


class WireguardBinding(_Binding):
    kind: Literal["wireguard"] = "wireguard"
    endpoint: IPv4Address
    endpoint_port: Port
    address: IPv4Interface
    dns: Annotated[tuple[IPv4Address, ...], Field(min_length=1, max_length=3)]
    private_key: SecretStr = Field(repr=False)
    public_key: SecretStr = Field(repr=False)
    preshared_key: SecretStr | None = Field(default=None, repr=False)
    mtu: Annotated[int, Field(strict=True, ge=1280, le=65535)] = 1280
    keepalive: Annotated[int, Field(strict=True, ge=0, le=65535)] = 25

    @model_validator(mode="after")
    def _validate(self) -> "WireguardBinding":
        self._check_listener()
        keys = (self.private_key, self.public_key, self.preshared_key)
        if not all(valid_wireguard_key(k.get_secret_value()) for k in keys if k is not None):
            raise MihomoConfigError("Invalid WireGuard key")
        if not all(_is_unicast(ip) for ip in (self.endpoint, self.address.ip, *self.dns)):
            raise MihomoConfigError("Invalid WireGuard IP address")
        if len(set(self.dns)) != len(self.dns):
            raise MihomoConfigError("Duplicate WireGuard DNS addresses")
        return self

    @property
    def outbound_name(self) -> str:
        return f"{WG_OUTBOUND_PREFIX}{self.proxy_id.hex}"


class Socks5Binding(_Binding):
    kind: Literal["socks5"] = "socks5"
    server: str
    server_port: Port
    upstream_username: SecretStr = Field(repr=False)
    upstream_password: SecretStr = Field(repr=False)

    @model_validator(mode="after")
    def _validate(self) -> "Socks5Binding":
        self._check_listener()
        labels = self.server.split(".")
        if (
            len(self.server) > 253
            or len(labels) < 2
            or labels[-1].isdigit()
            or not all(_DNS_LABEL.fullmatch(label) for label in labels)
        ):
            raise MihomoConfigError("Invalid upstream SOCKS5 server")
        if not (
            valid_credential(self.upstream_username.get_secret_value())
            and valid_credential(self.upstream_password.get_secret_value())
        ):
            raise MihomoConfigError("Invalid upstream SOCKS5 credentials")
        return self

    @property
    def outbound_name(self) -> str:
        return f"{SOCKS5_OUTBOUND_PREFIX}{self.proxy_id.hex}"


type Binding = WireguardBinding | Socks5Binding


def binding_to_dict(binding: Binding) -> dict[str, object]:
    """Serialize with secrets revealed (for encrypted storage only)."""
    data = binding.model_dump(mode="json")
    for name, value in binding:
        if isinstance(value, SecretStr):
            data[name] = value.get_secret_value()
    return data


def binding_from_dict(data: dict[str, object]) -> Binding:
    try:
        if data.get("kind") == "socks5":
            return Socks5Binding.model_validate(data)
        return WireguardBinding.model_validate(data)
    except ValidationError:
        raise MihomoConfigError("Invalid stored binding") from None


@dataclass(frozen=True, slots=True)
class MihomoConfig:
    yaml: SecretStr = field(repr=False)
    outbound_names: frozenset[str]


def unix_socket_path(value: str | PurePosixPath) -> str:
    path = str(value)
    parts = PurePosixPath(path).parts
    if (
        len(parts) < 2
        or parts[0] != "/"
        or ".." in parts
        or not path.isascii()
        or not path.isprintable()
        or len(path) > 103
        or path.endswith("/")
    ):
        raise MihomoConfigError("Mihomo requires an absolute Unix socket path")
    return path


def _listener(binding: Binding) -> dict[str, object]:
    return {
        "name": binding.listener_name,
        "type": "mixed",
        "listen": "0.0.0.0",
        "port": binding.listen_port,
        "udp": False,
        "users": [
            {
                "username": binding.username.get_secret_value(),
                "password": binding.password.get_secret_value(),
            }
        ],
        "proxy": binding.outbound_name,
    }


def _wireguard(binding: WireguardBinding) -> dict[str, object]:
    proxy: dict[str, object] = {
        "name": binding.outbound_name,
        "type": "wireguard",
        "server": str(binding.endpoint),
        "port": binding.endpoint_port,
        "ip": str(binding.address),
        "private-key": binding.private_key.get_secret_value(),
        "public-key": binding.public_key.get_secret_value(),
        "mtu": binding.mtu,
        "persistent-keepalive": binding.keepalive,
        "udp": True,
        "remote-dns-resolve": True,
        "dns": [str(ip) for ip in binding.dns],
    }
    if binding.preshared_key is not None:
        proxy["pre-shared-key"] = binding.preshared_key.get_secret_value()
    return proxy


def _socks5(binding: Socks5Binding) -> dict[str, object]:
    return {
        "name": binding.outbound_name,
        "type": "socks5",
        "server": binding.server,
        "port": binding.server_port,
        "username": binding.upstream_username.get_secret_value(),
        "password": binding.upstream_password.get_secret_value(),
        "ip-version": "ipv4",
        "udp": False,
    }


def render_config(
    bindings: Sequence[Binding],
    *,
    controller_socket: str | PurePosixPath,
    boot_id: UUID,
    operation_id: UUID,
) -> MihomoConfig:
    socket = unix_socket_path(controller_socket)
    if any(not isinstance(b, (WireguardBinding, Socks5Binding)) for b in bindings):
        raise MihomoConfigError("Expected typed bindings")
    ordered = sorted(bindings, key=lambda b: b.proxy_id)
    if len({b.proxy_id for b in ordered}) != len(ordered):
        raise MihomoConfigError("Duplicate proxy IDs")
    if len({b.listen_port for b in ordered}) != len(ordered):
        raise MihomoConfigError("Duplicate listener ports")

    proxies: list[dict[str, object]] = [
        {"name": f"{BOOT_PREFIX}{boot_id.hex}", "type": "reject"},
        {"name": f"{OPERATION_PREFIX}{operation_id.hex}", "type": "reject"},
    ]
    proxies.extend(
        _wireguard(b) if isinstance(b, WireguardBinding) else _socks5(b) for b in ordered
    )
    config = {
        "port": 0,
        "socks-port": 0,
        "mixed-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "ipv6": False,
        "log-level": "warning",
        "find-process-mode": "off",
        "external-controller": "",
        "external-controller-tls": "",
        "external-controller-unix": socket,
        "tun": {"enable": False},
        "dns": {"enable": False},
        "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "listeners": [_listener(b) for b in ordered],
        "proxies": proxies,
        "rules": ["MATCH,REJECT"],
    }
    return MihomoConfig(
        yaml=SecretStr(json.dumps(config, indent=2) + "\n"),
        outbound_names=frozenset(b.outbound_name for b in ordered),
    )
