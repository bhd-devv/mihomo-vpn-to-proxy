"""NordVPN SOCKS5 servers (ported from jrd-tg-farm TF-21).

NordVPN exposes SOCKS5 only on these hosts and only with *service credentials*
(Nord Account → NordVPN → Manual setup), not the account e-mail/password.
"""

from dataclasses import dataclass

from ..mihomo.config import valid_credential


@dataclass(frozen=True, slots=True)
class NordServer:
    hostname: str
    country: str
    city: str
    port: int = 1080


SERVERS: tuple[NordServer, ...] = (
    NordServer("nl.socks.nordhold.net", "Netherlands", ""),
    NordServer("amsterdam.nl.socks.nordhold.net", "Netherlands", "Amsterdam"),
    NordServer("se.socks.nordhold.net", "Sweden", ""),
    NordServer("stockholm.se.socks.nordhold.net", "Sweden", "Stockholm"),
    NordServer("us.socks.nordhold.net", "United States", ""),
    NordServer("atlanta.us.socks.nordhold.net", "United States", "Atlanta"),
    NordServer("chicago.us.socks.nordhold.net", "United States", "Chicago"),
    NordServer("dallas.us.socks.nordhold.net", "United States", "Dallas"),
    NordServer("los-angeles.us.socks.nordhold.net", "United States", "Los Angeles"),
    NordServer("new-york.us.socks.nordhold.net", "United States", "New York"),
    NordServer("phoenix.us.socks.nordhold.net", "United States", "Phoenix"),
    NordServer("san-francisco.us.socks.nordhold.net", "United States", "San Francisco"),
)


class NordError(ValueError):
    pass


def parse_source(username: str | None, password: str | None) -> dict[str, object]:
    username = (username or "").strip()
    password = (password or "").strip()
    if not (valid_credential(username) and valid_credential(password)):
        raise NordError("Provide NordVPN service username and password")
    return {"username": username, "password": password}
