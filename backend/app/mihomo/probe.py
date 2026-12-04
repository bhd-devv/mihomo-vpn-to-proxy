"""Check a proxy end-to-end through its own Mihomo listener."""

import asyncio
import ssl
import time
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address

import httpx
from socksio.exceptions import SOCKSError

_PROBE_TIMEOUT = 10.0
_MAX_BODY = 64


@dataclass(frozen=True, slots=True)
class ProbeResult:
    exit_ip: str | None
    latency_ms: int | None
    error: str | None


async def probe(
    host: str, port: int, username: str, password: str, urls: Sequence[str]
) -> ProbeResult:
    """Try each URL through the proxy; the first success wins, else the first error."""
    first: ProbeResult | None = None
    for url in urls:
        result = await _probe_once(host, port, username, password, url)
        if result.exit_ip is not None:
            return result
        first = first or result
    return first or ProbeResult(None, None, "No probe URL configured")


async def internet_available(urls: Sequence[str]) -> bool:
    """Whether this server itself reaches the probe URLs (no proxy involved)."""
    for url in urls:
        try:
            async with asyncio.timeout(_PROBE_TIMEOUT):
                async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
                    response = await client.get(url, headers={"Accept": "text/plain"})
            if response.status_code == 200:
                return True
        except (TimeoutError, httpx.HTTPError, OSError):
            continue
    return False


async def _probe_once(host: str, port: int, username: str, password: str, url: str) -> ProbeResult:
    proxy = httpx.Proxy(f"socks5h://{host}:{port}", auth=(username, password))
    started = time.monotonic()
    try:
        async with asyncio.timeout(_PROBE_TIMEOUT):
            async with httpx.AsyncClient(
                transport=httpx.AsyncHTTPTransport(proxy=proxy, trust_env=False),
                trust_env=False,
                follow_redirects=False,
            ) as client:
                response = await client.get(
                    url, headers={"Accept": "text/plain", "Accept-Encoding": "identity"}
                )
        latency = int((time.monotonic() - started) * 1000)
        if response.status_code != 200 or len(response.content) > _MAX_BODY:
            return ProbeResult(None, latency, f"Unexpected response (HTTP {response.status_code})")
        address = ip_address(response.content.strip().decode("ascii"))
        if not isinstance(address, IPv4Address) or not address.is_global:
            return ProbeResult(None, latency, "Probe returned a non-public address")
        return ProbeResult(str(address), latency, None)
    except (TimeoutError, httpx.TimeoutException):
        return ProbeResult(None, None, "Timed out (tunnel did not respond)")
    except ssl.SSLError:
        return ProbeResult(None, None, "TLS handshake failed")
    except httpx.ProxyError as error:
        return ProbeResult(None, None, f"Proxy error: {error}")
    except httpx.ConnectError as error:
        cause = error.__cause__ or error.__context__
        if isinstance(cause, ConnectionRefusedError):
            return ProbeResult(None, None, "Listener is not available")
        return ProbeResult(None, None, "Connection through tunnel failed")
    except (httpx.HTTPError, SOCKSError, OSError, ValueError) as error:
        return ProbeResult(None, None, f"Check failed: {type(error).__name__}")
