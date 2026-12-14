"""Apply desired bindings to the running Mihomo and verify the result."""

import asyncio
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from .client import (
    MihomoApplyNotSent,
    MihomoClient,
    MihomoClientError,
    MihomoObservationError,
)
from .config import Binding, Socks5Binding, render_config

log = logging.getLogger(__name__)

_ATTEMPT_DELAYS = (0, 0.1, 0.25, 0.5)
_BOOT_HEX = re.compile(r"[0-9a-f]{32}")


class MihomoUnavailable(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class AppliedState:
    boot_id: UUID
    operation_id: UUID


class MihomoRuntime:
    def __init__(self, run_dir: str) -> None:
        self._run_dir = Path(run_dir)

    def boot_id(self) -> UUID:
        try:
            raw = (self._run_dir / "boot").read_text().strip()
        except OSError:
            raise MihomoUnavailable("Mihomo is not running (no boot marker)") from None
        if not _BOOT_HEX.fullmatch(raw):
            raise MihomoUnavailable("Mihomo boot marker is invalid")
        return UUID(hex=raw)

    def _client(self, boot: UUID) -> MihomoClient:
        return MihomoClient(self._run_dir / f"{boot.hex}.sock")

    async def is_current(self, state: AppliedState | None) -> bool:
        """True if Mihomo still runs the generation and operation we last applied."""
        if state is None:
            return False
        try:
            boot = self.boot_id()
            if boot != state.boot_id:
                return False
            async with self._client(boot) as client:
                observed = await client.observe()
        except (MihomoUnavailable, MihomoClientError):
            return False
        return observed.boot_id == boot and observed.operation_id == state.operation_id

    async def running_outbounds(self, boot: UUID) -> frozenset[str]:
        """Outbounds the Mihomo of this boot already runs (none right after it starts)."""
        try:
            async with self._client(boot) as client:
                observed = await client.observe()
        except MihomoClientError as error:
            raise MihomoUnavailable(f"Cannot read Mihomo state: {error}") from None
        if observed.boot_id != boot:
            raise MihomoUnavailable("Mihomo restarted while reading its state")
        return observed.outbound_names

    async def apply(self, bindings: Sequence[Binding]) -> AppliedState:
        boot = self.boot_id()
        operation = uuid4()
        config = render_config(
            bindings,
            controller_socket=self._run_dir / f"{boot.hex}.sock",
            boot_id=boot,
            operation_id=operation,
        )
        async with self._client(boot) as client:
            if any(isinstance(b, Socks5Binding) for b in bindings):
                if not await client.has_socks5_policy():
                    raise MihomoUnavailable("Mihomo image lacks the SOCKS5 policy patch")

            for delay in _ATTEMPT_DELAYS:
                if delay:
                    await asyncio.sleep(delay)
                try:
                    await client.apply(config)
                    break
                except MihomoApplyNotSent:
                    continue
            else:
                raise MihomoUnavailable("Mihomo controller socket is not reachable")

            for delay in _ATTEMPT_DELAYS:
                if delay:
                    await asyncio.sleep(delay)
                try:
                    observed = await client.observe()
                except MihomoObservationError:
                    continue
                if observed.boot_id != boot:
                    raise MihomoUnavailable("Mihomo restarted during apply")
                if (
                    observed.operation_id == operation
                    and observed.outbound_names == config.outbound_names
                ):
                    try:
                        await client.close_retired(config.outbound_names)
                    except MihomoClientError:
                        log.warning("Could not close connections of removed proxies")
                    return AppliedState(boot, operation)
        raise MihomoUnavailable("Mihomo did not confirm the new configuration")
