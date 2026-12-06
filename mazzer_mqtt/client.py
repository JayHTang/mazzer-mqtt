"""Async TCP client and UDP LAN discovery for Mazzer grinders."""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime

from .protocol import (
    AD_HOC_IP,
    DEFAULT_TCP_PORT,
    DISCOVERY_UDP_PORT,
    AcknowledgeValue,
    CommandCode,
    CommandResponse,
    DoseLogItem,
    DoseType,
    GrindingConfiguration,
    LogFilter,
    ModelInfo,
    ProtocolError,
    ServiceInfo,
    build_firmware_packets,
    build_request,
    encode_grinding_configuration,
    encode_refill,
    parse_commands_revision,
    parse_get_model,
    parse_grinding_configuration,
    parse_log_items,
    parse_log_size,
    parse_refill_response,
    parse_response,
    parse_service_info,
)

_LOGGER = logging.getLogger(__name__)


class MazzerError(Exception):
    """Base exception for Mazzer local communication."""


class MazzerConnectionError(MazzerError):
    """Raised when the grinder is unreachable, timed out, or dropped TCP."""


class MazzerProtocolError(MazzerError):
    """Raised when a response frame or payload fails validation."""


class MazzerCommandRejectedError(MazzerError):
    """Raised when the grinder returns NACK (0x80) or NotExecuted (0x81)."""


@dataclass(frozen=True)
class GrinderSnapshot:
    """Combined telemetry and grinding configuration fetched in one poll cycle."""

    commands_version: int
    model_info: ModelInfo
    grinding_config: GrindingConfiguration


@dataclass(frozen=True)
class LogSummary:
    """Aggregated shot-log statistics for Home Assistant monitoring."""

    log_total_records: int
    last_shot_type: str | None
    last_shot_dose: float | None
    last_shot_timestamp: str | None
    shots_today_single: int
    shots_today_double: int
    shots_today_triple: int
    shots_today_manual: int
    shots_today_total: int


def summarize_logs(
    total_records: int,
    items: list[DoseLogItem],
    today: date | None = None,
) -> LogSummary:
    """Compute last-shot telemetry and today's shot counts from recent DoseLogItems."""
    local_tz = datetime.now().astimezone().tzinfo
    target_day = today or datetime.now(local_tz).date()

    last_item: DoseLogItem | None = None
    if items:
        last_item = max(
            items,
            key=lambda item: (
                item.dose_count,
                item.timestamp.isoformat() if item.timestamp else "",
            ),
        )

    last_ts_iso: str | None = None
    if last_item is not None and last_item.timestamp is not None:
        ts = last_item.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=local_tz)
        last_ts_iso = ts.isoformat()

    counts = {
        DoseType.SINGLE: 0,
        DoseType.DOUBLE: 0,
        DoseType.TRIPLE: 0,
        DoseType.MANUAL: 0,
    }
    for item in items:
        if item.timestamp is not None and item.timestamp.date() == target_day:
            counts[item.dose_type] = counts.get(item.dose_type, 0) + 1

    return LogSummary(
        log_total_records=total_records,
        last_shot_type=last_item.dose_type.name.lower() if last_item else None,
        last_shot_dose=round(last_item.dose_value, 2) if last_item else None,
        last_shot_timestamp=last_ts_iso,
        shots_today_single=counts[DoseType.SINGLE],
        shots_today_double=counts[DoseType.DOUBLE],
        shots_today_triple=counts[DoseType.TRIPLE],
        shots_today_manual=counts[DoseType.MANUAL],
        shots_today_total=sum(counts.values()),
    )


class MazzerClient:
    """Async TCP client implementing Mazzer's short-lived per-command framing on port 7758."""

    def __init__(
        self,
        host: str = AD_HOC_IP,
        port: int = DEFAULT_TCP_PORT,
        connect_timeout: float = 5.0,
        read_timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self._sequence_number = 1
        self._commands_version: int | None = None
        self._io_lock = asyncio.Lock()

    @property
    def commands_version(self) -> int | None:
        return self._commands_version

    def _next_sequence(self) -> int:
        seq = self._sequence_number
        self._sequence_number = (self._sequence_number + 1) & 0xFF
        return seq

    async def _send_unlocked(
        self,
        command_code: int,
        command_version: int,
        payload: bytes = b"",
    ) -> CommandResponse:
        seq = self._next_sequence()
        frame = build_request(command_code, seq, command_version, payload)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)

            header = await asyncio.wait_for(
                reader.readexactly(3),
                timeout=self.read_timeout,
            )
            payload_len = (header[1] << 8) | header[2]
            rest = await asyncio.wait_for(
                reader.readexactly(payload_len + 3),
                timeout=self.read_timeout,
            )
            raw_response = header + rest
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Failed communicating with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        try:
            response = parse_response(raw_response)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        if not response.ok:
            msg = response.error_message or response.acknowledge.name
            raise MazzerCommandRejectedError(
                f"Command 0x{command_code:02X} rejected ({response.acknowledge.name}): {msg}"
            )

        return response

    async def send_command(
        self,
        command_code: int,
        command_version: int,
        payload: bytes = b"",
    ) -> CommandResponse:
        """Send a single framed command and return its validated response."""
        async with self._io_lock:
            return await self._send_unlocked(command_code, command_version, payload)

    async def _ensure_version_unlocked(self) -> int:
        if self._commands_version is None:
            resp = await self._send_unlocked(CommandCode.GET_COMMANDS_REVISION, 0)
            self._commands_version = parse_commands_revision(resp.data)
        return self._commands_version

    async def get_commands_revision(self) -> int:
        """Query GetCommandsRevision (opcode 0) and cache the returned version."""
        async with self._io_lock:
            resp = await self._send_unlocked(CommandCode.GET_COMMANDS_REVISION, 0)
            self._commands_version = parse_commands_revision(resp.data)
            return self._commands_version

    async def get_model(self, command_version: int | None = None) -> ModelInfo:
        """Query GetModel (opcode 1) for identity, shot counters, burr wear, and flags."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
            try:
                return parse_get_model(resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        """Incrementally fetch recent DoseLogItems only when log size increases."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            size_resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(LogFilter.ANY_PAGE)])
            )
            try:
                total_size = parse_log_size(size_resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

            if total_size == 0:
                return 0, []

            if last_known_size is None or total_size < last_known_size:
                count = min(total_size, max_initial_fetch, 100)
            elif total_size == last_known_size:
                return total_size, []
            else:
                count = min(total_size - last_known_size, 100)

            payload = (
                bytes([int(LogFilter.ANY_PAGE)])
                + (total_size - 1).to_bytes(3, "big")
                + bytes([count])
            )
            items_resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                items = parse_log_items(items_resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc
            return total_size, items

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        """Add refilled doses via RefillCommand (opcode 15) and return remaining doses."""
        try:
            payload = encode_refill(doses, refill_date)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.REFILL, ver, payload)
            try:
                return parse_refill_response(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def _read_frame_from_stream(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> CommandResponse:
        header = await asyncio.wait_for(reader.readexactly(3), timeout=timeout)
        payload_len = (header[1] << 8) | header[2]
        rest = await asyncio.wait_for(
            reader.readexactly(payload_len + 3), timeout=timeout
        )
        try:
            return parse_response(header + rest)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb: Callable[[float, int, int], None] | None = None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        """Upload a .mem firmware image via opcode 0x02 matching ELEMASTER or SYEN."""
        if not payload:
            raise MazzerProtocolError("Firmware payload cannot be empty")

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            mfg = manufacturer
            if mfg is None:
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    mfg = parse_get_model(model_resp.data, ver).manufacturer
                except ProtocolError as exc:
                    raise MazzerProtocolError(str(exc)) from exc

            is_syen = mfg.strip().upper() == "SYEN"
            if is_syen:
                packets = build_firmware_packets(
                    payload,
                    ver,
                    include_terminator=True,
                    start_sequence=self._sequence_number,
                )
                self._sequence_number = (self._sequence_number + len(packets)) & 0xFF
                return await self._upload_syen_unlocked(
                    packets, progress_cb=progress_cb, chunk_timeout=chunk_timeout
                )

            packets = build_firmware_packets(
                payload,
                ver,
                include_terminator=False,
                start_sequence=None,
            )
            return await self._upload_elemaster_unlocked(
                packets,
                progress_cb=progress_cb,
                chunk_timeout=chunk_timeout,
                max_retries=max_retries,
            )

    async def _upload_syen_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None] | None,
        chunk_timeout: float,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            for idx, frame in enumerate(packets, start=1):
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                resp = await self._read_frame_from_stream(reader, chunk_timeout)
                if not resp.ok:
                    msg = resp.error_message or resp.acknowledge.name
                    raise MazzerCommandRejectedError(
                        f"Firmware chunk {idx - 1}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                if progress_cb is not None:
                    progress_cb(idx / total, idx, total)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Firmware upload connection error with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        return total

    async def _upload_elemaster_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None],
        chunk_timeout: float,
        max_retries: int,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        attempts_left = max_retries
        last_error: Exception | None = None

        while attempts_left > 0:
            writer: asyncio.StreamWriter | None = None
            idx = 0
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout,
                )
                while idx < total:
                    writer.write(packets[idx])
                    await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                    resp = await self._read_frame_from_stream(reader, chunk_timeout)
                    if resp.ok:
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    if idx == 0:
                        # Matches DeviceRev2.UploadFirmwareAsync chunk-0 NACK/NAN behavior
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    msg = resp.error_message or resp.acknowledge.name
                    last_error = MazzerCommandRejectedError(
                        f"Firmware chunk {idx}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                    attempts_left -= 1
                    if progress_cb is not None:
                        progress_cb(0.0, 0, total)
                    break

                if idx == total:
                    return total
            except (
                asyncio.TimeoutError,
                OSError,
                asyncio.IncompleteReadError,
                MazzerProtocolError,
            ) as exc:
                last_error = MazzerConnectionError(
                    f"Firmware upload error with {self.host}:{self.port} at chunk {idx}/{total}: {exc}"
                )
                attempts_left -= 1
                if progress_cb is not None and attempts_left > 0:
                    progress_cb(0.0, 0, total)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

        if isinstance(last_error, MazzerError):
            raise last_error
        raise MazzerConnectionError("Firmware upload failed after retries")

    async def get_grinding_configuration(
        self, command_version: int | None = None
    ) -> GrindingConfiguration:
        """Query GetGrindingConfiguration (opcode 12) for 17-byte dose presets and flags."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.GET_GRINDING_CONFIGURATION, ver)
            try:
                return parse_grinding_configuration(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        """Incrementally fetch recent DoseLogItems only when log size increases."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            size_resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(LogFilter.ANY_PAGE)])
            )
            try:
                total_size = parse_log_size(size_resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

            if total_size == 0:
                return 0, []

            if last_known_size is None or total_size < last_known_size:
                count = min(total_size, max_initial_fetch, 100)
            elif total_size == last_known_size:
                return total_size, []
            else:
                count = min(total_size - last_known_size, 100)

            payload = (
                bytes([int(LogFilter.ANY_PAGE)])
                + (total_size - 1).to_bytes(3, "big")
                + bytes([count])
            )
            items_resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                items = parse_log_items(items_resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc
            return total_size, items

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        """Add refilled doses via RefillCommand (opcode 15) and return remaining doses."""
        try:
            payload = encode_refill(doses, refill_date)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.REFILL, ver, payload)
            try:
                return parse_refill_response(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def _read_frame_from_stream(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> CommandResponse:
        header = await asyncio.wait_for(reader.readexactly(3), timeout=timeout)
        payload_len = (header[1] << 8) | header[2]
        rest = await asyncio.wait_for(
            reader.readexactly(payload_len + 3), timeout=timeout
        )
        try:
            return parse_response(header + rest)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb: Callable[[float, int, int], None] | None = None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        """Upload a .mem firmware image via opcode 0x02 matching ELEMASTER or SYEN."""
        if not payload:
            raise MazzerProtocolError("Firmware payload cannot be empty")

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            mfg = manufacturer
            if mfg is None:
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    mfg = parse_get_model(model_resp.data, ver).manufacturer
                except ProtocolError as exc:
                    raise MazzerProtocolError(str(exc)) from exc

            is_syen = mfg.strip().upper() == "SYEN"
            if is_syen:
                packets = build_firmware_packets(
                    payload,
                    ver,
                    include_terminator=True,
                    start_sequence=self._sequence_number,
                )
                self._sequence_number = (self._sequence_number + len(packets)) & 0xFF
                return await self._upload_syen_unlocked(
                    packets, progress_cb=progress_cb, chunk_timeout=chunk_timeout
                )

            packets = build_firmware_packets(
                payload,
                ver,
                include_terminator=False,
                start_sequence=None,
            )
            return await self._upload_elemaster_unlocked(
                packets,
                progress_cb=progress_cb,
                chunk_timeout=chunk_timeout,
                max_retries=max_retries,
            )

    async def _upload_syen_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None] | None,
        chunk_timeout: float,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            for idx, frame in enumerate(packets, start=1):
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                resp = await self._read_frame_from_stream(reader, chunk_timeout)
                if not resp.ok:
                    msg = resp.error_message or resp.acknowledge.name
                    raise MazzerCommandRejectedError(
                        f"Firmware chunk {idx - 1}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                if progress_cb is not None:
                    progress_cb(idx / total, idx, total)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Firmware upload connection error with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        return total

    async def _upload_elemaster_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None],
        chunk_timeout: float,
        max_retries: int,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        attempts_left = max_retries
        last_error: Exception | None = None

        while attempts_left > 0:
            writer: asyncio.StreamWriter | None = None
            idx = 0
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout,
                )
                while idx < total:
                    writer.write(packets[idx])
                    await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                    resp = await self._read_frame_from_stream(reader, chunk_timeout)
                    if resp.ok:
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    if idx == 0:
                        # Matches DeviceRev2.UploadFirmwareAsync chunk-0 NACK/NAN behavior
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    msg = resp.error_message or resp.acknowledge.name
                    last_error = MazzerCommandRejectedError(
                        f"Firmware chunk {idx}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                    attempts_left -= 1
                    if progress_cb is not None:
                        progress_cb(0.0, 0, total)
                    break

                if idx == total:
                    return total
            except (
                asyncio.TimeoutError,
                OSError,
                asyncio.IncompleteReadError,
                MazzerProtocolError,
            ) as exc:
                last_error = MazzerConnectionError(
                    f"Firmware upload error with {self.host}:{self.port} at chunk {idx}/{total}: {exc}"
                )
                attempts_left -= 1
                if progress_cb is not None and attempts_left > 0:
                    progress_cb(0.0, 0, total)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

        if isinstance(last_error, MazzerError):
            raise last_error
        raise MazzerConnectionError("Firmware upload failed after retries")

    async def set_grinding_configuration(
        self,
        config: GrindingConfiguration,
        command_version: int | None = None,
    ) -> None:
        """Write 17-byte GrindingConfiguration (opcode 11)."""
        try:
            payload = encode_grinding_configuration(config)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            await self._send_unlocked(CommandCode.SET_GRINDING_CONFIGURATION, ver, payload)

    async def get_serial_number(self, command_version: int | None = None) -> str:
        """Query GetSerialNumber (opcode 8)."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.GET_SERIAL_NUMBER, ver)
            return resp.data.decode("ascii", errors="replace").strip("\x00")

    async def get_service_info(self, command_version: int | None = None) -> ServiceInfo:
        """Query GetServiceInfo (opcode 10) for on-device service PIN and contact phone."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.GET_SERVICE_INFO, ver)
            try:
                return parse_service_info(resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        """Incrementally fetch recent DoseLogItems only when log size increases."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            size_resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(LogFilter.ANY_PAGE)])
            )
            try:
                total_size = parse_log_size(size_resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

            if total_size == 0:
                return 0, []

            if last_known_size is None or total_size < last_known_size:
                count = min(total_size, max_initial_fetch, 100)
            elif total_size == last_known_size:
                return total_size, []
            else:
                count = min(total_size - last_known_size, 100)

            payload = (
                bytes([int(LogFilter.ANY_PAGE)])
                + (total_size - 1).to_bytes(3, "big")
                + bytes([count])
            )
            items_resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                items = parse_log_items(items_resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc
            return total_size, items

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        """Add refilled doses via RefillCommand (opcode 15) and return remaining doses."""
        try:
            payload = encode_refill(doses, refill_date)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.REFILL, ver, payload)
            try:
                return parse_refill_response(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def _read_frame_from_stream(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> CommandResponse:
        header = await asyncio.wait_for(reader.readexactly(3), timeout=timeout)
        payload_len = (header[1] << 8) | header[2]
        rest = await asyncio.wait_for(
            reader.readexactly(payload_len + 3), timeout=timeout
        )
        try:
            return parse_response(header + rest)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb: Callable[[float, int, int], None] | None = None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        """Upload a .mem firmware image via opcode 0x02 matching ELEMASTER or SYEN."""
        if not payload:
            raise MazzerProtocolError("Firmware payload cannot be empty")

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            mfg = manufacturer
            if mfg is None:
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    mfg = parse_get_model(model_resp.data, ver).manufacturer
                except ProtocolError as exc:
                    raise MazzerProtocolError(str(exc)) from exc

            is_syen = mfg.strip().upper() == "SYEN"
            if is_syen:
                packets = build_firmware_packets(
                    payload,
                    ver,
                    include_terminator=True,
                    start_sequence=self._sequence_number,
                )
                self._sequence_number = (self._sequence_number + len(packets)) & 0xFF
                return await self._upload_syen_unlocked(
                    packets, progress_cb=progress_cb, chunk_timeout=chunk_timeout
                )

            packets = build_firmware_packets(
                payload,
                ver,
                include_terminator=False,
                start_sequence=None,
            )
            return await self._upload_elemaster_unlocked(
                packets,
                progress_cb=progress_cb,
                chunk_timeout=chunk_timeout,
                max_retries=max_retries,
            )

    async def _upload_syen_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None] | None,
        chunk_timeout: float,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            for idx, frame in enumerate(packets, start=1):
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                resp = await self._read_frame_from_stream(reader, chunk_timeout)
                if not resp.ok:
                    msg = resp.error_message or resp.acknowledge.name
                    raise MazzerCommandRejectedError(
                        f"Firmware chunk {idx - 1}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                if progress_cb is not None:
                    progress_cb(idx / total, idx, total)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Firmware upload connection error with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        return total

    async def _upload_elemaster_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None],
        chunk_timeout: float,
        max_retries: int,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        attempts_left = max_retries
        last_error: Exception | None = None

        while attempts_left > 0:
            writer: asyncio.StreamWriter | None = None
            idx = 0
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout,
                )
                while idx < total:
                    writer.write(packets[idx])
                    await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                    resp = await self._read_frame_from_stream(reader, chunk_timeout)
                    if resp.ok:
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    if idx == 0:
                        # Matches DeviceRev2.UploadFirmwareAsync chunk-0 NACK/NAN behavior
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    msg = resp.error_message or resp.acknowledge.name
                    last_error = MazzerCommandRejectedError(
                        f"Firmware chunk {idx}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                    attempts_left -= 1
                    if progress_cb is not None:
                        progress_cb(0.0, 0, total)
                    break

                if idx == total:
                    return total
            except (
                asyncio.TimeoutError,
                OSError,
                asyncio.IncompleteReadError,
                MazzerProtocolError,
            ) as exc:
                last_error = MazzerConnectionError(
                    f"Firmware upload error with {self.host}:{self.port} at chunk {idx}/{total}: {exc}"
                )
                attempts_left -= 1
                if progress_cb is not None and attempts_left > 0:
                    progress_cb(0.0, 0, total)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

        if isinstance(last_error, MazzerError):
            raise last_error
        raise MazzerConnectionError("Firmware upload failed after retries")

    async def get_log_size(
        self,
        log_filter: LogFilter = LogFilter.ANY_PAGE,
        command_version: int | None = None,
    ) -> int:
        """Query GetLogSize (opcode 5)."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(log_filter)])
            )
            try:
                return parse_log_size(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        """Incrementally fetch recent DoseLogItems only when log size increases."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            size_resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(LogFilter.ANY_PAGE)])
            )
            try:
                total_size = parse_log_size(size_resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

            if total_size == 0:
                return 0, []

            if last_known_size is None or total_size < last_known_size:
                count = min(total_size, max_initial_fetch, 100)
            elif total_size == last_known_size:
                return total_size, []
            else:
                count = min(total_size - last_known_size, 100)

            payload = (
                bytes([int(LogFilter.ANY_PAGE)])
                + (total_size - 1).to_bytes(3, "big")
                + bytes([count])
            )
            items_resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                items = parse_log_items(items_resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc
            return total_size, items

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        """Add refilled doses via RefillCommand (opcode 15) and return remaining doses."""
        try:
            payload = encode_refill(doses, refill_date)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.REFILL, ver, payload)
            try:
                return parse_refill_response(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def _read_frame_from_stream(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> CommandResponse:
        header = await asyncio.wait_for(reader.readexactly(3), timeout=timeout)
        payload_len = (header[1] << 8) | header[2]
        rest = await asyncio.wait_for(
            reader.readexactly(payload_len + 3), timeout=timeout
        )
        try:
            return parse_response(header + rest)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb: Callable[[float, int, int], None] | None = None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        """Upload a .mem firmware image via opcode 0x02 matching ELEMASTER or SYEN."""
        if not payload:
            raise MazzerProtocolError("Firmware payload cannot be empty")

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            mfg = manufacturer
            if mfg is None:
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    mfg = parse_get_model(model_resp.data, ver).manufacturer
                except ProtocolError as exc:
                    raise MazzerProtocolError(str(exc)) from exc

            is_syen = mfg.strip().upper() == "SYEN"
            if is_syen:
                packets = build_firmware_packets(
                    payload,
                    ver,
                    include_terminator=True,
                    start_sequence=self._sequence_number,
                )
                self._sequence_number = (self._sequence_number + len(packets)) & 0xFF
                return await self._upload_syen_unlocked(
                    packets, progress_cb=progress_cb, chunk_timeout=chunk_timeout
                )

            packets = build_firmware_packets(
                payload,
                ver,
                include_terminator=False,
                start_sequence=None,
            )
            return await self._upload_elemaster_unlocked(
                packets,
                progress_cb=progress_cb,
                chunk_timeout=chunk_timeout,
                max_retries=max_retries,
            )

    async def _upload_syen_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None] | None,
        chunk_timeout: float,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            for idx, frame in enumerate(packets, start=1):
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                resp = await self._read_frame_from_stream(reader, chunk_timeout)
                if not resp.ok:
                    msg = resp.error_message or resp.acknowledge.name
                    raise MazzerCommandRejectedError(
                        f"Firmware chunk {idx - 1}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                if progress_cb is not None:
                    progress_cb(idx / total, idx, total)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Firmware upload connection error with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        return total

    async def _upload_elemaster_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None],
        chunk_timeout: float,
        max_retries: int,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        attempts_left = max_retries
        last_error: Exception | None = None

        while attempts_left > 0:
            writer: asyncio.StreamWriter | None = None
            idx = 0
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout,
                )
                while idx < total:
                    writer.write(packets[idx])
                    await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                    resp = await self._read_frame_from_stream(reader, chunk_timeout)
                    if resp.ok:
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    if idx == 0:
                        # Matches DeviceRev2.UploadFirmwareAsync chunk-0 NACK/NAN behavior
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    msg = resp.error_message or resp.acknowledge.name
                    last_error = MazzerCommandRejectedError(
                        f"Firmware chunk {idx}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                    attempts_left -= 1
                    if progress_cb is not None:
                        progress_cb(0.0, 0, total)
                    break

                if idx == total:
                    return total
            except (
                asyncio.TimeoutError,
                OSError,
                asyncio.IncompleteReadError,
                MazzerProtocolError,
            ) as exc:
                last_error = MazzerConnectionError(
                    f"Firmware upload error with {self.host}:{self.port} at chunk {idx}/{total}: {exc}"
                )
                attempts_left -= 1
                if progress_cb is not None and attempts_left > 0:
                    progress_cb(0.0, 0, total)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

        if isinstance(last_error, MazzerError):
            raise last_error
        raise MazzerConnectionError("Firmware upload failed after retries")

    async def get_log_items(
        self,
        last_index: int,
        count: int,
        log_filter: LogFilter = LogFilter.ANY_PAGE,
        command_version: int | None = None,
    ) -> list[DoseLogItem]:
        """Query GetLogItems (opcode 4)."""
        if last_index < 0 or last_index > 0xFFFFFF:
            raise ValueError("last_index must fit in unsigned 24-bit integer")
        if count < 1 or count > 255:
            raise ValueError("count must be in [1, 255]")
        payload = (
            bytes([int(log_filter)])
            + last_index.to_bytes(3, "big")
            + bytes([count])
        )
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                return parse_log_items(resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        """Incrementally fetch recent DoseLogItems only when log size increases."""
        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            size_resp = await self._send_unlocked(
                CommandCode.GET_LOG_SIZE, ver, bytes([int(LogFilter.ANY_PAGE)])
            )
            try:
                total_size = parse_log_size(size_resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

            if total_size == 0:
                return 0, []

            if last_known_size is None or total_size < last_known_size:
                count = min(total_size, max_initial_fetch, 100)
            elif total_size == last_known_size:
                return total_size, []
            else:
                count = min(total_size - last_known_size, 100)

            payload = (
                bytes([int(LogFilter.ANY_PAGE)])
                + (total_size - 1).to_bytes(3, "big")
                + bytes([count])
            )
            items_resp = await self._send_unlocked(CommandCode.GET_LOG_ITEMS, ver, payload)
            try:
                items = parse_log_items(items_resp.data, ver)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc
            return total_size, items

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        """Add refilled doses via RefillCommand (opcode 15) and return remaining doses."""
        try:
            payload = encode_refill(doses, refill_date)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            resp = await self._send_unlocked(CommandCode.REFILL, ver, payload)
            try:
                return parse_refill_response(resp.data)
            except ProtocolError as exc:
                raise MazzerProtocolError(str(exc)) from exc

    async def _read_frame_from_stream(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> CommandResponse:
        header = await asyncio.wait_for(reader.readexactly(3), timeout=timeout)
        payload_len = (header[1] << 8) | header[2]
        rest = await asyncio.wait_for(
            reader.readexactly(payload_len + 3), timeout=timeout
        )
        try:
            return parse_response(header + rest)
        except ProtocolError as exc:
            raise MazzerProtocolError(str(exc)) from exc

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb: Callable[[float, int, int], None] | None = None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        """Upload a .mem firmware image via opcode 0x02 matching ELEMASTER or SYEN."""
        if not payload:
            raise MazzerProtocolError("Firmware payload cannot be empty")

        async with self._io_lock:
            ver = (
                command_version
                if command_version is not None
                else await self._ensure_version_unlocked()
            )
            mfg = manufacturer
            if mfg is None:
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    mfg = parse_get_model(model_resp.data, ver).manufacturer
                except ProtocolError as exc:
                    raise MazzerProtocolError(str(exc)) from exc

            is_syen = mfg.strip().upper() == "SYEN"
            if is_syen:
                packets = build_firmware_packets(
                    payload,
                    ver,
                    include_terminator=True,
                    start_sequence=self._sequence_number,
                )
                self._sequence_number = (self._sequence_number + len(packets)) & 0xFF
                return await self._upload_syen_unlocked(
                    packets, progress_cb=progress_cb, chunk_timeout=chunk_timeout
                )

            packets = build_firmware_packets(
                payload,
                ver,
                include_terminator=False,
                start_sequence=None,
            )
            return await self._upload_elemaster_unlocked(
                packets,
                progress_cb=progress_cb,
                chunk_timeout=chunk_timeout,
                max_retries=max_retries,
            )

    async def _upload_syen_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None] | None,
        chunk_timeout: float,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            for idx, frame in enumerate(packets, start=1):
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                resp = await self._read_frame_from_stream(reader, chunk_timeout)
                if not resp.ok:
                    msg = resp.error_message or resp.acknowledge.name
                    raise MazzerCommandRejectedError(
                        f"Firmware chunk {idx - 1}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                if progress_cb is not None:
                    progress_cb(idx / total, idx, total)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as exc:
            raise MazzerConnectionError(
                f"Firmware upload connection error with {self.host}:{self.port}: {exc}"
            ) from exc
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
        return total

    async def _upload_elemaster_unlocked(
        self,
        packets: list[bytes],
        *,
        progress_cb: Callable[[float, int, int], None],
        chunk_timeout: float,
        max_retries: int,
    ) -> int:
        total = len(packets)
        if progress_cb is not None:
            progress_cb(0.0, 0, total)

        attempts_left = max_retries
        last_error: Exception | None = None

        while attempts_left > 0:
            writer: asyncio.StreamWriter | None = None
            idx = 0
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout,
                )
                while idx < total:
                    writer.write(packets[idx])
                    await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                    resp = await self._read_frame_from_stream(reader, chunk_timeout)
                    if resp.ok:
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    if idx == 0:
                        # Matches DeviceRev2.UploadFirmwareAsync chunk-0 NACK/NAN behavior
                        idx += 1
                        if progress_cb is not None:
                            progress_cb(idx / total, idx, total)
                        continue

                    msg = resp.error_message or resp.acknowledge.name
                    last_error = MazzerCommandRejectedError(
                        f"Firmware chunk {idx}/{total} rejected ({resp.acknowledge.name}): {msg}"
                    )
                    attempts_left -= 1
                    if progress_cb is not None:
                        progress_cb(0.0, 0, total)
                    break

                if idx == total:
                    return total
            except (
                asyncio.TimeoutError,
                OSError,
                asyncio.IncompleteReadError,
                MazzerProtocolError,
            ) as exc:
                last_error = MazzerConnectionError(
                    f"Firmware upload error with {self.host}:{self.port} at chunk {idx}/{total}: {exc}"
                )
                attempts_left -= 1
                if progress_cb is not None and attempts_left > 0:
                    progress_cb(0.0, 0, total)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

        if isinstance(last_error, MazzerError):
            raise last_error
        raise MazzerConnectionError("Firmware upload failed after retries")

    async def poll_snapshot(self) -> GrinderSnapshot:
        """Fetch revision (if uncached), GetModel, and GetGrindingConfiguration."""
        async with self._io_lock:
            had_cached = self._commands_version is not None
            try:
                ver = await self._ensure_version_unlocked()
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                model_info = parse_get_model(model_resp.data, ver)
                cfg_resp = await self._send_unlocked(
                    CommandCode.GET_GRINDING_CONFIGURATION, ver
                )
                grinding_cfg = parse_grinding_configuration(cfg_resp.data)
                return GrinderSnapshot(
                    commands_version=ver,
                    model_info=model_info,
                    grinding_config=grinding_cfg,
                )
            except (ProtocolError, MazzerProtocolError, MazzerCommandRejectedError) as exc:
                if not had_cached:
                    if isinstance(exc, ProtocolError):
                        raise MazzerProtocolError(str(exc)) from exc
                    raise
                _LOGGER.debug(
                    "Cached command version %s failed (%s); renegotiating revision",
                    self._commands_version,
                    exc,
                )
                self._commands_version = None
                rev_resp = await self._send_unlocked(CommandCode.GET_COMMANDS_REVISION, 0)
                ver = parse_commands_revision(rev_resp.data)
                self._commands_version = ver
                model_resp = await self._send_unlocked(CommandCode.GET_MODEL, ver)
                try:
                    model_info = parse_get_model(model_resp.data, ver)
                    cfg_resp = await self._send_unlocked(
                        CommandCode.GET_GRINDING_CONFIGURATION, ver
                    )
                    grinding_cfg = parse_grinding_configuration(cfg_resp.data)
                except ProtocolError as inner_exc:
                    raise MazzerProtocolError(str(inner_exc)) from inner_exc
                return GrinderSnapshot(
                    commands_version=ver,
                    model_info=model_info,
                    grinding_config=grinding_cfg,
                )


class _DiscoveryProtocol(asyncio.DatagramProtocol):
    def __init__(self, seen_ips: set[str]) -> None:
        self.seen_ips = seen_ips

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if addr and addr[0]:
            self.seen_ips.add(addr[0])


async def discover_grinders(
    timeout: float = 15.0,
    port: int = DISCOVERY_UDP_PORT,
) -> list[str]:
    """Listen passively on UDP port 55555 for Mazzer LAN discovery broadcasts."""
    loop = asyncio.get_running_loop()
    seen_ips: set[str] = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.setblocking(False)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DiscoveryProtocol(seen_ips),
            sock=sock,
        )
    except Exception:
        sock.close()
        raise

    try:
        await asyncio.sleep(timeout)
    finally:
        transport.close()

    return sorted(seen_ips)
