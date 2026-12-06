"""Binary LAN protocol codec for Mazzer smart coffee grinders."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import date, datetime
from enum import IntEnum
from typing import Final

DEFAULT_TCP_PORT: Final[int] = 7758
DISCOVERY_UDP_PORT: Final[int] = 55555
AD_HOC_IP: Final[str] = "10.10.10.1"
STX: Final[int] = 0xAA

MIN_DOSE_RAW: Final[int] = 30
MIN_PAUSE_PCT: Final[int] = 30
MAX_PAUSE_PCT: Final[int] = 90

# Uppercase model name -> (standard_burr_hours, pvd_burr_hours)
# Extracted from Mazzer.Models.Devices.SmartDevice.modelGrinderMap
MODEL_BURR_HOURS: Final[dict[str, tuple[int, int]]] = {
    "ROBUR": (45, 0),
    "KOLD": (45, 0),
    "MAJOR": (55, 170),
    "KONY": (70, 0),
    "ROBUR S ELECTRONIC": (45, 0),
    "KOLD S ELECTRONIC": (45, 0),
    "MAJOR V ELECTRONIC": (55, 170),
    "SUPER JOLLY": (55, 170),
    "SUPER JOLLY V ELECT": (50, 150),
    "KONY S ELECTRONIC": (70, 0),
    "KONY V ELECTRONIC": (70, 0),
    "MINI": (75, 0),
    "ROBUR S ELECT": (40, 0),
    "KOLD S ELECT": (40, 0),
    "MAJOR V ELECT": (40, 125),
    "MAJOR VP ELECT": (80, 0),
    "KONY S ELECT": (55, 0),
    "KONY S G": (55, 0),
    "MINI G": (50, 150),
    "MAJOR VP LINKED": (80, 0),
    "KONY E": (50, 150),
    "KONY G": (50, 150),
    "SUPER JOLLY E": (28, 84),
    "SUPER JOLLY G": (28, 84),
}


class AcknowledgeValue(IntEnum):
    """Response status codes at frame offset 4."""

    OK = 0x00
    UNKNOWN_COMMAND = 0x80
    COMMAND_NOT_EXECUTED = 0x81


class CommandCode(IntEnum):
    """Mazzer TCP protocol command opcodes."""

    GET_COMMANDS_REVISION = 0
    GET_MODEL = 1
    UPDATE_FIRMWARE = 2
    SET_WLAN = 3
    GET_LOG_ITEMS = 4
    GET_LOG_SIZE = 5
    SET_LOG_READ = 6
    SET_SERIAL_NUMBER = 7
    GET_SERIAL_NUMBER = 8
    SET_SERVICE_INFO = 9
    GET_SERVICE_INFO = 10
    SET_GRINDING_CONFIGURATION = 11
    GET_GRINDING_CONFIGURATION = 12
    SET_DATE_TIME = 13
    SET_NET_MODE = 14
    REFILL = 15
    SET_CLOUD_CONFIGURATION = 16
    GET_WLAN = 17
    DISCONNECT = 18
    GET_LOG_REFILL = 19
    GET_LOG_REFILL_SIZE = 20


class GrinderType(IntEnum):
    """Installed burr coating type reported by GetModel."""

    STANDARD = 0
    PVD = 1


class LockMode(IntEnum):
    """Doses-limitation lock mode."""

    OFF = 0
    ON = 1
    LOCKED = 2


class LogFilter(IntEnum):
    """Filter for dose and refill log queries."""

    ANY_PAGE = 0
    UNREAD_PAGE = 1


class DoseType(IntEnum):
    """Dose button/trigger source in dose logs."""

    MANUAL = 0
    SINGLE = 1
    DOUBLE = 2
    TRIPLE = 3


class DoseUnitType(IntEnum):
    """Dose log measurement unit."""

    TIME = 0
    WEIGHT = 1


class ProtocolError(ValueError):
    """Raised when a binary packet or payload cannot be parsed or validated."""


@dataclass(frozen=True)
class CommandResponse:
    """Decoded response frame from TCP port 7758."""

    sequence_number: int
    acknowledge: AcknowledgeValue
    data: bytes

    @property
    def ok(self) -> bool:
        return self.acknowledge == AcknowledgeValue.OK

    @property
    def error_message(self) -> str | None:
        if self.acknowledge == AcknowledgeValue.OK or not self.data:
            return None
        return self.data.decode("ascii", errors="replace").strip("\x00")


@dataclass(frozen=True)
class ModelInfo:
    """Identity and live telemetry parsed from GetModel (opcode 1)."""

    board_serial_number: str
    firmware_version: str
    commands_version: int
    model: str
    manufacturer: str
    bootloader_version: str | None
    mac_address: str | None
    grinder_type: GrinderType
    burr_remaining_seconds: float
    dose_count: float
    partial_dose_count: float
    remaining_dose_count: float
    available_dose_count: float
    battery_ok: bool
    is_cup_present: bool
    lock_mode: LockMode
    last_refill_date: date | None
    last_burr_change_date: date | None

    @property
    def burr_remaining_hours(self) -> float:
        return self.burr_remaining_seconds / 3600.0

    @property
    def burr_life_remaining_pct(self) -> float | None:
        hours_pair = MODEL_BURR_HOURS.get(self.model.strip().upper())
        if hours_pair is None:
            return None
        idx = int(self.grinder_type)
        if idx < 0 or idx >= len(hours_pair):
            return None
        max_hours = hours_pair[idx]
        if max_hours <= 0:
            return None
        return round((self.burr_remaining_hours / max_hours) * 100.0, 2)

    @property
    def remaining_doses_pct(self) -> float | None:
        if self.available_dose_count <= 0:
            return None
        return round((self.remaining_dose_count * 100.0) / self.available_dose_count, 2)


@dataclass
class GrindingConfiguration:
    """17-byte dose presets and behavior flags (opcodes 11 and 12)."""

    single_dose: float
    double_dose: float
    triple_dose: float
    max_single_dose: float
    max_double_dose: float
    max_triple_dose: float
    single_dose_pause_pct: int
    double_dose_pause_pct: int
    triple_dose_pause_pct: int
    single_dose_pause_enabled: bool
    double_dose_pause_enabled: bool
    triple_dose_pause_enabled: bool
    double_dose_multiplier_enabled: bool
    triple_dose_multiplier_enabled: bool
    manual_dose_enabled: bool
    time_lock_enabled: bool
    lock_mode: LockMode
    is_cup_present: bool
    is_weight: bool

    @property
    def unit(self) -> str:
        """'g' on grind-by-weight models (e.g. Mini g), 's' on timed grinders."""
        return "g" if self.is_weight else "s"


@dataclass(frozen=True)
class ServiceInfo:
    """On-device service PIN and contact phone (opcodes 9 and 10)."""

    pin_code: str
    contact_number: str


@dataclass(frozen=True)
class DoseLogItem:
    """Single historical grind event (opcode 4)."""

    dose_count: float
    dose_value: float
    dose_type: DoseType
    unit_type: DoseUnitType
    timestamp: datetime | None


@dataclass(frozen=True)
class RefillLogItem:
    """Single dose-refill log entry (opcode 19)."""

    cnt_doses: int
    left_doses: int
    refill_doses: int
    refill_date: date | None


def data_separator(command_version: int) -> bytes:
    """Return the ASCII field separator for a given CommandsVersion."""
    return b"\x00" if command_version >= 3 else b"|"


def calculate_checksum(packet_without_checksum: bytes) -> int:
    """Additive 8-bit checksum initialized to 1 (ByteArrayUtilities.CalculateCRC8)."""
    return (1 + sum(packet_without_checksum)) & 0xFF


def build_request(
    command_code: int,
    sequence_number: int,
    command_version: int,
    payload: bytes = b"",
) -> bytes:
    """Serialize a complete binary request frame with STX, length, and checksum."""
    if len(payload) > 0xFFFF:
        raise ProtocolError(f"Payload too large: {len(payload)} bytes")
    header = struct.pack(
        ">BHBBB",
        STX,
        len(payload),
        sequence_number & 0xFF,
        command_version & 0xFF,
        command_code & 0xFF,
    )
    body = header + payload
    return body + bytes([calculate_checksum(body)])


def parse_response(raw: bytes) -> CommandResponse:
    """Validate and decode a complete binary response frame."""
    if len(raw) < 6:
        raise ProtocolError(f"Response frame too short ({len(raw)} bytes)")
    if raw[0] != STX:
        raise ProtocolError(f"Expected STX 0xAA, got 0x{raw[0]:02X}")

    length = struct.unpack_from(">H", raw, 1)[0]
    expected_total = length + 6
    if len(raw) != expected_total:
        raise ProtocolError(
            f"Response length mismatch: expected {expected_total} bytes, got {len(raw)}"
        )

    expected_checksum = calculate_checksum(raw[:-1])
    actual_checksum = raw[-1]
    if actual_checksum != expected_checksum:
        raise ProtocolError(
            f"Checksum mismatch: expected 0x{expected_checksum:02X}, got 0x{actual_checksum:02X}"
        )

    seq = raw[3]
    try:
        ack = AcknowledgeValue(raw[4])
    except ValueError as exc:
        raise ProtocolError(f"Unknown acknowledge byte: 0x{raw[4]:02X}") from exc

    return CommandResponse(
        sequence_number=seq,
        acknowledge=ack,
        data=raw[5:-1],
    )


def _decode_packed_date(raw_int16: int) -> date | None:
    if raw_int16 <= 0:
        return None
    year = 2000 + (raw_int16 >> 9)
    month = (raw_int16 >> 5) & 0x0F
    day = raw_int16 & 0x1F
    try:
        return date(year, month, day)
    except ValueError:
        return None


def parse_commands_revision(data: bytes) -> int:
    """Decode GetCommandsRevision (opcode 0) payload."""
    return data[0] if data else 0


def parse_get_model(data: bytes, command_version: int) -> ModelInfo:
    """Decode GetModel (opcode 1) payload without ASCII corruption of trailing binary bytes."""
    sep = data_separator(command_version)
    parts = data.split(sep, 6)
    if len(parts) < 7:
        raise ProtocolError(
            f"Expected 7 segments in GetModel payload, got {len(parts)}"
        )

    board_serial = parts[0].decode("ascii", errors="replace")
    firmware_version = parts[1].decode("ascii", errors="replace")
    parsed_cmd_ver = parts[2][0] if parts[2] else command_version
    model = parts[3].decode("ascii", errors="replace")
    bootloader_version = parts[4].decode("ascii", errors="replace") if parts[4] else None
    mac_address = parts[5].decode("ascii", errors="replace") if parts[5] else None
    telemetry = parts[6]

    if len(telemetry) < 18:
        raise ProtocolError(
            f"GetModel telemetry block too short ({len(telemetry)} bytes, expected >= 18)"
        )

    try:
        grinder_type = GrinderType(telemetry[0])
    except ValueError as exc:
        raise ProtocolError(f"Unknown grinder type byte: {telemetry[0]}") from exc

    remaining_ticks = struct.unpack_from(">I", telemetry, 1)[0]
    dose_raw = struct.unpack_from(">I", telemetry, 5)[0]
    partial_raw = struct.unpack_from(">I", telemetry, 9)[0]
    remaining_doses_raw = struct.unpack_from(">i", telemetry, 13)[0]

    flags = telemetry[17]
    battery_ok = ((flags >> 3) & 1) == 1
    is_cup_present = ((flags >> 2) & 1) == 1
    try:
        lock_mode = LockMode(flags & 0x03)
    except ValueError as exc:
        raise ProtocolError(f"Invalid lock_mode bits in GetModel: {flags & 0x03}") from exc

    available_raw = 0
    if len(telemetry) >= 22:
        available_raw = struct.unpack_from(">i", telemetry, 18)[0]

    last_refill_date: date | None = None
    last_burr_change_date: date | None = None
    if len(telemetry) >= 26:
        refill_packed, burr_packed = struct.unpack_from(">hh", telemetry, 22)
        last_refill_date = _decode_packed_date(refill_packed)
        last_burr_change_date = _decode_packed_date(burr_packed)

    manufacturer = "SYEN" if firmware_version.startswith("W") else "ELEMASTER"

    return ModelInfo(
        board_serial_number=board_serial,
        firmware_version=firmware_version,
        commands_version=parsed_cmd_ver,
        model=model,
        manufacturer=manufacturer,
        bootloader_version=bootloader_version,
        mac_address=mac_address,
        grinder_type=grinder_type,
        burr_remaining_seconds=remaining_ticks * 0.05,
        dose_count=dose_raw / 100.0,
        partial_dose_count=partial_raw / 100.0,
        remaining_dose_count=remaining_doses_raw / 100.0,
        available_dose_count=available_raw / 100.0,
        battery_ok=battery_ok,
        is_cup_present=is_cup_present,
        lock_mode=lock_mode,
        last_refill_date=last_refill_date,
        last_burr_change_date=last_burr_change_date,
    )


def parse_grinding_configuration(data: bytes) -> GrindingConfiguration:
    """Decode the 17-byte GrindingConfiguration payload (opcode 12)."""
    if len(data) != 17:
        raise ProtocolError(f"Expected 17 bytes for GrindingConfiguration, got {len(data)}")

    s_raw, d_raw, t_raw, max_s_raw, max_d_raw, max_t_raw = struct.unpack_from(
        ">HHHHHH", data, 0
    )

    for label, val, max_val in (
        ("Single dose", s_raw, max_s_raw),
        ("Double dose", d_raw, max_d_raw),
        ("Triple dose", t_raw, max_t_raw),
    ):
        if val < MIN_DOSE_RAW or val > max_val:
            raise ProtocolError(
                f"{label} raw value {val} out of bounds [{MIN_DOSE_RAW}, {max_val}]"
            )

    s_pause, d_pause, t_pause = data[12], data[13], data[14]
    for label, pct in (
        ("Single pause", s_pause),
        ("Double pause", d_pause),
        ("Triple pause", t_pause),
    ):
        if pct < MIN_PAUSE_PCT or pct > MAX_PAUSE_PCT:
            raise ProtocolError(
                f"{label} percentage {pct} out of bounds [{MIN_PAUSE_PCT}, {MAX_PAUSE_PCT}]"
            )

    flags_high = data[15]
    flags_low = data[16]

    lock_val = ((flags_high & 0x01) << 1) | (flags_low >> 7)
    try:
        lock_mode = LockMode(lock_val)
    except ValueError as exc:
        raise ProtocolError(f"Invalid lock_mode value: {lock_val}") from exc

    return GrindingConfiguration(
        single_dose=s_raw / 100.0,
        double_dose=d_raw / 100.0,
        triple_dose=t_raw / 100.0,
        max_single_dose=max_s_raw / 100.0,
        max_double_dose=max_d_raw / 100.0,
        max_triple_dose=max_t_raw / 100.0,
        single_dose_pause_pct=s_pause,
        double_dose_pause_pct=d_pause,
        triple_dose_pause_pct=t_pause,
        single_dose_pause_enabled=bool(flags_low & 0x01),
        double_dose_pause_enabled=bool(flags_low & 0x02),
        triple_dose_pause_enabled=bool(flags_low & 0x04),
        double_dose_multiplier_enabled=bool(flags_low & 0x08),
        triple_dose_multiplier_enabled=bool(flags_low & 0x10),
        manual_dose_enabled=bool(flags_low & 0x20),
        time_lock_enabled=bool(flags_low & 0x40),
        lock_mode=lock_mode,
        is_cup_present=bool(flags_high & 0x02),
        is_weight=bool(flags_high & 0x04),
    )


def encode_grinding_configuration(cfg: GrindingConfiguration) -> bytes:
    """Validate and encode a GrindingConfiguration into its 17-byte payload (opcode 11)."""
    s_raw = round(cfg.single_dose * 100)
    d_raw = round(cfg.double_dose * 100)
    t_raw = round(cfg.triple_dose * 100)
    max_s_raw = round(cfg.max_single_dose * 100)
    max_d_raw = round(cfg.max_double_dose * 100)
    max_t_raw = round(cfg.max_triple_dose * 100)

    for label, val, max_val in (
        ("Single dose", s_raw, max_s_raw),
        ("Double dose", d_raw, max_d_raw),
        ("Triple dose", t_raw, max_t_raw),
    ):
        if val < MIN_DOSE_RAW or val > max_val:
            raise ProtocolError(
                f"{label} {val / 100.0:.2f} out of bounds [{MIN_DOSE_RAW / 100.0:.2f}, {max_val / 100.0:.2f}]"
            )

    for label, pct in (
        ("Single pause", cfg.single_dose_pause_pct),
        ("Double pause", cfg.double_dose_pause_pct),
        ("Triple pause", cfg.triple_dose_pause_pct),
    ):
        if pct < MIN_PAUSE_PCT or pct > MAX_PAUSE_PCT:
            raise ProtocolError(
                f"{label} percentage {pct} out of bounds [{MIN_PAUSE_PCT}, {MAX_PAUSE_PCT}]"
            )

    lock_int = int(cfg.lock_mode)
    flags_low = 0
    if cfg.single_dose_pause_enabled:
        flags_low |= 0x01
    if cfg.double_dose_pause_enabled:
        flags_low |= 0x02
    if cfg.triple_dose_pause_enabled:
        flags_low |= 0x04
    if cfg.double_dose_multiplier_enabled:
        flags_low |= 0x08
    if cfg.triple_dose_multiplier_enabled:
        flags_low |= 0x10
    if cfg.manual_dose_enabled:
        flags_low |= 0x20
    if cfg.time_lock_enabled:
        flags_low |= 0x40
    flags_low |= (lock_int & 0x01) << 7

    flags_high = (lock_int & 0x03) >> 1
    if cfg.is_cup_present:
        flags_high |= 0x02
    if cfg.is_weight:
        flags_high |= 0x04

    return struct.pack(
        ">HHHHHHBBBBB",
        s_raw,
        d_raw,
        t_raw,
        max_s_raw,
        max_d_raw,
        max_t_raw,
        cfg.single_dose_pause_pct,
        cfg.double_dose_pause_pct,
        cfg.triple_dose_pause_pct,
        flags_high,
        flags_low,
    )


def parse_service_info(data: bytes, command_version: int) -> ServiceInfo:
    """Decode GetServiceInfo (opcode 10) response."""
    sep = data_separator(command_version)
    parts = data.split(sep, 1)
    if len(parts) < 2:
        raise ProtocolError(f"Expected 2 fields in GetServiceInfo, got {len(parts)}")
    return ServiceInfo(
        pin_code=parts[0].decode("ascii", errors="replace"),
        contact_number=parts[1].decode("ascii", errors="replace"),
    )


def encode_service_info(info: ServiceInfo, command_version: int) -> bytes:
    """Encode SetServiceInfo (opcode 9) payload."""
    sep = data_separator(command_version)
    return info.pin_code.encode("ascii") + sep + info.contact_number.encode("ascii")


def parse_log_size(data: bytes) -> int:
    """Decode GetLogSize (opcode 5) 3-byte big-endian record count."""
    if len(data) < 3:
        raise ProtocolError(f"Expected 3 bytes for GetLogSize, got {len(data)}")
    return (data[0] << 16) | (data[1] << 8) | data[2]


def parse_log_items(data: bytes, command_version: int) -> list[DoseLogItem]:
    """Decode GetLogItems (opcode 4) response (10B/item Rev2, 11B/item Rev3)."""
    is_rev3 = command_version >= 3
    record_len = 11 if is_rev3 else 10
    if len(data) % record_len != 0:
        raise ProtocolError(
            f"Expected payload length multiple of {record_len}, got {len(data)}"
        )

    items: list[DoseLogItem] = []
    for offset in range(0, len(data), record_len):
        rec = data[offset : offset + record_len]
        dose_count = struct.unpack_from(">I", rec, 0)[0] / 100.0
        b4, b5, b6, b7 = rec[4], rec[5], rec[6], rec[7]
        unit_type = DoseUnitType((b4 >> 3) & 1) if is_rev3 else DoseUnitType.TIME
        is_valid_ts = ((b4 >> 5) & 1) == 1
        second = (rec[10] & 0x3F) if is_rev3 else 0
        timestamp: datetime | None = None
        if is_valid_ts:
            year = 2000 + ((b4 & 0x1F) << 2) + (b5 >> 6)
            month = (b5 & 0x3C) >> 2
            day = ((b5 & 0x03) << 3) + (b6 >> 5)
            hour = b6 & 0x1F
            minute = b7 >> 2
            try:
                timestamp = datetime(year, month, day, hour, minute, second)
            except ValueError:
                timestamp = None
        dose_type = DoseType(b7 & 0x03)
        dose_value = struct.unpack_from(">H", rec, 8)[0] / 100.0
        items.append(
            DoseLogItem(
                dose_count=dose_count,
                dose_value=dose_value,
                dose_type=dose_type,
                unit_type=unit_type,
                timestamp=timestamp,
            )
        )
    return items


def parse_refill_log_items(data: bytes) -> list[RefillLogItem]:
    """Decode GetLogRefill (opcode 19) 14-byte records."""
    record_len = 14
    if len(data) % record_len != 0:
        raise ProtocolError(
            f"Expected payload length multiple of {record_len}, got {len(data)}"
        )
    items: list[RefillLogItem] = []
    for offset in range(0, len(data), record_len):
        rec = data[offset : offset + record_len]
        cnt_doses = struct.unpack_from(">I", rec, 0)[0] // 100
        left_doses = struct.unpack_from(">i", rec, 4)[0] // 100
        refill_doses = struct.unpack_from(">i", rec, 8)[0] // 100
        packed_date = struct.unpack_from(">h", rec, 12)[0]
        items.append(
            RefillLogItem(
                cnt_doses=cnt_doses,
                left_doses=left_doses,
                refill_doses=refill_doses,
                refill_date=_decode_packed_date(packed_date),
            )
        )
    return items


def encode_refill(doses: float, refill_date: date | None = None) -> bytes:
    """Encode RefillCommand (opcode 15) 6-byte payload."""
    if doses <= 0:
        raise ProtocolError(f"Refill dose count must be > 0, got {doses}")
    target_date = refill_date or date.today()
    year_off = target_date.year - 2000
    if year_off < 0 or year_off > 63:
        raise ProtocolError(f"Refill year out of packed 6-bit range: {target_date.year}")
    packed_date = (year_off << 9) | (target_date.month << 5) | target_date.day
    return struct.pack(">IH", round(doses * 100), packed_date)


def parse_refill_response(data: bytes) -> float:
    """Decode Refill (opcode 15) 4-byte remaining dose count response."""
    if len(data) != 4:
        raise ProtocolError(f"Expected 4 bytes for Refill response, got {len(data)}")
    return struct.unpack_from(">I", data, 0)[0] / 100.0


def build_firmware_packets(
    payload: bytes,
    command_version: int,
    *,
    include_terminator: bool,
    start_sequence: int | None,
) -> list[bytes]:
    """Build multi-page UpdateFirmware (opcode 2) frames matching ELEMASTER or SYEN."""
    if not payload:
        raise ProtocolError("Firmware payload cannot be empty")
    chunk_size = 256
    num_segments = (len(payload) + chunk_size - 1) // chunk_size
    if num_segments > 0xFFFF:
        raise ProtocolError(
            f"Firmware payload too large ({len(payload)} bytes, {num_segments} segments)"
        )

    packets: list[bytes] = []
    for seg_idx in range(num_segments):
        chunk = payload[seg_idx * chunk_size : (seg_idx + 1) * chunk_size]
        seg_payload = struct.pack(">H", seg_idx) + chunk
        seq = 0 if start_sequence is None else ((start_sequence + seg_idx) & 0xFF)
        packets.append(
            build_request(CommandCode.UPDATE_FIRMWARE, seq, command_version, seg_payload)
        )

    if include_terminator:
        seq = 0 if start_sequence is None else ((start_sequence + num_segments) & 0xFF)
        packets.append(
            build_request(CommandCode.UPDATE_FIRMWARE, seq, command_version, b"")
        )

    return packets
