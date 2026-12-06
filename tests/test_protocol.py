"""Unit tests for the Mazzer binary LAN protocol codec."""

from __future__ import annotations

import struct
import unittest
from datetime import date

from mazzer_mqtt.protocol import (
    AcknowledgeValue,
    CommandCode,
    DoseType,
    DoseUnitType,
    GrinderType,
    GrindingConfiguration,
    LockMode,
    ProtocolError,
    build_firmware_packets,
    build_request,
    calculate_checksum,
    encode_grinding_configuration,
    encode_refill,
    encode_service_info,
    parse_commands_revision,
    parse_get_model,
    parse_grinding_configuration,
    parse_log_items,
    parse_log_size,
    parse_refill_log_items,
    parse_refill_response,
    parse_response,
    parse_service_info,
)


def _pack_date(d: date) -> int:
    return ((d.year - 2000) << 9) | (d.month << 5) | d.day


def _make_response(seq: int, ack: int, payload: bytes = b"") -> bytes:
    header = struct.pack(">BHBB", 0xAA, len(payload), seq, ack)
    body = header + payload
    return body + bytes([calculate_checksum(body)])


class TestFraming(unittest.TestCase):
    def test_exact_hex_requests(self) -> None:
        rev_req = build_request(CommandCode.GET_COMMANDS_REVISION, 1, 0)
        self.assertEqual(rev_req, bytes.fromhex("AA 00 00 01 00 00 AC"))

        model_req = build_request(CommandCode.GET_MODEL, 2, 3)
        self.assertEqual(model_req, bytes.fromhex("AA 00 00 02 03 01 B1"))

        cfg_req = build_request(CommandCode.GET_GRINDING_CONFIGURATION, 3, 3)
        self.assertEqual(cfg_req, bytes.fromhex("AA 00 00 03 03 0C BD"))

    def test_response_round_trip_and_errors(self) -> None:
        raw = bytes.fromhex("AA 00 01 01 00 03 B0")
        resp = parse_response(raw)
        self.assertEqual(resp.sequence_number, 1)
        self.assertTrue(resp.ok)
        self.assertEqual(parse_commands_revision(resp.data), 3)

        # Unknown command (0x80)
        nack = parse_response(_make_response(4, AcknowledgeValue.UNKNOWN_COMMAND))
        self.assertFalse(nack.ok)
        self.assertEqual(nack.acknowledge, AcknowledgeValue.UNKNOWN_COMMAND)

        # Command not executed (0x81) with ASCII error
        not_exec = parse_response(
            _make_response(5, AcknowledgeValue.COMMAND_NOT_EXECUTED, b"LOCKED")
        )
        self.assertFalse(not_exec.ok)
        self.assertEqual(not_exec.error_message, "LOCKED")

    def test_invalid_frames_raise_protocol_error(self) -> None:
        with self.assertRaises(ProtocolError):
            parse_response(b"\xAA\x00\x00")
        with self.assertRaises(ProtocolError):
            parse_response(bytes.fromhex("BB 00 00 01 00 AC"))
        with self.assertRaises(ProtocolError):
            parse_response(bytes.fromhex("AA 00 01 01 00 03 FF"))
        with self.assertRaises(ProtocolError):
            parse_response(bytes.fromhex("AA 00 05 01 00 03 B0"))


class TestGetModel(unittest.TestCase):
    def _build_telemetry(
        self,
        grinder_type: int = GrinderType.PVD,
        remaining_hours: float = 75.0,
        dose_count: float = 1234.50,
        partial_dose_count: float = 42.00,
        remaining_dose_count: float = -15.50,
        battery_ok: bool = True,
        cup_present: bool = True,
        lock_mode: LockMode = LockMode.ON,
        available_dose_count: float = 500.00,
        refill_date: date | None = date(2026, 3, 15),
        burr_date: date | None = date(2025, 11, 1),
    ) -> bytes:
        ticks = round((remaining_hours * 3600.0) / 0.05)
        flags = (
            ((1 if battery_ok else 0) << 3)
            | ((1 if cup_present else 0) << 2)
            | int(lock_mode)
        )
        refill_packed = _pack_date(refill_date) if refill_date else 0
        burr_packed = _pack_date(burr_date) if burr_date else 0
        return struct.pack(
            ">BIIIiBihh",
            grinder_type,
            ticks,
            round(dose_count * 100),
            round(partial_dose_count * 100),
            round(remaining_dose_count * 100),
            flags,
            round(available_dose_count * 100),
            refill_packed,
            burr_packed,
        )

    def test_parse_rev3_mini_g_with_high_bytes_and_separator_in_telemetry(self) -> None:
        # Note: ticks & counters intentionally include 0x00 and >= 0x80 bytes
        telemetry = self._build_telemetry(
            grinder_type=GrinderType.PVD,
            remaining_hours=75.0,  # 75 / 150 = 50% for Mini g PVD
            dose_count=168430.09,  # high byte >= 0x80 and 0x00 bytes
            partial_dose_count=128.00,
            remaining_dose_count=-250.25,
            battery_ok=False,
            cup_present=True,
            lock_mode=LockMode.LOCKED,
            available_dose_count=1000.0,
        )
        self.assertIn(0x00, telemetry)
        self.assertTrue(any(b >= 0x80 for b in telemetry))

        payload = b"\x00".join(
            [
                b"BRD1234567",
                b"W03.10.00",
                b"\x03",
                b"Mini g",
                b"BL1.0",
                b"AA:BB:CC:DD:EE:FF",
                telemetry,
            ]
        )
        info = parse_get_model(payload, command_version=3)
        self.assertEqual(info.board_serial_number, "BRD1234567")
        self.assertEqual(info.firmware_version, "W03.10.00")
        self.assertEqual(info.manufacturer, "SYEN")
        self.assertEqual(info.commands_version, 3)
        self.assertEqual(info.model, "Mini g")
        self.assertEqual(info.bootloader_version, "BL1.0")
        self.assertEqual(info.mac_address, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(info.grinder_type, GrinderType.PVD)
        self.assertAlmostEqual(info.burr_remaining_hours, 75.0, places=2)
        self.assertAlmostEqual(info.burr_life_remaining_pct, 50.0, places=2)
        self.assertAlmostEqual(info.dose_count, 168430.09, places=2)
        self.assertAlmostEqual(info.partial_dose_count, 128.0, places=2)
        self.assertAlmostEqual(info.remaining_dose_count, -250.25, places=2)
        self.assertFalse(info.battery_ok)
        self.assertTrue(info.is_cup_present)
        self.assertEqual(info.lock_mode, LockMode.LOCKED)
        self.assertAlmostEqual(info.available_dose_count, 1000.0, places=2)
        self.assertEqual(info.last_refill_date, date(2026, 3, 15))
        self.assertEqual(info.last_burr_change_date, date(2025, 11, 1))

    def test_parse_rev2_with_pipe_byte_inside_telemetry(self) -> None:
        # 0x7C == '|' inside dose_count (0x00007C00 = 31744 -> 317.44)
        telemetry = self._build_telemetry(
            grinder_type=GrinderType.STANDARD,
            remaining_hours=25.0,  # 25 / 50 = 50% for Mini g Standard
            dose_count=317.44,
            remaining_dose_count=250.0,
            available_dose_count=500.0,
            battery_ok=True,
            cup_present=False,
            lock_mode=LockMode.OFF,
            burr_date=None,
        )
        self.assertIn(ord("|"), telemetry)
        payload = b"|".join(
            [
                b"ELM999",
                b"02680",
                b"\x02",
                b"Mini g",
                b"0100",
                b"11:22:33:44:55:66",
                telemetry,
            ]
        )
        info = parse_get_model(payload, command_version=2)
        self.assertEqual(info.manufacturer, "ELEMASTER")
        self.assertEqual(info.commands_version, 2)
        self.assertAlmostEqual(info.dose_count, 317.44, places=2)
        self.assertAlmostEqual(info.burr_life_remaining_pct, 50.0, places=2)
        self.assertAlmostEqual(info.remaining_doses_pct, 50.0, places=2)
        self.assertTrue(info.battery_ok)
        self.assertFalse(info.is_cup_present)
        self.assertEqual(info.lock_mode, LockMode.OFF)
        self.assertIsNone(info.last_burr_change_date)


class TestGrindingConfiguration(unittest.TestCase):
    def test_round_trip_weight_and_lock_modes(self) -> None:
        for lock_mode in (LockMode.OFF, LockMode.ON, LockMode.LOCKED):
            for is_weight in (True, False):
                cfg = GrindingConfiguration(
                    single_dose=9.25,
                    double_dose=18.50,
                    triple_dose=24.00,
                    max_single_dose=20.00,
                    max_double_dose=30.00,
                    max_triple_dose=40.00,
                    single_dose_pause_pct=45,
                    double_dose_pause_pct=60,
                    triple_dose_pause_pct=90,
                    single_dose_pause_enabled=True,
                    double_dose_pause_enabled=False,
                    triple_dose_pause_enabled=True,
                    double_dose_multiplier_enabled=True,
                    triple_dose_multiplier_enabled=False,
                    manual_dose_enabled=True,
                    time_lock_enabled=False,
                    lock_mode=lock_mode,
                    is_cup_present=True,
                    is_weight=is_weight,
                )
                encoded = encode_grinding_configuration(cfg)
                self.assertEqual(len(encoded), 17)
                decoded = parse_grinding_configuration(encoded)
                self.assertEqual(decoded, cfg)
                self.assertEqual(decoded.unit, "g" if is_weight else "s")

    def test_out_of_bounds_rejected(self) -> None:
        base = GrindingConfiguration(
            single_dose=9.0,
            double_dose=18.0,
            triple_dose=24.0,
            max_single_dose=15.0,
            max_double_dose=25.0,
            max_triple_dose=35.0,
            single_dose_pause_pct=50,
            double_dose_pause_pct=50,
            triple_dose_pause_pct=50,
            single_dose_pause_enabled=False,
            double_dose_pause_enabled=False,
            triple_dose_pause_enabled=False,
            double_dose_multiplier_enabled=False,
            triple_dose_multiplier_enabled=False,
            manual_dose_enabled=True,
            time_lock_enabled=False,
            lock_mode=LockMode.OFF,
            is_cup_present=False,
            is_weight=True,
        )
        too_low = GrindingConfiguration(**{**base.__dict__, "single_dose": 0.20})
        with self.assertRaises(ProtocolError):
            encode_grinding_configuration(too_low)

        too_high = GrindingConfiguration(**{**base.__dict__, "double_dose": 25.01})
        with self.assertRaises(ProtocolError):
            encode_grinding_configuration(too_high)

        bad_pause = GrindingConfiguration(**{**base.__dict__, "single_dose_pause_pct": 29})
        with self.assertRaises(ProtocolError):
            encode_grinding_configuration(bad_pause)


class TestLogsAndService(unittest.TestCase):
    def test_service_info_rev2_and_rev3(self) -> None:
        raw_v2 = encode_service_info(
            parse_service_info(b"1234|+390415551234", 2), 2
        )
        self.assertEqual(raw_v2, b"1234|+390415551234")
        raw_v3 = encode_service_info(
            parse_service_info(b"0000\x00+15550100", 3), 3
        )
        self.assertEqual(raw_v3, b"0000\x00+15550100")

    def test_log_size_and_items_rev2_and_rev3(self) -> None:
        self.assertEqual(parse_log_size(bytes([0x01, 0x00, 0x05])), 65541)

        # Pack timestamp 2026-04-05 14:32:45 (valid=1, unit=Time=0, type=Double=2)
        year_off = 26
        month = 4
        day = 5
        hour = 14
        minute = 32
        second = 45
        b4 = 0x20 | ((year_off >> 2) & 0x1F)
        b5 = ((year_off & 0x03) << 6) | (month << 2) | (day >> 3)
        b6 = ((day & 0x07) << 5) | hour
        b7 = (minute << 2) | DoseType.DOUBLE

        rec_v2 = struct.pack(">IBBBBHB", 10050, b4, b5, b6, b7, 1850, second)
        items_v3 = parse_log_items(rec_v2, command_version=3)
        self.assertEqual(len(items_v3), 1)
        self.assertAlmostEqual(items_v3[0].dose_count, 100.50)
        self.assertAlmostEqual(items_v3[0].dose_value, 18.50)
        self.assertEqual(items_v3[0].dose_type, DoseType.DOUBLE)
        self.assertEqual(items_v3[0].unit_type, DoseUnitType.TIME)
        self.assertEqual(items_v3[0].timestamp.year, 2026)
        self.assertEqual(items_v3[0].timestamp.month, 4)
        self.assertEqual(items_v3[0].timestamp.day, 5)
        self.assertEqual(items_v3[0].timestamp.hour, 14)
        self.assertEqual(items_v3[0].timestamp.minute, 32)
        self.assertEqual(items_v3[0].timestamp.second, 45)

        items_v2 = parse_log_items(rec_v2[:10], command_version=2)
        self.assertEqual(items_v2[0].timestamp.second, 0)

    def test_refill_log_items(self) -> None:
        packed = _pack_date(date(2026, 1, 20))
        rec = struct.pack(">Iiih", 10000, 2500, 50000, packed)
        items = parse_refill_log_items(rec)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cnt_doses, 100)
        self.assertEqual(items[0].left_doses, 25)
        self.assertEqual(items[0].refill_doses, 500)
        self.assertEqual(items[0].refill_date, date(2026, 1, 20))

    def test_refill_encode_and_parse(self) -> None:
        raw = encode_refill(250.5, date(2026, 3, 15))
        self.assertEqual(len(raw), 6)
        dose_raw, packed_date = struct.unpack(">IH", raw)
        self.assertEqual(dose_raw, 25050)
        self.assertEqual(packed_date, _pack_date(date(2026, 3, 15)))
        with self.assertRaises(ProtocolError):
            encode_refill(0)

        self.assertAlmostEqual(
            parse_refill_response(struct.pack(">I", 37550)), 375.50
        )
        with self.assertRaises(ProtocolError):
            parse_refill_response(b"\x00\x01")


class TestFirmwarePackets(unittest.TestCase):
    def test_elemaster_and_syen_packet_generation(self) -> None:
        fw = bytes(range(256)) + b"ABCDEF"  # 262 bytes -> 2 segments (256 + 6)

        elemaster = build_firmware_packets(
            fw, command_version=2, include_terminator=False, start_sequence=None
        )
        self.assertEqual(len(elemaster), 2)
        self.assertEqual(elemaster[0][3], 0)
        self.assertEqual(elemaster[1][3], 0)
        self.assertEqual(struct.unpack_from(">H", elemaster[0], 1)[0], 258)
        self.assertEqual(struct.unpack_from(">H", elemaster[0], 6)[0], 0)
        self.assertEqual(struct.unpack_from(">H", elemaster[1], 1)[0], 8)
        self.assertEqual(struct.unpack_from(">H", elemaster[1], 6)[0], 1)
        self.assertEqual(elemaster[1][8:-1], b"ABCDEF")

        syen = build_firmware_packets(
            fw, command_version=3, include_terminator=True, start_sequence=255
        )
        self.assertEqual(len(syen), 3)
        self.assertEqual([p[3] for p in syen], [255, 0, 1])
        self.assertEqual(struct.unpack_from(">H", syen[-1], 1)[0], 0)
        self.assertEqual(syen[-1][5], CommandCode.UPDATE_FIRMWARE)

        with self.assertRaises(ProtocolError):
            build_firmware_packets(b"", 2, include_terminator=False, start_sequence=None)


if __name__ == "__main__":
    unittest.main()
