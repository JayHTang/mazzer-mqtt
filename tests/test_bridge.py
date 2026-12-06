"""Unit tests for MazzerClient loopback TCP, HA MQTT discovery, and offline handling."""

from __future__ import annotations

import asyncio
import json
import struct
import tempfile
import unittest
from dataclasses import replace
from datetime import date, datetime
from pathlib import Path

from mazzer_mqtt.bridge import MazzerMqttBridge
from mazzer_mqtt.client import GrinderSnapshot, MazzerClient, MazzerConnectionError
from mazzer_mqtt.config import BridgeConfig
from mazzer_mqtt.discovery import (
    build_discovery_configs,
    grinder_availability_topic,
    grinder_state_topic,
)
from mazzer_mqtt.protocol import (
    AcknowledgeValue,
    CommandCode,
    DoseLogItem,
    DoseType,
    DoseUnitType,
    GrinderType,
    GrindingConfiguration,
    LockMode,
    ModelInfo,
    calculate_checksum,
    encode_grinding_configuration,
    parse_grinding_configuration,
)


def _sample_model(model: str = "Mini g", fw: str = "W03.10.00") -> ModelInfo:
    return ModelInfo(
        board_serial_number="SN123456",
        firmware_version=fw,
        commands_version=3,
        model=model,
        manufacturer="SYEN",
        bootloader_version="BL1.0",
        mac_address="AA:BB:CC:DD:EE:FF",
        grinder_type=GrinderType.PVD,
        burr_remaining_seconds=75.0 * 3600.0,
        dose_count=450.0,
        partial_dose_count=12.0,
        remaining_dose_count=120.0,
        available_dose_count=200.0,
        battery_ok=True,
        is_cup_present=False,
        lock_mode=LockMode.OFF,
        last_refill_date=date(2026, 2, 1),
        last_burr_change_date=date(2025, 10, 15),
    )


def _sample_config(is_weight: bool = True) -> GrindingConfiguration:
    return GrindingConfiguration(
        single_dose=9.00,
        double_dose=18.00,
        triple_dose=24.00,
        max_single_dose=15.00,
        max_double_dose=25.00,
        max_triple_dose=35.00,
        single_dose_pause_pct=50,
        double_dose_pause_pct=60,
        triple_dose_pause_pct=70,
        single_dose_pause_enabled=False,
        double_dose_pause_enabled=True,
        triple_dose_pause_enabled=False,
        double_dose_multiplier_enabled=False,
        triple_dose_multiplier_enabled=False,
        manual_dose_enabled=True,
        time_lock_enabled=False,
        lock_mode=LockMode.OFF,
        is_cup_present=False,
        is_weight=is_weight,
    )


class FakeMqttClient:
    def __init__(self) -> None:
        self.published: list[tuple[str, str, int, bool]] = []
        self.latest_by_topic: dict[str, str] = {}
        self.subscriptions: list[tuple[str, int]] = []
        self.connected: bool = True

    def is_connected(self) -> bool:
        return self.connected

    def publish(self, topic: str, payload=None, qos: int = 0, retain: bool = False):
        text = payload.decode("utf-8") if isinstance(payload, bytes) else str(payload)
        self.published.append((topic, text, qos, retain))
        self.latest_by_topic[topic] = text

    def subscribe(self, topic: str, qos: int = 0):
        self.subscriptions.append((topic, qos))


class FakeGrinderClient:
    def __init__(self) -> None:
        self.snapshot: GrinderSnapshot | None = GrinderSnapshot(
            commands_version=3,
            model_info=_sample_model(),
            grinding_config=_sample_config(is_weight=True),
        )
        self.fail_with: Exception | None = None
        self.written_configs: list[GrindingConfiguration] = []
        self.refills: list[float] = []
        self.log_total_size: int = 0
        self.log_items: list[DoseLogItem] = []
        self.uploaded_firmwares: list[tuple[bytes, str | None]] = []

    async def poll_snapshot(self) -> GrinderSnapshot:
        if self.fail_with is not None:
            raise self.fail_with
        assert self.snapshot is not None
        return self.snapshot

    async def get_grinding_configuration(self) -> GrindingConfiguration:
        if self.fail_with is not None:
            raise self.fail_with
        assert self.snapshot is not None
        return self.snapshot.grinding_config

    async def set_grinding_configuration(self, config: GrindingConfiguration) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        self.written_configs.append(config)
        assert self.snapshot is not None
        self.snapshot = replace(self.snapshot, grinding_config=config)

    async def fetch_recent_logs(
        self,
        last_known_size: int | None = None,
        max_initial_fetch: int = 100,
        command_version: int | None = None,
    ) -> tuple[int, list[DoseLogItem]]:
        if self.log_total_size == 0 or last_known_size == self.log_total_size:
            return self.log_total_size, []
        if last_known_size is None or self.log_total_size < last_known_size:
            return self.log_total_size, list(self.log_items[-max_initial_fetch:])
        delta = self.log_total_size - last_known_size
        return self.log_total_size, list(self.log_items[-delta:])

    async def refill_doses(
        self,
        doses: float,
        refill_date: date | None = None,
        command_version: int | None = None,
    ) -> float:
        self.refills.append(doses)
        assert self.snapshot is not None
        new_remaining = self.snapshot.model_info.remaining_dose_count + doses
        self.snapshot = replace(
            self.snapshot,
            model_info=replace(
                self.snapshot.model_info,
                remaining_dose_count=new_remaining,
                available_dose_count=doses,
            ),
        )
        return new_remaining

    async def upload_firmware(
        self,
        payload: bytes,
        *,
        manufacturer: str | None = None,
        command_version: int | None = None,
        progress_cb=None,
        chunk_timeout: float = 30.0,
        max_retries: int = 3,
    ) -> int:
        self.uploaded_firmwares.append((payload, manufacturer))
        if progress_cb is not None:
            progress_cb(0.5, 1, 2)
            progress_cb(1.0, 2, 2)
        return 2


class TestDiscovery(unittest.TestCase):
    def test_discovery_weight_vs_time_and_dual_availability(self) -> None:
        model = _sample_model()
        weight_cfg = _sample_config(is_weight=True)
        configs = build_discovery_configs(
            device_id="sn123456",
            device_name="Mazzer Mini g",
            model_info=model,
            grinding_cfg=weight_cfg,
            base_topic="mazzer",
            discovery_prefix="homeassistant",
            read_only=False,
        )

        double_topic = "homeassistant/number/mazzer_sn123456/double_dose/config"
        self.assertIn(double_topic, configs)
        double_cfg = configs[double_topic]
        self.assertEqual(double_cfg["unit_of_measurement"], "g")
        self.assertEqual(double_cfg["min"], 0.30)
        self.assertEqual(double_cfg["max"], 25.00)
        self.assertEqual(double_cfg["availability_mode"], "all")
        self.assertEqual(
            [a["topic"] for a in double_cfg["availability"]],
            ["mazzer/bridge/status", "mazzer/sn123456/availability"],
        )

        # Time mode switches unit to "s"
        time_configs = build_discovery_configs(
            device_id="sn123456",
            device_name="Mazzer Mini",
            model_info=model,
            grinding_cfg=_sample_config(is_weight=False),
            read_only=False,
        )
        self.assertEqual(time_configs[double_topic]["unit_of_measurement"], "s")

        # Read-only omits numbers and switches
        ro_configs = build_discovery_configs(
            device_id="sn123456",
            device_name="Mazzer Mini g",
            model_info=model,
            grinding_cfg=weight_cfg,
            read_only=True,
        )
        self.assertNotIn(double_topic, ro_configs)
        self.assertIn("homeassistant/sensor/mazzer_sn123456/total_doses/config", ro_configs)
        self.assertIn(
            "homeassistant/binary_sensor/mazzer_sn123456/rtc_battery_low/config",
            ro_configs,
        )
        self.assertIn("homeassistant/sensor/mazzer_sn123456/lock_mode/config", ro_configs)
        self.assertNotIn("homeassistant/select/mazzer_sn123456/lock_mode/config", ro_configs)
        self.assertIn("homeassistant/sensor/mazzer_sn123456/shots_today_total/config", ro_configs)

        # Writable mode replaces lock_mode sensor with select and exposes multipliers, refill, firmware
        self.assertNotIn("homeassistant/sensor/mazzer_sn123456/lock_mode/config", configs)
        self.assertIn("homeassistant/select/mazzer_sn123456/lock_mode/config", configs)
        self.assertEqual(
            configs["homeassistant/select/mazzer_sn123456/lock_mode/config"]["options"],
            ["off", "on", "locked"],
        )
        self.assertIn(
            "homeassistant/switch/mazzer_sn123456/double_dose_multiplier_enabled/config",
            configs,
        )
        self.assertIn(
            "homeassistant/switch/mazzer_sn123456/triple_dose_multiplier_enabled/config",
            configs,
        )
        self.assertIn("homeassistant/number/mazzer_sn123456/refill_doses_amount/config", configs)
        add_btn = configs["homeassistant/button/mazzer_sn123456/add_refill_doses/config"]
        self.assertNotIn("state_topic", add_btn)
        self.assertEqual(add_btn["payload_press"], "PRESS")

        fw_configs = build_discovery_configs(
            device_id="sn123456",
            device_name="Mazzer Mini g",
            model_info=model,
            grinding_cfg=weight_cfg,
            firmware_files=["minig_2.6.mem"],
        )
        self.assertEqual(
            fw_configs["homeassistant/select/mazzer_sn123456/firmware_file/config"]["options"],
            ["none", "minig_2.6.mem"],
        )
        self.assertIn("homeassistant/button/mazzer_sn123456/upload_firmware/config", fw_configs)
        self.assertIn(
            "homeassistant/sensor/mazzer_sn123456/firmware_upload_progress/config",
            fw_configs,
        )

        # Nullable sensors guard against JSON null -> literal "None" warnings
        for field in (
            "remaining_doses_pct",
            "burr_life_remaining_pct",
            "last_burr_change",
            "last_refill_date",
            "log_total_records",
            "last_shot_type",
            "last_shot_dose",
            "last_shot_timestamp",
        ):
            topic = f"homeassistant/sensor/mazzer_sn123456/{field}/config"
            self.assertIn("is not none", configs[topic]["value_template"])


class TestBridgeLifecycleAndCommands(unittest.IsolatedAsyncioTestCase):
    async def test_overnight_power_off_and_morning_recovery(self) -> None:
        fake_mqtt = FakeMqttClient()
        fake_client = FakeGrinderClient()
        cfg = BridgeConfig(
            mazzer_host="192.168.1.50",
            offline_threshold=2,
            mqtt_base_topic="mazzer",
        )
        bridge = MazzerMqttBridge(cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)

        # 1. Online poll publishes discovery, availability="online", and state
        self.assertTrue(await bridge.poll_once())
        avail_topic = grinder_availability_topic("mazzer", "sn123456")
        state_topic = grinder_state_topic("mazzer", "sn123456")
        self.assertEqual(fake_mqtt.latest_by_topic[avail_topic], "online")
        state = json.loads(fake_mqtt.latest_by_topic[state_topic])
        self.assertEqual(state["dose_unit"], "g")
        self.assertEqual(state["double_dose"], 18.0)

        # 2. Grinder powered off overnight: 1st failure stays above threshold
        fake_client.fail_with = MazzerConnectionError("Connection refused")
        self.assertFalse(await bridge.poll_once())
        self.assertEqual(fake_mqtt.latest_by_topic[avail_topic], "online")

        # 3. 2nd consecutive failure crosses offline_threshold -> marks unavailable
        self.assertFalse(await bridge.poll_once())
        self.assertEqual(fake_mqtt.latest_by_topic[avail_topic], "offline")
        self.assertIs(bridge.grinder_online, False)

        # 4. Grinder powered back on in the morning -> transitions back online
        fake_client.fail_with = None
        self.assertTrue(await bridge.poll_once())
        self.assertEqual(fake_mqtt.latest_by_topic[avail_topic], "online")
        self.assertIs(bridge.grinder_online, True)

    async def test_mqtt_resubscribes_after_reconnect(self) -> None:
        fake_mqtt = FakeMqttClient()
        fake_mqtt.connected = False
        fake_client = FakeGrinderClient()
        cfg = BridgeConfig(mazzer_host="192.168.1.50", mqtt_base_topic="mazzer")
        bridge = MazzerMqttBridge(cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)

        # Polling while MQTT is disconnected must not mark command topic as subscribed
        self.assertTrue(await bridge.poll_once())
        self.assertIsNone(bridge._subscribed_device_id)
        self.assertNotIn(("mazzer/sn123456/set/#", 1), fake_mqtt.subscriptions)

        # When MQTT connects, bridge subscribes to command wildcard
        fake_mqtt.connected = True
        bridge._on_mqtt_connected()
        self.assertEqual(bridge._subscribed_device_id, "sn123456")
        self.assertEqual(
            fake_mqtt.subscriptions.count(("mazzer/sn123456/set/#", 1)), 1
        )

        # Subsequent reconnect (e.g., broker restart) re-subscribes unconditionally
        bridge._on_mqtt_connected()
        self.assertEqual(
            fake_mqtt.subscriptions.count(("mazzer/sn123456/set/#", 1)), 2
        )

    async def test_startup_while_offline_uses_persisted_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            state_file.write_text(
                json.dumps({"device_id": "sn123456", "device_name": "Mazzer Mini g"}),
                encoding="utf-8",
            )
            fake_mqtt = FakeMqttClient()
            fake_client = FakeGrinderClient()
            fake_client.fail_with = MazzerConnectionError("Timed out")
            cfg = BridgeConfig(
                mazzer_host="192.168.1.50",
                offline_threshold=1,
                state_file=str(state_file),
            )
            bridge = MazzerMqttBridge(cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)
            self.assertFalse(await bridge.poll_once())
            self.assertEqual(
                fake_mqtt.latest_by_topic["mazzer/sn123456/availability"], "offline"
            )

    async def test_mqtt_write_commands_read_modify_write(self) -> None:
        fake_mqtt = FakeMqttClient()
        fake_client = FakeGrinderClient()
        cfg = BridgeConfig(mazzer_host="192.168.1.50")
        bridge = MazzerMqttBridge(cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)
        await bridge.poll_once()

        # Update double dose to 18.75 g
        await bridge.handle_command_message("mazzer/sn123456/set/double_dose", "18.75")
        self.assertEqual(len(fake_client.written_configs), 1)
        written = fake_client.written_configs[0]
        self.assertAlmostEqual(written.double_dose, 18.75)
        self.assertAlmostEqual(written.single_dose, 9.00)
        self.assertTrue(written.is_weight)

        # Toggle switch ON/OFF
        await bridge.handle_command_message("mazzer/sn123456/set/time_lock_enabled", "ON")
        self.assertTrue(fake_client.written_configs[-1].time_lock_enabled)

        # Reject out-of-range dose (> max_double_dose 25.0)
        count_before = len(fake_client.written_configs)
        await bridge.handle_command_message("mazzer/sn123456/set/double_dose", "99.00")
        self.assertEqual(len(fake_client.written_configs), count_before)

        # Read-only blocks writes
        ro_cfg = BridgeConfig(mazzer_host="192.168.1.50", read_only=True)
        ro_bridge = MazzerMqttBridge(ro_cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)
        await ro_bridge.poll_once()
        await ro_bridge.handle_command_message("mazzer/sn123456/set/single_dose", "10.00")
        self.assertEqual(len(fake_client.written_configs), count_before)

    async def test_multipliers_lock_mode_refill_logs_and_firmware_ui(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fw_dir = Path(tmpdir) / "fw"
            fw_dir.mkdir()
            (fw_dir / "minig_2600.mem").write_bytes(b"FIRMWARE_IMAGE_BYTES" * 20)

            fake_mqtt = FakeMqttClient()
            fake_client = FakeGrinderClient()
            now_local = datetime.now().astimezone().replace(tzinfo=None, microsecond=0)
            fake_client.log_total_size = 2
            fake_client.log_items = [
                DoseLogItem(
                    dose_count=449.0,
                    dose_value=9.0,
                    dose_type=DoseType.SINGLE,
                    unit_type=DoseUnitType.WEIGHT,
                    timestamp=now_local,
                ),
                DoseLogItem(
                    dose_count=450.0,
                    dose_value=18.2,
                    dose_type=DoseType.DOUBLE,
                    unit_type=DoseUnitType.WEIGHT,
                    timestamp=now_local,
                ),
            ]
            cfg = BridgeConfig(
                mazzer_host="192.168.1.50",
                firmware_dir=str(fw_dir),
            )
            bridge = MazzerMqttBridge(cfg, grinder_client=fake_client, mqtt_client=fake_mqtt)
            await bridge.poll_once()

            state = json.loads(fake_mqtt.latest_by_topic["mazzer/sn123456/state"])
            self.assertEqual(state["log_total_records"], 2)
            self.assertEqual(state["last_shot_type"], "double")
            self.assertAlmostEqual(state["last_shot_dose"], 18.2)
            self.assertIsNotNone(state["last_shot_timestamp"])
            self.assertEqual(state["shots_today_single"], 1)
            self.assertEqual(state["shots_today_double"], 1)
            self.assertEqual(state["shots_today_total"], 2)
            # Single .mem file auto-selected
            self.assertEqual(state["firmware_file"], "minig_2600.mem")

            # Multiplier + lock_mode writes
            await bridge.handle_command_message(
                "mazzer/sn123456/set/double_dose_multiplier_enabled", "ON"
            )
            self.assertTrue(fake_client.written_configs[-1].double_dose_multiplier_enabled)

            await bridge.handle_command_message("mazzer/sn123456/set/lock_mode", "locked")
            self.assertEqual(fake_client.written_configs[-1].lock_mode, LockMode.LOCKED)

            # Refill number + button press
            await bridge.handle_command_message(
                "mazzer/sn123456/set/refill_doses_amount", "250"
            )
            await bridge.handle_command_message(
                "mazzer/sn123456/set/add_refill_doses", "PRESS"
            )
            self.assertEqual(fake_client.refills, [250])

            # Reject path traversal in firmware_file
            await bridge.handle_command_message(
                "mazzer/sn123456/set/firmware_file", "../secret.mem"
            )
            self.assertEqual(bridge._selected_firmware, "minig_2600.mem")

            # Trigger firmware upload via HA button
            await bridge.handle_command_message(
                "mazzer/sn123456/set/upload_firmware", "PRESS"
            )
            assert bridge._upload_task is not None
            await bridge._upload_task
            self.assertEqual(len(fake_client.uploaded_firmwares), 1)
            state_after = json.loads(fake_mqtt.latest_by_topic["mazzer/sn123456/state"])
            self.assertEqual(state_after["firmware_upload_status"], "completed")
            self.assertEqual(state_after["firmware_upload_progress"], 100.0)


class TestLoopbackTcpClient(unittest.IsolatedAsyncioTestCase):
    async def test_client_against_mock_tcp_grinder(self) -> None:
        grinder_cfg = _sample_config(is_weight=True)
        telemetry = struct.pack(
            ">BIIIiBihh",
            GrinderType.PVD,
            round((75.0 * 3600.0) / 0.05),
            45000,
            1200,
            12000,
            0x08,  # battery ok
            20000,
            0,
            0,
        )
        model_payload = b"\x00".join(
            [
                b"SN123456",
                b"W03.10.00",
                b"\x03",
                b"Mini g",
                b"BL1.0",
                b"AA:BB:CC:DD:EE:FF",
                telemetry,
            ]
        )

        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal grinder_cfg
            hdr = await reader.readexactly(6)
            length = (hdr[1] << 8) | hdr[2]
            rest = await reader.readexactly(length + 1)
            seq = hdr[3]
            cmd = hdr[5]
            payload = rest[:-1]
            if cmd == CommandCode.GET_COMMANDS_REVISION:
                resp_data = bytes([3])
            elif cmd == CommandCode.GET_MODEL:
                resp_data = model_payload
            elif cmd == CommandCode.GET_GRINDING_CONFIGURATION:
                resp_data = encode_grinding_configuration(grinder_cfg)
            elif cmd == CommandCode.SET_GRINDING_CONFIGURATION:
                grinder_cfg = parse_grinding_configuration(payload)
                resp_data = b""
            else:
                resp_data = b""

            resp_body = struct.pack(">BHBB", 0xAA, len(resp_data), seq, AcknowledgeValue.OK) + resp_data
            writer.write(resp_body + bytes([calculate_checksum(resp_body)]))
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(_handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            client = MazzerClient(host="127.0.0.1", port=port)
            snap = await client.poll_snapshot()
            self.assertEqual(snap.commands_version, 3)
            self.assertEqual(snap.model_info.model, "Mini g")
            self.assertAlmostEqual(snap.grinding_config.double_dose, 18.00)

            updated = replace(snap.grinding_config, double_dose=19.25)
            await client.set_grinding_configuration(updated)
            snap2 = await client.poll_snapshot()
            self.assertAlmostEqual(snap2.grinding_config.double_dose, 19.25)
        finally:
            server.close()
            await server.wait_closed()

        # Closed port raises MazzerConnectionError
        with self.assertRaises(MazzerConnectionError):
            await client.poll_snapshot()

    async def test_elemaster_and_syen_firmware_upload_and_refill_loopback(self) -> None:
        fw_bytes = bytes(i % 256 for i in range(600))  # 3 segments: 256 + 256 + 88

        # 1. ELEMASTER mock server: NACK on chunk 0 (tolerated), NACK on chunk 2 attempt 1 (retries from 0)
        attempt_packets: list[list[tuple[int, int, bytes]]] = []

        async def _handle_elemaster(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            session_pkts: list[tuple[int, int, bytes]] = []
            attempt_packets.append(session_pkts)
            try:
                while True:
                    try:
                        hdr = await reader.readexactly(6)
                    except asyncio.IncompleteReadError:
                        break
                    length = (hdr[1] << 8) | hdr[2]
                    rest = await reader.readexactly(length + 1)
                    seq, _ver, cmd = hdr[3], hdr[4], hdr[5]
                    payload = rest[:-1]
                    if cmd == CommandCode.UPDATE_FIRMWARE:
                        seg_idx = struct.unpack_from(">H", payload, 0)[0]
                        session_pkts.append((seq, seg_idx, payload[2:]))
                        if len(attempt_packets) == 1 and seg_idx == 0:
                            ack = AcknowledgeValue.COMMAND_NOT_EXECUTED
                        elif len(attempt_packets) == 1 and seg_idx == 2:
                            ack = AcknowledgeValue.UNKNOWN_COMMAND
                        else:
                            ack = AcknowledgeValue.OK
                        resp_body = struct.pack(">BHBB", 0xAA, 0, seq, ack)
                        writer.write(resp_body + bytes([calculate_checksum(resp_body)]))
                        await writer.drain()
                    elif cmd == CommandCode.REFILL:
                        doses_raw = struct.unpack_from(">I", payload, 0)[0]
                        resp_data = struct.pack(">I", doses_raw + 500)
                        resp_body = struct.pack(">BHBB", 0xAA, 4, seq, AcknowledgeValue.OK) + resp_data
                        writer.write(resp_body + bytes([calculate_checksum(resp_body)]))
                        await writer.drain()
                        break
            finally:
                writer.close()

        srv = await asyncio.start_server(_handle_elemaster, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            client = MazzerClient(host="127.0.0.1", port=port)
            remaining = await client.refill_doses(100, command_version=2)
            self.assertAlmostEqual(remaining, 105.0)
            attempt_packets.clear()

            progress_events: list[float] = []
            sent = await client.upload_firmware(
                fw_bytes,
                manufacturer="ELEMASTER",
                command_version=2,
                progress_cb=lambda frac, _s, _t: progress_events.append(frac),
            )
            self.assertEqual(sent, 3)
            self.assertEqual(len(attempt_packets), 2)
            # Attempt 2 resent all 3 chunks cleanly with seq=0 and no terminator
            self.assertEqual([s for _, s, _ in attempt_packets[1]], [0, 1, 2])
            self.assertTrue(all(seq == 0 for seq, _, _ in attempt_packets[1]))
            self.assertEqual(b"".join(c for _, _, c in attempt_packets[1]), fw_bytes)
            self.assertEqual(progress_events[-1], 1.0)
        finally:
            srv.close()
            await srv.wait_closed()

        # 2. SYEN mock server: expects 3 segments + 0-length terminator with incrementing seq
        syen_packets: list[tuple[int, bytes]] = []

        async def _handle_syen(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                while True:
                    try:
                        hdr = await reader.readexactly(6)
                    except asyncio.IncompleteReadError:
                        break
                    length = (hdr[1] << 8) | hdr[2]
                    rest = await reader.readexactly(length + 1)
                    seq = hdr[3]
                    syen_packets.append((seq, rest[:-1]))
                    resp_body = struct.pack(">BHBB", 0xAA, 0, seq, AcknowledgeValue.OK)
                    writer.write(resp_body + bytes([calculate_checksum(resp_body)]))
                    await writer.drain()
            finally:
                writer.close()

        srv2 = await asyncio.start_server(_handle_syen, "127.0.0.1", 0)
        port2 = srv2.sockets[0].getsockname()[1]
        try:
            client2 = MazzerClient(host="127.0.0.1", port=port2)
            sent2 = await client2.upload_firmware(
                fw_bytes, manufacturer="SYEN", command_version=3
            )
            self.assertEqual(sent2, 4)  # 3 chunks + 1 empty terminator
            self.assertEqual([seq for seq, _ in syen_packets], [1, 2, 3, 4])
            self.assertEqual(syen_packets[-1][1], b"")
        finally:
            srv2.close()
            await srv2.wait_closed()


if __name__ == "__main__":
    unittest.main()
