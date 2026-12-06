"""MQTT bridge service with overnight offline/unavailable state handling."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from .client import (
    GrinderSnapshot,
    LogSummary,
    MazzerClient,
    MazzerCommandRejectedError,
    MazzerConnectionError,
    MazzerError,
    MazzerProtocolError,
    summarize_logs,
)
from .config import BridgeConfig
from .discovery import (
    bridge_availability_topic,
    build_discovery_configs,
    build_state_payload,
    grinder_availability_topic,
    grinder_state_topic,
    sanitize_device_id,
)
from .protocol import (
    MAX_PAUSE_PCT,
    MIN_DOSE_RAW,
    MIN_PAUSE_PCT,
    DoseLogItem,
    GrindingConfiguration,
    LockMode,
)

_LOGGER = logging.getLogger(__name__)

_DOSE_FIELDS = {
    "single_dose": "max_single_dose",
    "double_dose": "max_double_dose",
    "triple_dose": "max_triple_dose",
}

_PAUSE_FIELDS = {
    "single_dose_pause_pct",
    "double_dose_pause_pct",
    "triple_dose_pause_pct",
}

_BOOL_FIELDS = {
    "single_dose_pause_enabled",
    "double_dose_pause_enabled",
    "triple_dose_pause_enabled",
    "double_dose_multiplier_enabled",
    "triple_dose_multiplier_enabled",
    "manual_dose_enabled",
    "time_lock_enabled",
}

_LOCK_MODE_MAP = {
    "off": LockMode.OFF,
    "on": LockMode.ON,
    "locked": LockMode.LOCKED,
}


class MqttClientProtocol(Protocol):
    """Minimal MQTT client interface (satisfied by paho-mqtt and test fakes)."""

    def publish(
        self, topic: str, payload: str | bytes | None = None, qos: int = 0, retain: bool = False
    ) -> Any: ...

    def subscribe(self, topic: str, qos: int = 0) -> Any: ...


def _parse_mqtt_bool(payload: str) -> bool:
    norm = payload.strip().upper()
    if norm in {"ON", "TRUE", "1", "YES"}:
        return True
    if norm in {"OFF", "FALSE", "0", "NO"}:
        return False
    raise ValueError(f"Invalid boolean MQTT command payload: {payload!r}")


class MazzerMqttBridge:
    """Polls a Mazzer grinder over TCP 7758 and bridges telemetry/presets to HA MQTT."""

    def __init__(
        self,
        config: BridgeConfig,
        grinder_client: MazzerClient | None = None,
        mqtt_client: MqttClientProtocol | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self.config = config
        self.client = grinder_client or MazzerClient(
            host=config.mazzer_host,
            port=config.mazzer_port,
            connect_timeout=config.connect_timeout,
            read_timeout=config.read_timeout,
        )
        self._mqtt: MqttClientProtocol | None = mqtt_client
        self._owns_mqtt = mqtt_client is None
        self._loop = loop
        self._stop_event = asyncio.Event()
        self._write_lock = asyncio.Lock()

        self.device_id: str | None = (
            sanitize_device_id(config.device_id) if config.device_id else None
        )
        self.device_name: str | None = config.device_name
        self.consecutive_failures: int = 0
        self.grinder_online: bool | None = None
        self._last_discovery_signature: tuple[Any, ...] | None = None
        self._last_snapshot: GrinderSnapshot | None = None
        self._subscribed_device_id: str | None = None

        self._refill_doses_amount: int = 100
        self._last_log_size: int | None = None
        self._recent_logs: list[DoseLogItem] = []
        self._last_log_summary: LogSummary | None = None
        self._selected_firmware: str = "none"
        self._firmware_files: list[str] = []
        self._firmware_upload_status: str = "idle"
        self._firmware_upload_progress: float = 0.0
        self._upload_in_progress: bool = False
        self._upload_task: asyncio.Task[None] | None = None

        self._load_persisted_identity()

    def _load_persisted_identity(self) -> None:
        if not self.config.state_file:
            return
        path = Path(self.config.state_file)
        if not path.is_file():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            _LOGGER.warning("Failed reading state file %s: %s", path, exc)
            return
        if self.device_id is None and isinstance(data.get("device_id"), str):
            self.device_id = sanitize_device_id(data["device_id"])
        if self.device_name is None and isinstance(data.get("device_name"), str):
            self.device_name = data["device_name"]

    def _save_persisted_identity(self, snapshot: GrinderSnapshot) -> None:
        if not self.config.state_file or self.device_id is None:
            return
        path = Path(self.config.state_file)
        payload = {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "board_serial_number": snapshot.model_info.board_serial_number,
            "model": snapshot.model_info.model,
            "firmware_version": snapshot.model_info.firmware_version,
            "mac_address": snapshot.model_info.mac_address,
        }
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as exc:
            _LOGGER.warning("Failed writing state file %s: %s", path, exc)

    def _create_paho_client(self) -> Any:
        try:
            import paho.mqtt.client as mqtt
        except ImportError as exc:
            raise RuntimeError(
                "paho-mqtt is required to run the MQTT bridge. Install with: pip install -r requirements.txt"
            ) from exc

        client_id = self.config.mqtt_client_id or f"mazzer-mqtt-{self.config.mazzer_host}"
        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=client_id,
        )
        if self.config.mqtt_username is not None:
            client.username_pw_set(self.config.mqtt_username, self.config.mqtt_password)
        if self.config.mqtt_tls:
            client.tls_set()

        client.will_set(
            bridge_availability_topic(self.config.mqtt_base_topic),
            payload="offline",
            qos=1,
            retain=True,
        )

        def _on_connect(c: Any, userdata: Any, flags: Any, reason_code: Any, properties: Any) -> None:
            if getattr(reason_code, "is_failure", False):
                _LOGGER.error("MQTT connection rejected: %s", reason_code)
                return
            _LOGGER.info(
                "Connected to MQTT broker %s:%s",
                self.config.mqtt_host,
                self.config.mqtt_port,
            )
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._on_mqtt_connected)

        def _on_message(c: Any, userdata: Any, msg: Any) -> None:
            topic = msg.topic
            payload = msg.payload.decode("utf-8", errors="replace")
            if self._loop is not None:
                self._loop.call_soon_threadsafe(
                    lambda t=topic, p=payload: asyncio.create_task(
                        self.handle_command_message(t, p)
                    )
                )

        def _on_disconnect(
            c: Any, userdata: Any, disconnect_flags: Any, reason_code: Any, properties: Any
        ) -> None:
            if getattr(reason_code, "is_failure", False):
                _LOGGER.warning("Disconnected from MQTT broker: %s", reason_code)

        def _on_connect_fail(c: Any, userdata: Any) -> None:
            _LOGGER.warning(
                "Failed to connect to MQTT broker %s:%s; retrying",
                self.config.mqtt_host,
                self.config.mqtt_port,
            )

        client.on_connect = _on_connect
        client.on_message = _on_message
        client.on_disconnect = _on_disconnect
        client.on_connect_fail = _on_connect_fail
        return client

    def _publish(self, topic: str, payload: str, retain: bool = True) -> None:
        if self._mqtt is None:
            return
        self._mqtt.publish(topic, payload=payload, qos=1, retain=retain)

    def _on_mqtt_connected(self) -> None:
        if self._mqtt is None:
            return
        self._subscribed_device_id = None
        self._publish(bridge_availability_topic(self.config.mqtt_base_topic), "online", retain=True)
        self._mqtt.subscribe(f"{self.config.mqtt_discovery_prefix}/status", qos=1)
        if self.device_id is not None:
            self._ensure_command_subscription(force=True)
            if self.grinder_online is False:
                self._publish(
                    grinder_availability_topic(self.config.mqtt_base_topic, self.device_id),
                    "offline",
                    retain=True,
                )
        if self._last_snapshot is not None:
            self._publish_discovery(self._last_snapshot, force=True)
            if self.grinder_online is True and self.device_id is not None:
                self._publish(
                    grinder_availability_topic(self.config.mqtt_base_topic, self.device_id),
                    "online",
                    retain=True,
                )
                self._publish_state(self._last_snapshot)

    def _ensure_command_subscription(self, force: bool = False) -> None:
        if self._mqtt is None or self.device_id is None or self.config.read_only:
            return
        is_connected = getattr(self._mqtt, "is_connected", None)
        if callable(is_connected) and not is_connected():
            return
        if not force and self._subscribed_device_id == self.device_id:
            return
        cmd_wildcard = f"{self.config.mqtt_base_topic}/{self.device_id}/set/#"
        self._mqtt.subscribe(cmd_wildcard, qos=1)
        self._subscribed_device_id = self.device_id
        _LOGGER.info("Subscribed to MQTT command topic %s", cmd_wildcard)

    def _scan_firmware_files(self) -> list[str]:
        fw_dir = Path(self.config.firmware_dir)
        if not fw_dir.is_dir():
            files: list[str] = []
        else:
            files = sorted(
                p.name
                for p in fw_dir.iterdir()
                if p.is_file() and p.suffix.lower() == ".mem"
            )
        self._firmware_files = files
        if self._selected_firmware != "none" and self._selected_firmware not in files:
            self._selected_firmware = "none"
        if self._selected_firmware == "none" and len(files) == 1:
            self._selected_firmware = files[0]
        return files

    def _publish_discovery(self, snapshot: GrinderSnapshot, force: bool = False) -> None:
        if self.device_id is None:
            return
        firmware_files = self._scan_firmware_files()
        name = self.device_name or f"Mazzer {snapshot.model_info.model}".strip()
        sig = (
            self.device_id,
            name,
            snapshot.model_info.firmware_version,
            snapshot.grinding_config.is_weight,
            round(snapshot.grinding_config.max_single_dose, 2),
            round(snapshot.grinding_config.max_double_dose, 2),
            round(snapshot.grinding_config.max_triple_dose, 2),
            self.config.read_only,
            tuple(firmware_files),
        )
        if not force and sig == self._last_discovery_signature:
            return

        configs = build_discovery_configs(
            device_id=self.device_id,
            device_name=name,
            model_info=snapshot.model_info,
            grinding_cfg=snapshot.grinding_config,
            base_topic=self.config.mqtt_base_topic,
            discovery_prefix=self.config.mqtt_discovery_prefix,
            read_only=self.config.read_only,
            firmware_files=firmware_files,
        )
        for topic, payload in configs.items():
            self._publish(topic, json.dumps(payload), retain=True)
        self._last_discovery_signature = sig
        _LOGGER.info(
            "Published %d Home Assistant discovery entities for %s (%s)",
            len(configs),
            name,
            self.device_id,
        )

    def _publish_state(self, snapshot: GrinderSnapshot) -> None:
        if self.device_id is None:
            return
        topic = grinder_state_topic(self.config.mqtt_base_topic, self.device_id)
        payload = build_state_payload(
            snapshot,
            log_summary=self._last_log_summary,
            refill_doses_amount=self._refill_doses_amount,
            firmware_file=self._selected_firmware,
            firmware_upload_status=self._firmware_upload_status,
            firmware_upload_progress=self._firmware_upload_progress,
        )
        self._publish(topic, json.dumps(payload), retain=True)

    def _mark_offline(self, reason: str) -> None:
        was_online = self.grinder_online
        self.grinder_online = False
        if self.device_id is not None:
            self._publish(
                grinder_availability_topic(self.config.mqtt_base_topic, self.device_id),
                "offline",
                retain=True,
            )
        if was_online is not False:
            _LOGGER.info(
                "Grinder %s:%s unreachable (%s); marking entities unavailable",
                self.config.mazzer_host,
                self.config.mazzer_port,
                reason,
            )

    async def _refresh_logs(self) -> None:
        if not self.config.poll_logs:
            return
        try:
            total_size, new_items = await self.client.fetch_recent_logs(self._last_log_size)
        except MazzerError as exc:
            _LOGGER.debug("Ignoring shot-log poll error: %s", exc)
            return

        if self._last_log_size is not None and total_size < self._last_log_size:
            self._recent_logs.clear()
        self._last_log_size = total_size

        if new_items:
            seen = {
                (item.dose_count, item.timestamp, item.dose_type, item.dose_value)
                for item in self._recent_logs
            }
            for item in new_items:
                key = (item.dose_count, item.timestamp, item.dose_type, item.dose_value)
                if key not in seen:
                    self._recent_logs.append(item)
                    seen.add(key)

            local_today = datetime.now().astimezone().date()
            newest = max(
                self._recent_logs,
                key=lambda i: (i.dose_count, i.timestamp.isoformat() if i.timestamp else ""),
            )
            self._recent_logs = [
                item
                for item in self._recent_logs
                if (item.timestamp is not None and item.timestamp.date() == local_today)
                or item is newest
            ]

        self._last_log_summary = summarize_logs(total_size, self._recent_logs)

    async def poll_once(self) -> bool:
        """Poll the grinder once and update MQTT availability, discovery, and state."""
        if self._upload_in_progress:
            return True
        try:
            snapshot = await self.client.poll_snapshot()
        except MazzerConnectionError as exc:
            self.consecutive_failures += 1
            if self.consecutive_failures >= self.config.offline_threshold:
                self._mark_offline(str(exc))
            else:
                _LOGGER.debug(
                    "Poll failed (%d/%d before offline): %s",
                    self.consecutive_failures,
                    self.config.offline_threshold,
                    exc,
                )
            return False
        except (MazzerProtocolError, MazzerCommandRejectedError) as exc:
            self.consecutive_failures += 1
            _LOGGER.warning("Grinder protocol error during poll: %s", exc)
            if self.consecutive_failures >= self.config.offline_threshold:
                self._mark_offline(str(exc))
            return False

        self.consecutive_failures = 0
        self._last_snapshot = snapshot

        if self.device_id is None:
            self.device_id = sanitize_device_id(snapshot.model_info.board_serial_number)
        if self.device_name is None:
            self.device_name = f"Mazzer {snapshot.model_info.model}".strip()

        await self._refresh_logs()
        self._save_persisted_identity(snapshot)
        self._ensure_command_subscription()
        self._publish_discovery(snapshot)

        if self.grinder_online is not True:
            _LOGGER.info(
                "Grinder %s (%s, FW %s) is online at %s:%s",
                self.device_name,
                self.device_id,
                snapshot.model_info.firmware_version,
                self.config.mazzer_host,
                self.config.mazzer_port,
            )
        self.grinder_online = True
        self._publish(
            grinder_availability_topic(self.config.mqtt_base_topic, self.device_id),
            "online",
            retain=True,
        )
        self._publish_state(snapshot)
        return True

    def _apply_field_update(
        self, cfg: GrindingConfiguration, field: str, raw_payload: str
    ) -> GrindingConfiguration:
        updated = replace(cfg)
        if field in _DOSE_FIELDS:
            val = round(float(raw_payload.strip()), 2)
            max_val = getattr(updated, _DOSE_FIELDS[field])
            min_val = MIN_DOSE_RAW / 100.0
            if val < min_val or val > max_val:
                raise ValueError(f"{field}={val} outside [{min_val:.2f}, {max_val:.2f}]")
            setattr(updated, field, val)
            return updated

        if field in _PAUSE_FIELDS:
            pct = round(float(raw_payload.strip()))
            if pct < MIN_PAUSE_PCT or pct > MAX_PAUSE_PCT:
                raise ValueError(f"{field}={pct} outside [{MIN_PAUSE_PCT}, {MAX_PAUSE_PCT}]")
            setattr(updated, field, int(pct))
            return updated

        if field in _BOOL_FIELDS:
            setattr(updated, field, _parse_mqtt_bool(raw_payload))
            return updated

        if field == "lock_mode":
            norm = raw_payload.strip().lower()
            if norm not in _LOCK_MODE_MAP:
                raise ValueError(f"Invalid lock_mode {raw_payload!r}; expected off/on/locked")
            updated.lock_mode = _LOCK_MODE_MAP[norm]
            return updated

        raise ValueError(f"Unsupported writable field: {field}")

    async def _run_firmware_upload(self, fw_payload: bytes, filename: str) -> None:
        assert self._last_snapshot is not None
        mfg = self._last_snapshot.model_info.manufacturer
        cmd_ver = self._last_snapshot.commands_version
        last_emit_time = 0.0
        last_emit_pct = -1.0

        def _on_progress(fraction: float, sent: int, total: int) -> None:
            nonlocal last_emit_time, last_emit_pct
            pct = round(fraction * 100.0, 1)
            now = time.monotonic()
            self._firmware_upload_progress = pct
            if (
                pct == 0.0
                or pct >= 100.0
                or abs(pct - last_emit_pct) >= 2.0
                or (now - last_emit_time) >= 1.0
            ):
                last_emit_pct = pct
                last_emit_time = now
                if self._last_snapshot is not None:
                    self._publish_state(self._last_snapshot)

        try:
            _LOGGER.info(
                "Starting firmware upload (%s, %d bytes, manufacturer=%s)",
                filename,
                len(fw_payload),
                mfg,
            )
            chunks = await self.client.upload_firmware(
                fw_payload,
                manufacturer=mfg,
                command_version=cmd_ver,
                progress_cb=_on_progress,
            )
            self._firmware_upload_status = "completed"
            self._firmware_upload_progress = 100.0
            _LOGGER.info("Firmware upload %s completed (%d packets verified)", filename, chunks)
        except Exception as exc:
            self._firmware_upload_status = f"failed: {exc}"
            _LOGGER.error("Firmware upload %s failed: %s", filename, exc)
        finally:
            self._upload_in_progress = False
            if self._last_snapshot is not None:
                self._publish_state(self._last_snapshot)
            if self._firmware_upload_status == "completed":
                await self.poll_once()

    async def handle_command_message(self, topic: str, payload: str) -> None:
        """Handle HA birth messages and entity write commands on .../set/<field>."""
        birth_topic = f"{self.config.mqtt_discovery_prefix}/status"
        if topic == birth_topic:
            if payload.strip().lower() == "online":
                _LOGGER.info("Home Assistant birth message received; republishing discovery")
                self._on_mqtt_connected()
            return

        if self.device_id is None:
            return
        prefix = f"{self.config.mqtt_base_topic}/{self.device_id}/set/"
        if not topic.startswith(prefix):
            return

        if self.config.read_only:
            _LOGGER.warning("Ignoring write command on %s while MAZZER_READ_ONLY=true", topic)
            return

        if self.grinder_online is False:
            _LOGGER.warning("Ignoring write command on %s while grinder is offline", topic)
            return

        field = topic[len(prefix) :]
        if self._upload_in_progress:
            _LOGGER.warning("Ignoring write command on %s while firmware upload is active", topic)
            return

        if field == "refill_doses_amount":
            try:
                amount = round(float(payload.strip()))
                if amount < 1 or amount > 10000:
                    raise ValueError(f"refill_doses_amount={amount} outside [1, 10000]")
                self._refill_doses_amount = int(amount)
                if self._last_snapshot is not None:
                    self._publish_state(self._last_snapshot)
            except ValueError as exc:
                _LOGGER.warning("Invalid refill_doses_amount (%r): %s", payload, exc)
            return

        if field == "firmware_file":
            choice = payload.strip()
            files = self._scan_firmware_files()
            if choice != "none" and choice not in files:
                _LOGGER.warning("Unknown firmware_file %r (available: %s)", choice, files)
                return
            self._selected_firmware = choice
            if self._last_snapshot is not None:
                self._publish_state(self._last_snapshot)
            return

        if field == "upload_firmware":
            if payload.strip().upper() not in {"PRESS", "1", "ON", "TRUE"}:
                return
            files = self._scan_firmware_files()
            if self._selected_firmware == "none" or self._selected_firmware not in files:
                self._firmware_upload_status = "failed: no firmware file selected"
                if self._last_snapshot is not None:
                    self._publish_state(self._last_snapshot)
                return
            fw_dir = Path(self.config.firmware_dir).resolve()
            fw_path = (fw_dir / self._selected_firmware).resolve()
            if fw_path.parent != fw_dir or not fw_path.is_file():
                self._firmware_upload_status = "failed: invalid firmware path"
                if self._last_snapshot is not None:
                    self._publish_state(self._last_snapshot)
                return
            fw_bytes = fw_path.read_bytes()
            if not fw_bytes:
                self._firmware_upload_status = "failed: empty firmware file"
                if self._last_snapshot is not None:
                    self._publish_state(self._last_snapshot)
                return
            if self._last_snapshot is None:
                self._firmware_upload_status = "failed: grinder not yet identified"
                return
            self._upload_in_progress = True
            self._firmware_upload_status = "uploading"
            self._firmware_upload_progress = 0.0
            self._publish_state(self._last_snapshot)
            self._upload_task = asyncio.create_task(
                self._run_firmware_upload(fw_bytes, fw_path.name)
            )
            return

        async with self._write_lock:
            try:
                if field == "add_refill_doses":
                    if payload.strip().upper() not in {"PRESS", "1", "ON", "TRUE"}:
                        return
                    await self.client.refill_doses(self._refill_doses_amount)
                    _LOGGER.info("Refilled %d doses", self._refill_doses_amount)
                    await self.poll_once()
                    return

                if field == "refill_doses":
                    amount = round(float(payload.strip()))
                    if amount < 1 or amount > 10000:
                        raise ValueError(f"refill_doses={amount} outside [1, 10000]")
                    await self.client.refill_doses(amount)
                    _LOGGER.info("Refilled %d doses", amount)
                    await self.poll_once()
                    return

                current_cfg = await self.client.get_grinding_configuration()
                new_cfg = self._apply_field_update(current_cfg, field, payload)
                await self.client.set_grinding_configuration(new_cfg)
                _LOGGER.info("Updated %s -> %s", field, payload.strip())
                await self.poll_once()
            except ValueError as exc:
                _LOGGER.warning("Invalid command payload for %s (%r): %s", field, payload, exc)
            except MazzerConnectionError as exc:
                _LOGGER.warning("Grinder went offline during write to %s: %s", field, exc)
                self._mark_offline(str(exc))
            except (MazzerProtocolError, MazzerCommandRejectedError) as exc:
                _LOGGER.error("Grinder rejected update to %s: %s", field, exc)

    def stop(self) -> None:
        """Request graceful bridge shutdown."""
        self._stop_event.set()

    async def run(self) -> None:
        """Run the MQTT loop and periodic grinder polling until stopped."""
        self._loop = asyncio.get_running_loop()
        _LOGGER.info(
            "Starting mazzer-mqtt bridge (grinder=%s:%s, mqtt=%s:%s, read_only=%s)",
            self.config.mazzer_host,
            self.config.mazzer_port,
            self.config.mqtt_host,
            self.config.mqtt_port,
            self.config.read_only,
        )
        if self._mqtt is None:
            self._mqtt = self._create_paho_client()
            self._owns_mqtt = True

        if self._owns_mqtt:
            self._mqtt.connect_async(self.config.mqtt_host, self.config.mqtt_port, keepalive=60)
            self._mqtt.loop_start()

        try:
            while not self._stop_event.is_set():
                online = await self.poll_once()
                delay = (
                    self.config.poll_interval
                    if online
                    else self.config.offline_poll_interval
                )
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
        finally:
            self._publish(
                bridge_availability_topic(self.config.mqtt_base_topic),
                "offline",
                retain=True,
            )
            if self._owns_mqtt and self._mqtt is not None:
                self._mqtt.loop_stop()
                self._mqtt.disconnect()
