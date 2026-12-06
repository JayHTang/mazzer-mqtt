"""Home Assistant MQTT Auto-Discovery payload and state serialization."""

from __future__ import annotations

import re
from typing import Any

from .client import GrinderSnapshot, LogSummary
from .protocol import GrindingConfiguration, ModelInfo


def sanitize_device_id(raw: str) -> str:
    """Normalize a grinder serial/identifier into a safe MQTT topic/unique_id slug."""
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw.strip()).strip("_").lower()
    return cleaned or "mazzer_grinder"


def bridge_availability_topic(base_topic: str) -> str:
    return f"{base_topic}/bridge/status"


def grinder_availability_topic(base_topic: str, device_id: str) -> str:
    return f"{base_topic}/{device_id}/availability"


def grinder_state_topic(base_topic: str, device_id: str) -> str:
    return f"{base_topic}/{device_id}/state"


def grinder_command_topic(base_topic: str, device_id: str, field: str) -> str:
    return f"{base_topic}/{device_id}/set/{field}"


def build_state_payload(
    snapshot: GrinderSnapshot,
    *,
    log_summary: LogSummary | None = None,
    refill_doses_amount: int = 100,
    firmware_file: str = "none",
    firmware_upload_status: str = "idle",
    firmware_upload_progress: float = 0.0,
) -> dict[str, Any]:
    """Serialize a GrinderSnapshot (and optional log/upload state) into a flat JSON dict."""
    m = snapshot.model_info
    c = snapshot.grinding_config

    return {
        "board_serial_number": m.board_serial_number,
        "firmware_version": m.firmware_version,
        "bootloader_version": m.bootloader_version,
        "commands_version": snapshot.commands_version,
        "model": m.model,
        "manufacturer": m.manufacturer,
        "mac_address": m.mac_address,
        "total_doses": round(m.dose_count, 2),
        "partial_doses": round(m.partial_dose_count, 2),
        "remaining_doses": round(m.remaining_dose_count, 2),
        "available_doses": round(m.available_dose_count, 2),
        "remaining_doses_pct": m.remaining_doses_pct,
        "burr_life_remaining_pct": m.burr_life_remaining_pct,
        "burr_time_remaining_hours": round(m.burr_remaining_hours, 2),
        "burr_type": m.grinder_type.name.lower(),
        "lock_mode": c.lock_mode.name.lower(),
        "rtc_battery_low": not m.battery_ok,
        "cup_present": m.is_cup_present or c.is_cup_present,
        "last_refill_date": m.last_refill_date.isoformat() if m.last_refill_date else None,
        "last_burr_change": (
            m.last_burr_change_date.isoformat() if m.last_burr_change_date else None
        ),
        "dose_unit": c.unit,
        "is_weight": c.is_weight,
        "single_dose": round(c.single_dose, 2),
        "double_dose": round(c.double_dose, 2),
        "triple_dose": round(c.triple_dose, 2),
        "max_single_dose": round(c.max_single_dose, 2),
        "max_double_dose": round(c.max_double_dose, 2),
        "max_triple_dose": round(c.max_triple_dose, 2),
        "single_dose_pause_pct": c.single_dose_pause_pct,
        "double_dose_pause_pct": c.double_dose_pause_pct,
        "triple_dose_pause_pct": c.triple_dose_pause_pct,
        "single_dose_pause_enabled": c.single_dose_pause_enabled,
        "double_dose_pause_enabled": c.double_dose_pause_enabled,
        "triple_dose_pause_enabled": c.triple_dose_pause_enabled,
        "double_dose_multiplier_enabled": c.double_dose_multiplier_enabled,
        "triple_dose_multiplier_enabled": c.triple_dose_multiplier_enabled,
        "manual_dose_enabled": c.manual_dose_enabled,
        "time_lock_enabled": c.time_lock_enabled,
        "refill_doses_amount": refill_doses_amount,
        "log_total_records": log_summary.log_total_records if log_summary else None,
        "last_shot_type": log_summary.last_shot_type if log_summary else None,
        "last_shot_dose": log_summary.last_shot_dose if log_summary else None,
        "last_shot_timestamp": log_summary.last_shot_timestamp if log_summary else None,
        "shots_today_single": log_summary.shots_today_single if log_summary else 0,
        "shots_today_double": log_summary.shots_today_double if log_summary else 0,
        "shots_today_triple": log_summary.shots_today_triple if log_summary else 0,
        "shots_today_manual": log_summary.shots_today_manual if log_summary else 0,
        "shots_today_total": log_summary.shots_today_total if log_summary else 0,
        "firmware_file": firmware_file,
        "firmware_upload_status": firmware_upload_status,
        "firmware_upload_progress": round(firmware_upload_progress, 1),
    }


def _device_block(device_id: str, device_name: str, model_info: ModelInfo) -> dict[str, Any]:
    dev: dict[str, Any] = {
        "identifiers": [f"mazzer_{device_id}"],
        "name": device_name,
        "manufacturer": "Mazzer",
        "model": model_info.model or "Smart Grinder",
        "sw_version": model_info.firmware_version,
    }
    if model_info.bootloader_version:
        dev["hw_version"] = model_info.bootloader_version
    if model_info.mac_address:
        dev["connections"] = [["mac", model_info.mac_address.lower()]]
    return dev


def build_discovery_configs(
    device_id: str,
    device_name: str,
    model_info: ModelInfo,
    grinding_cfg: GrindingConfiguration,
    base_topic: str = "mazzer",
    discovery_prefix: str = "homeassistant",
    read_only: bool = False,
    firmware_files: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build Home Assistant MQTT Discovery topics and JSON payloads."""
    state_topic = grinder_state_topic(base_topic, device_id)
    avail = [
        {
            "topic": bridge_availability_topic(base_topic),
            "payload_available": "online",
            "payload_not_available": "offline",
        },
        {
            "topic": grinder_availability_topic(base_topic, device_id),
            "payload_available": "online",
            "payload_not_available": "offline",
        },
    ]
    device = _device_block(device_id, device_name, model_info)

    configs: dict[str, dict[str, Any]] = {}

    def _add(
        component: str,
        object_id: str,
        payload: dict[str, Any],
        *,
        include_state_topic: bool = True,
    ) -> None:
        topic = f"{discovery_prefix}/{component}/mazzer_{device_id}/{object_id}/config"
        base: dict[str, Any] = {
            "unique_id": f"mazzer_{device_id}_{object_id}",
            "object_id": f"mazzer_{device_id}_{object_id}",
            "availability": avail,
            "availability_mode": "all",
            "device": device,
        }
        if include_state_topic:
            base["state_topic"] = state_topic
        base.update(payload)
        configs[topic] = base

    # Telemetry sensors
    _add(
        "sensor",
        "total_doses",
        {
            "name": "Total Doses",
            "value_template": "{{ value_json.total_doses }}",
            "state_class": "total_increasing",
            "unit_of_measurement": "doses",
            "icon": "mdi:coffee",
        },
    )
    _add(
        "sensor",
        "partial_doses",
        {
            "name": "Partial Doses",
            "value_template": "{{ value_json.partial_doses }}",
            "state_class": "measurement",
            "unit_of_measurement": "doses",
            "icon": "mdi:counter",
        },
    )
    _add(
        "sensor",
        "remaining_doses",
        {
            "name": "Remaining Doses",
            "value_template": "{{ value_json.remaining_doses }}",
            "state_class": "measurement",
            "unit_of_measurement": "doses",
            "icon": "mdi:timer-sand",
        },
    )
    _add(
        "sensor",
        "available_doses",
        {
            "name": "Available Doses",
            "value_template": "{{ value_json.available_doses }}",
            "state_class": "measurement",
            "unit_of_measurement": "doses",
            "entity_category": "diagnostic",
            "icon": "mdi:package-variant",
        },
    )
    _add(
        "sensor",
        "remaining_doses_pct",
        {
            "name": "Remaining Doses Percentage",
            "value_template": "{% if value_json.remaining_doses_pct is not none %}{{ value_json.remaining_doses_pct }}{% endif %}",
            "state_class": "measurement",
            "unit_of_measurement": "%",
            "icon": "mdi:percent",
        },
    )
    _add(
        "sensor",
        "burr_life_remaining_pct",
        {
            "name": "Burr Life Remaining",
            "value_template": "{% if value_json.burr_life_remaining_pct is not none %}{{ value_json.burr_life_remaining_pct }}{% endif %}",
            "state_class": "measurement",
            "unit_of_measurement": "%",
            "entity_category": "diagnostic",
            "icon": "mdi:cog-outline",
        },
    )
    _add(
        "sensor",
        "burr_time_remaining",
        {
            "name": "Burr Time Remaining",
            "value_template": "{{ value_json.burr_time_remaining_hours }}",
            "state_class": "measurement",
            "device_class": "duration",
            "unit_of_measurement": "h",
            "entity_category": "diagnostic",
            "icon": "mdi:clock-outline",
        },
    )
    _add(
        "sensor",
        "burr_type",
        {
            "name": "Burr Type",
            "value_template": "{{ value_json.burr_type }}",
            "entity_category": "diagnostic",
            "icon": "mdi:cog",
        },
    )
    if read_only:
        _add(
            "sensor",
            "lock_mode",
            {
                "name": "Lock Mode",
                "value_template": "{{ value_json.lock_mode }}",
                "entity_category": "diagnostic",
                "icon": "mdi:lock-outline",
            },
        )
    _add(
        "sensor",
        "last_burr_change",
        {
            "name": "Last Burr Change",
            "value_template": "{% if value_json.last_burr_change is not none %}{{ value_json.last_burr_change }}{% endif %}",
            "device_class": "date",
            "entity_category": "diagnostic",
        },
    )
    _add(
        "sensor",
        "last_refill_date",
        {
            "name": "Last Refill Date",
            "value_template": "{% if value_json.last_refill_date is not none %}{{ value_json.last_refill_date }}{% endif %}",
            "device_class": "date",
            "entity_category": "diagnostic",
        },
    )

    # Binary sensors
    _add(
        "binary_sensor",
        "rtc_battery_low",
        {
            "name": "RTC Battery",
            "value_template": "{{ 'ON' if value_json.rtc_battery_low else 'OFF' }}",
            "payload_on": "ON",
            "payload_off": "OFF",
            "device_class": "battery",
            "entity_category": "diagnostic",
        },
    )
    _add(
        "binary_sensor",
        "cup_present",
        {
            "name": "Cup Present",
            "value_template": "{{ 'ON' if value_json.cup_present else 'OFF' }}",
            "payload_on": "ON",
            "payload_off": "OFF",
            "entity_category": "diagnostic",
            "icon": "mdi:cup",
        },
    )

    # Shot-log monitoring sensors
    unit = grinding_cfg.unit
    _add(
        "sensor",
        "log_total_records",
        {
            "name": "Log Total Records",
            "value_template": "{% if value_json.log_total_records is not none %}{{ value_json.log_total_records }}{% endif %}",
            "state_class": "total_increasing",
            "entity_category": "diagnostic",
            "icon": "mdi:database-outline",
        },
    )
    _add(
        "sensor",
        "last_shot_type",
        {
            "name": "Last Shot Type",
            "value_template": "{% if value_json.last_shot_type is not none %}{{ value_json.last_shot_type }}{% endif %}",
            "icon": "mdi:coffee-to-go",
        },
    )
    _add(
        "sensor",
        "last_shot_dose",
        {
            "name": "Last Shot Dose",
            "value_template": "{% if value_json.last_shot_dose is not none %}{{ value_json.last_shot_dose }}{% endif %}",
            "state_class": "measurement",
            "unit_of_measurement": unit,
            "icon": "mdi:scale" if grinding_cfg.is_weight else "mdi:timer",
        },
    )
    _add(
        "sensor",
        "last_shot_timestamp",
        {
            "name": "Last Shot Timestamp",
            "value_template": "{% if value_json.last_shot_timestamp is not none %}{{ value_json.last_shot_timestamp }}{% endif %}",
            "device_class": "timestamp",
        },
    )
    today_defs = (
        ("shots_today_single", "Shots Today Single", "mdi:numeric-1-box-outline"),
        ("shots_today_double", "Shots Today Double", "mdi:numeric-2-box-outline"),
        ("shots_today_triple", "Shots Today Triple", "mdi:numeric-3-box-outline"),
        ("shots_today_manual", "Shots Today Manual", "mdi:hand-back-right-outline"),
        ("shots_today_total", "Shots Today Total", "mdi:coffee-maker"),
    )
    for field, label, icon in today_defs:
        _add(
            "sensor",
            field,
            {
                "name": label,
                "value_template": f"{{{{ value_json.{field} }}}}",
                "state_class": "measurement",
                "unit_of_measurement": "shots",
                "icon": icon,
            },
        )

    if read_only:
        return configs

    _add(
        "sensor",
        "firmware_upload_status",
        {
            "name": "Firmware Upload Status",
            "value_template": "{{ value_json.firmware_upload_status }}",
            "entity_category": "diagnostic",
            "icon": "mdi:chip",
        },
    )
    _add(
        "sensor",
        "firmware_upload_progress",
        {
            "name": "Firmware Upload Progress",
            "value_template": "{{ value_json.firmware_upload_progress }}",
            "state_class": "measurement",
            "unit_of_measurement": "%",
            "entity_category": "diagnostic",
            "icon": "mdi:progress-upload",
        },
    )
    dose_defs = (
        ("single_dose", "Single Dose", grinding_cfg.max_single_dose, "mdi:numeric-1-circle"),
        ("double_dose", "Double Dose", grinding_cfg.max_double_dose, "mdi:numeric-2-circle"),
        ("triple_dose", "Triple Dose", grinding_cfg.max_triple_dose, "mdi:numeric-3-circle"),
    )
    for field, label, max_val, icon in dose_defs:
        _add(
            "number",
            field,
            {
                "name": label,
                "value_template": f"{{{{ value_json.{field} }}}}",
                "command_topic": grinder_command_topic(base_topic, device_id, field),
                "min": 0.30,
                "max": round(max_val, 2),
                "step": 0.01,
                "mode": "box",
                "unit_of_measurement": unit,
                "icon": icon,
            },
        )

    pause_defs = (
        ("single_dose_pause_pct", "Single Dose Pause"),
        ("double_dose_pause_pct", "Double Dose Pause"),
        ("triple_dose_pause_pct", "Triple Dose Pause"),
    )
    for field, label in pause_defs:
        _add(
            "number",
            field,
            {
                "name": label,
                "value_template": f"{{{{ value_json.{field} }}}}",
                "command_topic": grinder_command_topic(base_topic, device_id, field),
                "min": 30,
                "max": 90,
                "step": 1,
                "mode": "box",
                "unit_of_measurement": "%",
                "entity_category": "config",
                "icon": "mdi:pause-circle-outline",
            },
        )

    switch_defs = (
        ("single_dose_pause_enabled", "Single Dose Pause Enabled", "mdi:pause-circle"),
        ("double_dose_pause_enabled", "Double Dose Pause Enabled", "mdi:pause-circle"),
        ("triple_dose_pause_enabled", "Triple Dose Pause Enabled", "mdi:pause-circle"),
        ("double_dose_multiplier_enabled", "Double Dose Multiplier", "mdi:numeric-2-box-multiple"),
        ("triple_dose_multiplier_enabled", "Triple Dose Multiplier", "mdi:numeric-3-box-multiple"),
        ("manual_dose_enabled", "Manual Dose Enabled", "mdi:hand-back-right"),
        ("time_lock_enabled", "Dose Adjustment Lock", "mdi:lock"),
    )
    for field, label, icon in switch_defs:
        _add(
            "switch",
            field,
            {
                "name": label,
                "value_template": f"{{{{ 'ON' if value_json.{field} else 'OFF' }}}}",
                "command_topic": grinder_command_topic(base_topic, device_id, field),
                "payload_on": "ON",
                "payload_off": "OFF",
                "entity_category": "config",
                "icon": icon,
            },
        )

    _add(
        "select",
        "lock_mode",
        {
            "name": "Lock Mode",
            "value_template": "{{ value_json.lock_mode }}",
            "command_topic": grinder_command_topic(base_topic, device_id, "lock_mode"),
            "options": ["off", "on", "locked"],
            "entity_category": "config",
            "icon": "mdi:lock-outline",
        },
    )

    _add(
        "number",
        "refill_doses_amount",
        {
            "name": "Refill Doses Amount",
            "value_template": "{{ value_json.refill_doses_amount }}",
            "command_topic": grinder_command_topic(base_topic, device_id, "refill_doses_amount"),
            "min": 1,
            "max": 10000,
            "step": 1,
            "mode": "box",
            "unit_of_measurement": "doses",
            "entity_category": "config",
            "icon": "mdi:package-up",
        },
    )
    _add(
        "button",
        "add_refill_doses",
        {
            "name": "Add Refill Doses",
            "command_topic": grinder_command_topic(base_topic, device_id, "add_refill_doses"),
            "payload_press": "PRESS",
            "entity_category": "config",
            "icon": "mdi:plus-circle-outline",
        },
        include_state_topic=False,
    )

    fw_options = ["none"]
    if firmware_files:
        for fname in sorted(set(firmware_files)):
            if fname != "none":
                fw_options.append(fname)

    _add(
        "select",
        "firmware_file",
        {
            "name": "Firmware File",
            "value_template": "{{ value_json.firmware_file }}",
            "command_topic": grinder_command_topic(base_topic, device_id, "firmware_file"),
            "options": fw_options,
            "entity_category": "config",
            "icon": "mdi:file-code-outline",
        },
    )
    _add(
        "button",
        "upload_firmware",
        {
            "name": "Upload Firmware",
            "command_topic": grinder_command_topic(base_topic, device_id, "upload_firmware"),
            "payload_press": "PRESS",
            "entity_category": "config",
            "icon": "mdi:upload",
        },
        include_state_topic=False,
    )

    return configs
