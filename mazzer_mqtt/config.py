"""Configuration loading and validation for mazzer_mqtt."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value: {raw!r}")


def _parse_int(raw: str | None, default: int, minimum: int = 1) -> int:
    if raw is None or raw.strip() == "":
        return default
    val = int(raw.strip())
    if val < minimum:
        raise ValueError(f"Integer value {val} must be >= {minimum}")
    return val


def _parse_float(raw: str | None, default: float, minimum: float = 0.1) -> float:
    if raw is None or raw.strip() == "":
        return default
    val = float(raw.strip())
    if val < minimum:
        raise ValueError(f"Float value {val} must be >= {minimum}")
    return val


def load_dotenv(path: str | Path = ".env") -> dict[str, str]:
    """Load simple KEY=VALUE pairs from a .env file into os.environ if not already set."""
    env_path = Path(path)
    loaded: dict[str, str] = {}
    if not env_path.is_file():
        return loaded

    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and (
            (value.startswith('"') and value.endswith('"'))
            or (value.startswith("'") and value.endswith("'"))
        ):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded[key] = value
    return loaded


@dataclass(frozen=True)
class BridgeConfig:
    """Runtime configuration for the Mazzer-to-Home-Assistant MQTT bridge."""

    mazzer_host: str
    mazzer_port: int = 7758
    poll_interval: float = 30.0
    offline_poll_interval: float = 30.0
    offline_threshold: int = 2
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    read_only: bool = False
    state_file: str | None = None
    firmware_dir: str = "./firmware"
    poll_logs: bool = True
    device_id: str | None = None
    device_name: str | None = None

    mqtt_host: str = "127.0.0.1"
    mqtt_port: int = 1883
    mqtt_username: str | None = None
    mqtt_password: str | None = None
    mqtt_tls: bool = False
    mqtt_base_topic: str = "mazzer"
    mqtt_discovery_prefix: str = "homeassistant"
    mqtt_client_id: str | None = None

    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "BridgeConfig":
        """Build and validate a BridgeConfig from environment variables."""
        source = os.environ if env is None else env
        mazzer_host = (source.get("MAZZER_HOST") or "").strip()
        if not mazzer_host:
            raise ValueError("MAZZER_HOST is required")

        mqtt_host = (source.get("MQTT_HOST") or "127.0.0.1").strip()
        if not mqtt_host:
            raise ValueError("MQTT_HOST cannot be empty")

        def _opt_str(key: str) -> str | None:
            val = source.get(key)
            if val is None:
                return None
            val = val.strip()
            return val or None

        base_topic = (source.get("MQTT_BASE_TOPIC") or "mazzer").strip().strip("/")
        discovery_prefix = (source.get("MQTT_DISCOVERY_PREFIX") or "homeassistant").strip().strip("/")

        return cls(
            mazzer_host=mazzer_host,
            mazzer_port=_parse_int(source.get("MAZZER_PORT"), 7758, minimum=1),
            poll_interval=_parse_float(source.get("MAZZER_POLL_INTERVAL"), 30.0, minimum=1.0),
            offline_poll_interval=_parse_float(
                source.get("MAZZER_OFFLINE_POLL_INTERVAL"), 30.0, minimum=1.0
            ),
            offline_threshold=_parse_int(source.get("MAZZER_OFFLINE_THRESHOLD"), 2, minimum=1),
            connect_timeout=_parse_float(source.get("MAZZER_CONNECT_TIMEOUT"), 5.0, minimum=0.2),
            read_timeout=_parse_float(source.get("MAZZER_READ_TIMEOUT"), 10.0, minimum=0.5),
            read_only=_parse_bool(source.get("MAZZER_READ_ONLY"), default=False),
            state_file=_opt_str("MAZZER_STATE_FILE"),
            firmware_dir=(source.get("MAZZER_FIRMWARE_DIR") or "./firmware").strip() or "./firmware",
            poll_logs=_parse_bool(source.get("MAZZER_POLL_LOGS"), default=True),
            device_id=_opt_str("MAZZER_DEVICE_ID"),
            device_name=_opt_str("MAZZER_DEVICE_NAME"),
            mqtt_host=mqtt_host,
            mqtt_port=_parse_int(source.get("MQTT_PORT"), 1883, minimum=1),
            mqtt_username=_opt_str("MQTT_USERNAME"),
            mqtt_password=_opt_str("MQTT_PASSWORD"),
            mqtt_tls=_parse_bool(source.get("MQTT_TLS"), default=False),
            mqtt_base_topic=base_topic or "mazzer",
            mqtt_discovery_prefix=discovery_prefix or "homeassistant",
            mqtt_client_id=_opt_str("MQTT_CLIENT_ID"),
            log_level=(source.get("LOG_LEVEL") or "INFO").strip().upper(),
        )
