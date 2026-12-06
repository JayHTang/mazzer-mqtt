"""CLI entrypoint for mazzer_mqtt (--probe, --discover, or MQTT bridge)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from pathlib import Path
from typing import Any

from .bridge import MazzerMqttBridge
from .client import MazzerClient, MazzerError, discover_grinders, summarize_logs
from .config import BridgeConfig, load_dotenv
from .discovery import build_state_payload
from .protocol import DEFAULT_TCP_PORT, build_firmware_packets


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


async def _probe_host(host: str, port: int) -> int:
    client = MazzerClient(host=host, port=port)
    try:
        snapshot = await client.poll_snapshot()
        try:
            serial = await client.get_serial_number(snapshot.commands_version)
        except MazzerError:
            serial = None
        log_summary = None
        try:
            total_size, items = await client.fetch_recent_logs(
                command_version=snapshot.commands_version
            )
            log_summary = summarize_logs(total_size, items)
        except MazzerError:
            log_summary = None
        output: dict[str, Any] = {
            "host": host,
            "port": port,
            "grinder_serial_number": serial,
            **build_state_payload(snapshot, log_summary=log_summary),
        }
        print(json.dumps(output, indent=2))
        return 0
    except MazzerError as exc:
        print(f"Error probing {host}:{port}: {exc}", file=sys.stderr)
        return 1


async def _upload_firmware_cli(
    fw_file: str,
    host: str,
    port: int,
    manufacturer: str | None,
    dry_run: bool,
) -> int:
    path = Path(fw_file)
    if not path.is_file():
        print(f"Firmware file not found: {fw_file}", file=sys.stderr)
        return 1
    payload = path.read_bytes()
    if not payload:
        print(f"Firmware file is empty: {fw_file}", file=sys.stderr)
        return 1

    if dry_run:
        mfg = (manufacturer or "ELEMASTER").strip().upper()
        is_syen = mfg == "SYEN"
        packets = build_firmware_packets(
            payload,
            2,
            include_terminator=is_syen,
            start_sequence=1 if is_syen else None,
        )
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "file": str(path),
                    "bytes": len(payload),
                    "manufacturer": mfg,
                    "packet_count": len(packets),
                    "first_packet_hex": packets[0][:16].hex(" "),
                    "last_packet_hex": packets[-1][:16].hex(" "),
                },
                indent=2,
            )
        )
        return 0

    client = MazzerClient(host=host, port=port)
    last_printed = -1

    def _progress(fraction: float, sent: int, total: int) -> None:
        nonlocal last_printed
        pct = int(fraction * 100)
        if pct >= last_printed + 5 or sent == total:
            last_printed = pct
            print(f"Uploading {path.name}: {pct}% ({sent}/{total} packets)", file=sys.stderr)

    try:
        chunks = await client.upload_firmware(
            payload,
            manufacturer=manufacturer,
            progress_cb=_progress,
        )
        print(f"Upload complete: {chunks} packets verified on {host}:{port}")
        return 0
    except MazzerError as exc:
        print(f"Firmware upload failed: {exc}", file=sys.stderr)
        return 1


async def _discover_and_probe(timeout: float, port: int) -> int:
    print(f"Listening on UDP port 55555 for {timeout:.1f}s...", file=sys.stderr)
    ips = await discover_grinders(timeout=timeout)
    if not ips:
        print("No Mazzer UDP discovery broadcasts received.", file=sys.stderr)
        return 1
    results: list[dict[str, Any]] = []
    for ip in ips:
        client = MazzerClient(host=ip, port=port)
        try:
            snapshot = await client.poll_snapshot()
            results.append({"host": ip, "port": port, **build_state_payload(snapshot)})
        except MazzerError as exc:
            results.append({"host": ip, "port": port, "error": str(exc)})
    print(json.dumps(results, indent=2))
    return 0


async def _run_bridge(config: BridgeConfig) -> int:
    bridge = MazzerMqttBridge(config)
    loop = asyncio.get_running_loop()

    def _handle_sig() -> None:
        bridge.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _handle_sig)
        except NotImplementedError:
            # Windows ProactorEventLoop does not support add_signal_handler
            signal.signal(sig, lambda *_args: bridge.stop())

    await bridge.run()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mazzer-mqtt",
        description="Local LAN bridge and Home Assistant MQTT auto-discovery for Mazzer grinders.",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Path to optional .env configuration file (default: .env)",
    )
    parser.add_argument(
        "--probe",
        metavar="IP",
        help="One-shot read-only query of a Mazzer grinder at IP and exit",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Listen on UDP port 55555 for Mazzer LAN broadcasts and probe found IPs",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Discovery listen timeout in seconds (default: 15.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_TCP_PORT,
        help=f"Grinder TCP port for --probe/--discover/--upload-firmware (default: {DEFAULT_TCP_PORT})",
    )
    parser.add_argument(
        "--upload-firmware",
        metavar="FILE",
        help="Upload a .mem firmware file to the grinder (stages firmware; confirm update on grinder)",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Grinder IP for --upload-firmware (defaults to MAZZER_HOST env var)",
    )
    parser.add_argument(
        "--manufacturer",
        choices=["ELEMASTER", "SYEN"],
        default=None,
        help="Override detected manufacturer protocol (ELEMASTER or SYEN)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect firmware chunks without connecting when used with --upload-firmware",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="Override LOG_LEVEL (DEBUG, INFO, WARNING, ERROR)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    load_dotenv(args.env_file)

    if args.probe:
        _configure_logging(args.log_level or "WARNING")
        return asyncio.run(_probe_host(args.probe, args.port))

    if args.discover:
        _configure_logging(args.log_level or "WARNING")
        return asyncio.run(_discover_and_probe(args.timeout, args.port))

    if args.upload_firmware:
        host = (args.host or os.environ.get("MAZZER_HOST") or "").strip()
        if not host and not args.dry_run:
            parser.error("--host or MAZZER_HOST is required for --upload-firmware")
        _configure_logging(args.log_level or "INFO")
        return asyncio.run(
            _upload_firmware_cli(
                args.upload_firmware,
                host or "127.0.0.1",
                args.port,
                args.manufacturer,
                args.dry_run,
            )
        )

    config = BridgeConfig.from_env()
    _configure_logging(args.log_level or config.log_level)
    return asyncio.run(_run_bridge(config))


if __name__ == "__main__":
    raise SystemExit(main())
