# Mazzer Smart Grinder Local MQTT Bridge

Local LAN protocol client and Home Assistant MQTT Auto-Discovery bridge for Mazzer smart grinders (including **Mazzer Mini g**), reverse-engineered from `com.mazzer.com`.

See [PROTOCOL.md](PROTOCOL.md) for the complete binary wire protocol specification.

## Quick Start (Local Development)

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Find / probe your grinder on the LAN (read-only):**
   ```bash
   # Passive UDP port 55555 discovery (15s)
   python -m mazzer_mqtt --discover

   # Direct probe of a known LAN IP (or 10.10.10.1 in ad-hoc mode)
   python -m mazzer_mqtt --probe 192.168.4.94
   ```

3. **Run locally:**
   Copy `.env.example` to `.env`, set `MAZZER_HOST` and your MQTT broker settings (`MQTT_HOST`, `MQTT_USERNAME`, `MQTT_PASSWORD`), then run:
   ```bash
   python -m mazzer_mqtt
   ```

## Docker, GitHub Actions (GHCR) & Portainer Deployment

1. **Push to GitHub:**
   [`.gitignore`](.gitignore) excludes `apk/`, `decompiled/`, `.env`, and `mazzer_state.json` so pulled APKs, decompiled sources, and credentials are never committed.

2. **Automatic GHCR Builds:**
   Pushing to `master` (or a `v*` tag) triggers [`.github/workflows/docker.yml`](.github/workflows/docker.yml), which runs the `unittest` suite and publishes a multi-arch (`linux/amd64`, `linux/arm64`) image to:
   ```text
   ghcr.io/<your-github-user>/<your-repo>:latest
   ```
   *(If your repository is private or the GHCR package defaults to private, either change the package visibility to **Public** under GitHub → Packages, or add a GHCR registry entry in Portainer using a GitHub PAT with `read:packages`.)*

   *(Optional: set a `PORTAINER_WEBHOOK_URL` repository secret under GitHub → **Settings** → **Secrets and variables** → **Actions** to automatically trigger a Portainer redeploy after `master` pushes `:latest`. If unset, the webhook step is skipped cleanly.)*

3. **Deploy as a Portainer Stack:**
   In Portainer → **Stacks** → **Add stack**, paste [docker-compose.yml](docker-compose.yml) (or point Portainer GitOps at your repo) and set your environment variables (`MAZZER_IMAGE`, `MAZZER_HOST`, `MQTT_HOST`, `MQTT_USERNAME`, `MQTT_PASSWORD`).

   To build locally without GHCR:
   ```bash
   docker build -t mazzer-mqtt .
   ```

## Exposed Home Assistant Entities

- **Sensors:** `Total Doses`, `Partial Doses`, `Remaining Doses`, `Available Doses`, `Remaining Doses Percentage`, `Burr Life Remaining` (`%`), `Burr Time Remaining` (`h`), `Burr Type`, `Last Burr Change`, `Last Refill Date`, `Log Total Records`, `Last Shot Type`, `Last Shot Dose`, `Last Shot Timestamp`, `Shots Today Single/Double/Triple/Manual/Total`, and `Firmware Upload Status` / `Firmware Upload Progress`
- **Binary Sensors:** `RTC Battery` (low warning), `Cup Present`
- **Numbers (when `MAZZER_READ_ONLY=false`):** `Single Dose`, `Double Dose`, `Triple Dose` (automatically published in `g` for **Mini g** weight mode or `s` for timed grinders, bounded by the grinder's `max_*_dose`), `Single/Double/Triple Dose Pause` (`30–90%`), and `Refill Doses Amount` (`1–10000`)
- **Switches (when `MAZZER_READ_ONLY=false`):** `Single/Double/Triple Dose Pause Enabled`, `Double/Triple Dose Multiplier`, `Manual Dose Enabled`, `Dose Adjustment Lock`
- **Selects (when `MAZZER_READ_ONLY=false`):** `Lock Mode` (`off` / `on` / `locked`), `Firmware File` (auto-populated from `*.mem` files in `MAZZER_FIRMWARE_DIR`, `/data/firmware` in Docker)
- **Buttons (when `MAZZER_READ_ONLY=false`):** `Add Refill Doses`, `Upload Firmware`

## Firmware Upload Workflow

`UpdateFirmware` (`0x02`) follows the official app's exact `ELEMASTER` / `SYEN` stop-and-wait 256-byte chunk protocol over TCP `7758` and verifies the checksum + ACK on every chunk. Uploading only stages the `.mem` image on the grinder—confirm the firmware update on the grinder's own display afterward.

- **From Home Assistant:** Place `.mem` files in `MAZZER_FIRMWARE_DIR` (`/data/firmware` inside the Docker volume), select the file in **Firmware File**, and press **Upload Firmware**. Monitor **Firmware Upload Progress** (`0–100%`) and **Firmware Upload Status** (`uploading` → `completed`).
- **From CLI:**
  ```bash
  # Dry run (inspect chunk count and header bytes without connecting)
  python -m mazzer_mqtt --upload-firmware ./firmware/fw.mem --dry-run

  # Upload to grinder
  python -m mazzer_mqtt --upload-firmware ./firmware/fw.mem --host 192.168.4.94
  ```

## Overnight Power-Off / Availability Handling

- Every entity uses Home Assistant dual availability (`{base_topic}/bridge/status` and `{base_topic}/{device_id}/availability` with `availability_mode: "all"`).
- When the grinder is switched off overnight, after `MAZZER_OFFLINE_THRESHOLD` failed TCP connection attempts (default `2`), the bridge marks `{base_topic}/{device_id}/availability` as `offline` (retained), making all grinder entities cleanly `unavailable` in Home Assistant without spamming logs.
- `MAZZER_STATE_FILE` (defaulting to `/data/mazzer_state.json` in Docker) persists the grinder `device_id` so if the container restarts while the grinder is powered off overnight, it immediately publishes `offline` until the grinder powers back on.
