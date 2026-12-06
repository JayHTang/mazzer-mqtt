# Mazzer Smart Grinder Local LAN Protocol

---

## 1. Network Transport, Discovery & Session Flow

### 1.1 Transport
- **Protocol:** Raw **TCP** on port **`7758`**. No HTTP, WebSocket, or TLS is used locally.
- **Connection Lifecycle:** Clients open a **new short-lived TCP connection per command**:
  - Connect timeout: **5 seconds**
  - Socket `SendTimeout` / `ReceiveTimeout`: **5 seconds**
  - Total response read timeout: **10 seconds**
  - The TCP socket is closed immediately after the response frame is received.
- **Ad-Hoc Setup Mode:**
  - Wi-Fi SSID pattern: `^MAZZER-\d{8}$|^MAZZER-123$`
  - Fixed grinder IP: **`10.10.10.1`** on TCP port **`7758`**.

### 1.2 LAN Discovery
- **No mDNS / DNS-SD / SSDP** is used.
- Instead, the grinder periodically sends **UDP packets to port `55555`**.
- Clients bind a passive UDP listener on `0.0.0.0:55555` (`SO_REUSEADDR`) and read the sender's IP address (ignoring the UDP payload bytes), then connect to that IP on TCP port `7758` to identify the grinder.

### 1.3 Authentication, Session Handshake & PIN Clarification
- **No network authentication:** TCP port `7758` has **no TLS, no login/token handshake, and no PIN challenge**. Any LAN client able to reach `<grinder-ip>:7758` can send commands.
- **Session Version Negotiation:**
  1. Send `GetCommandsRevision` (opcode `0x00`, `cmd_version = 0`, empty payload).
  2. Grinder responds with 1 byte: `CommandsVersion` (e.g., `2` or `3`; defaults to `0` if response payload is empty).
  3. All subsequent commands use `CommandsVersion` to select:
     - **Response parser revision** (Rev2 for version `<= 2`, Rev3 for version `3`).
     - **ASCII field separator**:
       - `CommandsVersion` `0`, `1`, `2` → `'|'` (`0x7C`)
       - `CommandsVersion` `3` → `'\0'` (`0x00`)
- **About the 4-digit PIN:**
  - The 4-digit PIN stored on the grinder is **only the on-device service menu password** (configured/read via opcodes `0x0A` `GetServiceInfo` and `0x09` `SetServiceInfo`). It is **not** required to authenticate TCP commands.

---

## 2. Binary Packet Framing & Checksum

All multi-byte integers are **big-endian** unless otherwise noted.

### 2.1 Additive 8-bit Checksum
An **additive 8-bit sum initialized to `1`** over every byte of the packet excluding the trailing checksum byte:

```text
checksum = (1 + sum(packet[:-1])) & 0xFF
```

### 2.2 Request Frame (`7 + L` bytes)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `STX` | Constant `0xAA` (`170`) |
| `1..2` | 2 | `Length` | `uint16_be` byte length `L` of `Data` (`0..258`) |
| `3` | 1 | `SequenceNumber` | `uint8` starting at `1`, incrementing `mod 256` per packet |
| `4` | 1 | `CommandVersion` | `0` for `GetCommandsRevision`; negotiated `CommandsVersion` (`2` or `3`) for other commands |
| `5` | 1 | `CommandCode` | Opcode (`0x00..0x14`) |
| `6..6+L-1` | `L` | `Data` | Command payload bytes (omitted if `L == 0`) |
| `6+L` | 1 | `Checksum` | `(1 + sum(frame[0 : 6+L])) & 0xFF` |

> **Multi-page commands (`UpdateFirmware`, opcode `0x02`):** Payload is split into 256-byte segments. Each segment packet prepends a 2-byte `int16_be` `segment_index` to `Data` (so `L <= 258`), followed by a final packet with `L = 0` to signal completion.

### 2.3 Response Frame (`6 + L` bytes)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `STX` | Constant `0xAA` (`170`) |
| `1..2` | 2 | `Length` | `uint16_be` byte length `L` of `Data` |
| `3` | 1 | `SequenceNumber` | Echoed sequence number |
| `4` | 1 | `Acknowledge` | `0x00` = `AcknowledgeOk`, `0x80` = `NAcknowledgeUnknownCommand`, `0x81` = `NAcknowledgeCommandNotExecuted` |
| `5..5+L-1` | `L` | `Data` | Response payload bytes (or optional ASCII error string when `Acknowledge == 0x81`) |
| `5+L` | 1 | `Checksum` | `(1 + sum(frame[0 : 5+L])) & 0xFF` |

### 2.4 Concrete Hex Examples

**`GetCommandsRevision` request (`seq=1`, `ver=0`, `cmd=0`, empty payload):**
```text
AA 00 00 01 00 00 AC
└─ STX=0xAA, len=0, seq=1, ver=0, cmd=0, sum=0xAA+0+0+1+0+0 = 0xAB -> checksum = 0xAC
```

**`GetCommandsRevision` response (`seq=1`, `ack=0x00`, `CommandsVersion=3`):**
```text
AA 00 01 01 00 03 B0
└─ STX=0xAA, len=1, seq=1, ack=0x00, data=[0x03] -> checksum = (1 + 0xAA + 0 + 1 + 1 + 0 + 3) & 0xFF = 0xB0
```

**`GetModel` request (`seq=2`, `ver=3`, `cmd=1`, empty payload):**
```text
AA 00 00 02 03 01 B1
```

**`GetGrindingConfiguration` request (`seq=3`, `ver=3`, `cmd=12`, empty payload):**
```text
AA 00 00 03 03 0C BD
```

---

## 3. Command Opcode Table

| Code | Hex | Name | Min Ver | Request Payload | Response Payload |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | `0x00` | `GetCommandsRevision` | `0` | Empty | 1 byte `CommandsVersion` (or empty → `0`) |
| `1` | `0x01` | `GetModel` | `0` | Empty | Delimited ASCII header + 26-byte binary telemetry block |
| `2` | `0x02` | `UpdateFirmware` | `0` | Multi-page firmware chunks (`u16_be` index + up to 256B), then empty terminator | ACK per chunk |
| `3` | `0x03` | `SetWlan` | `0`/`1`/`2` | Delimited ASCII Wi-Fi & IP config | Empty ACK |
| `4` | `0x04` | `GetLogItems` | `2` | 5 bytes: `filter:u8`, `last_index:u24_be`, `count:u8` | `N * 10B` (Rev2) or `N * 11B` (Rev3) `DoseLogItem` |
| `5` | `0x05` | `GetLogSize` | `2` | 1 byte: `filter:u8` (`0=AnyPage`, `1=UnreadPage`) | 3 bytes: `count` |
| `6` | `0x06` | `SetLogRead` | `2` | 3 bytes: `to_index:u24_be` | Empty ACK |
| `7` | `0x07` | `SetSerialNumber` | `2` | ASCII grinder serial number | Empty ACK |
| `8` | `0x08` | `GetSerialNumber` | `2` | Empty | ASCII grinder serial number |
| `9` | `0x09` | `SetServiceInfo` | `2` | ASCII `<pin><sep><contact_number>` | Empty ACK |
| `10` | `0x0A` | `GetServiceInfo` | `2` | Empty | ASCII `<pin><sep><contact_number>` |
| `11` | `0x0B` | `SetGrindingConfiguration` | `2` | 17-byte binary `GrindingConfiguration` | Empty ACK (`0x81` if rejected) |
| `12` | `0x0C` | `GetGrindingConfiguration` | `2` | Empty | 17-byte binary `GrindingConfiguration` |
| `13` | `0x0D` | `SetDateTime` | `2` | 4-byte packed date/time | Empty ACK |
| `14` | `0x0E` | `SetNetMode` | `2` | 1 byte bitfield: bit 0 (`0=AdHoc`, `1=Infrastructure`), bit 1 (`Reboot`) | Empty ACK |
| `15` | `0x0F` | `Refill` | `2` | 6 bytes: `u32_be(doses * 100)` + 2-byte packed date | 4 bytes: `u32_be(remaining * 100)` |
| `16` | `0x10` | `SetCloudConfiguration` | `2` | ASCII `<host><sep><key>` | Empty ACK |
| `17` | `0x11` | `GetWlan` | `2` | Empty | 7 delimited ASCII fields (`ssid`, `password`, `dhcp`, `ip`, `dns`, `gateway`, `netmask`) |
| `18` | `0x12` | `Disconnect` | `2` | Empty | Empty ACK |
| `19` | `0x13` | `GetLogRefill` | `2` | 4 bytes: `filter:u8`, `last_index:u16_be`, `count:u8` | `N * 14B` `RefillLogItem` |
| `20` | `0x14` | `GetLogRefillSize` | `2` | 1 byte: `filter:u8` | 2 bytes: `count:u16_be` |

---

## 4. Detailed Payload Schemas

### 4.1 `GetModel` (`0x01`) — Device Identity & Live Telemetry

The response payload consists of **6 delimited ASCII fields** followed by a **binary telemetry block** (typically **26 bytes**).  
Because `CommandsVersion == 3` uses `0x00` (`'\0'`) as the separator **and** the binary block can contain `0x00` bytes, always split raw bytes with **`maxsplit=6`** (`data.split(sep, 6)`):

#### Header Fields (`parts[0..5]`)

| Index | Field | Format / Notes |
| :--- | :--- | :--- |
| `0` | `BoardSerialNumber` | ASCII |
| `1` | `FirmwareVersion` | ASCII (`"W..."` → manufacturer `"SYEN"`, otherwise `"ELEMASTER"`) |
| `2` | `CommandsVersion` | Raw single byte (`parts[2][0]`) |
| `3` | `Model` | ASCII (e.g. `"Mini g"`) |
| `4` | `BootLoaderVersion` | ASCII (present if `len(parts) > 4`) |
| `5` | `MacAddress` | ASCII (present if `len(parts) > 5`) |

#### Binary Telemetry Block (`parts[6]`, up to 26 bytes)

| Offset | Size | Type | Field | Scaling / Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 1 | `uint8` | `GrinderType` | `0 = Standard`, `1 = Pvd` |
| `1..4` | 4 | `uint32_be` | `GrinderRemainingTime` | Ticks of **50 ms**. Remaining hours = `ticks * 0.05 / 3600.0` |
| `5..8` | 4 | `uint32_be` | `DoseCount` | Total shots/doses = `raw / 100.0` |
| `9..12` | 4 | `uint32_be` | `PartialDoseCount` | Partial/resettable shots = `raw / 100.0` |
| `13..16` | 4 | `int32_be` | `RemainingDoseCount` | Remaining dose countdown (`raw / 100.0`; display rounded up with `ceil(raw / 100.0)`) |
| `17` | 1 | bitfield | Status flags | Bit 3 (`0x08`): `BatteryLevel` (`1 = OK`, `0 = Low/Damaged`)<br>Bit 2 (`0x04`): `IsCupPresent`<br>Bits 0..1 (`0x03`): `LockMode` (`0=Off`, `1=On`, `2=Locked`) |
| `18..21` | 4 | `int32_be` | `AvailableDoseCount` | *(Present if `len > 21`)* Refilled dose budget = `raw / 100.0` |
| `22..23` | 2 | `int16_be` | `LastRefillDate` | *(Present if `len >= 26`)* Packed 16-bit date: `year = 2000 + (v >> 9)`, `month = (v >> 5) & 0x0F`, `day = v & 0x1F` |
| `24..25` | 2 | `int16_be` | `LastBurrChangeDate` | *(Present if `len >= 26` and `v > 0`)* Same 16-bit packed date |

#### Burr Wear / Remaining Blade Life Calculation
Burr life percentage is computed as:

```text
remaining_blade_life_pct = (grinder_remaining_hours / max_hours_for_model_and_burr_type) * 100.0
```

Rated burr hours by model (normalized uppercase):

| Model Key (Uppercase) | Standard (h) | PVD (h) |
| :--- | :---: | :---: |
| `ROBUR`, `KOLD`, `ROBUR S ELECTRONIC`, `KOLD S ELECTRONIC` | 45 | — |
| `ROBUR S ELECT`, `KOLD S ELECT` | 40 | — |
| `MAJOR`, `MAJOR V ELECTRONIC`, `SUPER JOLLY` | 55 | 170 |
| `MAJOR V ELECT` | 40 | 125 |
| `MAJOR VP ELECT`, `MAJOR VP LINKED` | 80 | — |
| `SUPER JOLLY V ELECT` | 50 | 150 |
| `SUPER JOLLY E`, `SUPER JOLLY G` | 28 | 84 |
| `KONY`, `KONY S ELECTRONIC`, `KONY V ELECTRONIC` | 70 | — |
| `KONY S ELECT`, `KONY S G` | 55 | — |
| `KONY E`, `KONY G` | 50 | 150 |
| `MINI` | 75 | — |
| **`MINI G`** | **50** | **150** |

---

### 4.2 `GetGrindingConfiguration` (`0x0C`) / `SetGrindingConfiguration` (`0x0B`) — Dose Presets (17 Bytes)

Both reading (`0x0C`) and writing (`0x0B`) use the exact same **17-byte binary payload**:

| Offset | Size | Type | Field | Scaling & Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `0..1` | 2 | `uint16_be` | `SingleDose` | `raw / 100.0` (grams if `IsDeviceValueWeight == 1`, else seconds); `30 <= raw <= MaxSingleDose` |
| `2..3` | 2 | `uint16_be` | `DoubleDose` | `raw / 100.0`; `30 <= raw <= MaxDoubleDose` |
| `4..5` | 2 | `uint16_be` | `TripleDose` | `raw / 100.0`; `30 <= raw <= MaxTripleDose` |
| `6..7` | 2 | `uint16_be` | `MaxSingleDose` | `raw / 100.0` |
| `8..9` | 2 | `uint16_be` | `MaxDoubleDose` | `raw / 100.0` |
| `10..11` | 2 | `uint16_be` | `MaxTripleDose` | `raw / 100.0` |
| `12` | 1 | `uint8` | `SingleDosePausePercentage` | `30..90` (%) |
| `13` | 1 | `uint8` | `DoubleDosePausePercentage` | `30..90` (%) |
| `14` | 1 | `uint8` | `TripleDosePausePercentage` | `30..90` (%) |
| `15` | 1 | bitfield | `FlagsHigh` | Bit 0 (`0x01`): `LockMode` bit 1 (`(b15 & 0x01) << 1`)<br>Bit 1 (`0x02`): `IsCupPresent`<br>**Bit 2 (`0x04`): `IsDeviceValueWeight`** (`1` = **grams `g`** as on **Mazzer Mini g**, `0` = **seconds `s`**) |
| `16` | 1 | bitfield | `FlagsLow` | Bit 0 (`0x01`): `SingleDosePauseEnabled`<br>Bit 1 (`0x02`): `DoubleDosePauseEnabled`<br>Bit 2 (`0x04`): `TripleDosePauseEnabled`<br>Bit 3 (`0x08`): `DoubleDoseMultiplierEnabled`<br>Bit 4 (`0x10`): `TripleDoseMultiplierEnabled`<br>Bit 5 (`0x20`): `ManualDoseEnabled`<br>Bit 6 (`0x40`): `TimeLockEnabled` (locks on-grinder adjustment)<br>Bit 7 (`0x80`): `LockMode` bit 0 (`b16 >> 7`) |

- **Dose Unit (`IsDeviceValueWeight`):** In firmware, the same 16-bit integer (`value * 100`) represents **centigrams (`0.01 g`)** on grind-by-weight grinders like the **Mazzer Mini g** (`IsDeviceValueWeight == true`), and **centiseconds (`0.01 s`)** on timed grinders (`IsDeviceValueWeight == false`). Minimum allowed value is `30` (`0.30 g` or `0.30 s`), step is `1` (`0.01`).
- **`LockMode` Encoding:** 2-bit enum (`0 = Off`, `1 = On`, `2 = Locked`) split across `FlagsHigh` bit 0 (MSB) and `FlagsLow` bit 7 (LSB):
  `lock_mode = ((b15 & 0x01) << 1) | ((b16 >> 7) & 0x01)`.
- **Writing Presets Safely:** `SetGrindingConfiguration` (`0x0B`) overwrites the entire 17-byte configuration block. Always **read (`0x0C`) → modify target field → write (`0x0B`)** to preserve `Max*Dose`, `IsDeviceValueWeight`, `LockMode`, and unrelated flags.

---

### 4.3 Service, Refill & WLAN Commands

- **`GetServiceInfo` (`0x0A`) / `SetServiceInfo` (`0x09`):**
  ASCII `<pin><sep><contact_phone>`. PIN length must be `4` digits before writing.
- **`Refill` (`0x0F`):**
  - Request (6 bytes): `uint32_be(int(doses * 100))` + packed 2-byte date:
    `b4 = ((year - 2000) << 1) + (month >> 3)`, `b5 = ((month << 5) & 0xFF) + (day & 0x1F)`.
  - Response (4 bytes): `uint32_be` remaining doses `* 100`.
- **`GetWlan` (`0x11`) / `SetWlan` (`0x03`):**
  - `GetWlan` returns 7 `<sep>`-delimited ASCII strings: `ssid`, `password`, `dhcp_flag` (`"0"` = DHCP enabled, `"1"` = static), `static_ip`, `static_dns`, `static_gateway`, `static_netmask`.
  - `SetWlan` v2 sends `<ssid><sep><password>` or `<ssid><sep><password><sep><dhcp_flag><sep><ip><sep><dns><sep><gateway><sep><netmask>`.
- **`SetNetMode` (`0x0E`):**
  1-byte payload: bit 0 (`0x01`) selects `Infrastructure` (`1`) vs `AdHoc` (`0`); bit 1 (`0x02`) triggers reboot (`1`).

---

### 4.4 Grinding & Refill Logs

- **`GetLogSize` (`0x05`):** Request 1 byte `filter` (`0=AnyPage`, `1=UnreadPage`); response 3-byte big-endian record count.
- **`GetLogItems` (`0x04`):** Request 5 bytes: `filter:u8`, `last_index:u24_be`, `count:u8` (typically fetched in pages of up to 100 items backwards from `last_index`).
  - **Rev2 record (10 bytes):**
    - `0..3`: `uint32_be` `DoseCount` (`/ 100.0`)
    - `4..7`: bit-packed timestamp & `DoseType`:
      - `is_valid_ts = (b4 & 0x20) != 0`
      - `year = 2000 + ((b4 & 0x1F) << 2) + (b5 >> 6)`
      - `month = (b5 & 0x3C) >> 2`
      - `day = ((b5 & 0x03) << 3) + (b6 >> 5)`
      - `hour = b6 & 0x1F`
      - `minute = b7 >> 2`
      - `dose_type = b7 & 0x03` (`0=Manual`, `1=Single`, `2=Double`, `3=Triple`)
    - `8..9`: `uint16_be` `DoseTime` (`/ 100.0` s or g)
  - **Rev3 record (11 bytes):** Same bytes `0..9`, plus:
    - `b4` bit 3 (`(b4 >> 3) & 1`): `UnitType` (`0=Time`, `1=Weight`)
    - `10`: `second = b10 & 0x3F`
- **`GetLogRefillSize` (`0x14`) & `GetLogRefill` (`0x13`):**
  - `GetLogRefillSize`: 1 byte `filter` → `uint16_be` count.
  - `GetLogRefill`: 4 bytes (`filter:u8`, `last_index:u16_be`, `count:u8`) → `N * 14`-byte `RefillLogItem` (`cnt_doses:u32_be / 100`, `left_doses:i32_be / 100`, `refill_doses:i32_be / 100`, packed 2-byte date).

---

### 4.5 Firmware Upload (`UpdateFirmware`, `0x02`)

Firmware binaries (`.mem`) are split into **256-byte** segments (`segment_index = 0 .. N - 1`, `N = ceil(len / 256)`), each prefixed with `uint16_be(segment_index)` (max `258` payload bytes per packet). Two manufacturer-specific transfer loops are used over a **single persistent TCP `7758` connection**:

- **`ELEMASTER`:**
  - Sends `N` segment packets **without** the trailing 0-length terminator packet, with `SequenceNumber = 0` on every frame.
  - Operates stop-and-wait, reading the response frame after each packet.
  - On `AcknowledgeOk` (`0x00`): advances to the next segment.
  - On `0x80`/`0x81` at segment `0`: advances to segment `1` (advances past chunk-0 NACK).
  - On `0x80`/`0x81` at segment `> 0` (or socket error): resets to segment `0` and retries from the beginning (up to 3 attempts).
- **`SYEN`:**
  - Sends all `N` segment packets **plus** the final 0-length `UpdateFirmware` terminator packet (`N + 1` packets total), with `SequenceNumber` incrementing `mod 256` per packet.
  - Stops immediately if any packet returns a non-`0x00` ACK.
- **Note:** Uploading stages the firmware image on the grinder; applying the update is confirmed directly on the grinder's display.
