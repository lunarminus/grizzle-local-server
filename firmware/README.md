# Captured firmware

Firmware images captured from the United Chargers cloud with `tools/firmware_capture.py`,
for **your own charger**. The `.bin` and `.bin.json` files here are **git-ignored** on purpose:
they are United Chargers' proprietary firmware and must not be redistributed (e.g. pushed to a
public repo). Keep your own local/offline backup.

## How a capture is obtained

The cloud never exposes a download URL to the app. Instead the cloud sends the charger an OCPP
`UpdateFirmware{location}` message, and the charger fetches the image itself. `firmware_capture
capture` impersonates **your** station to the cloud (serial + the OCPP Auth key recorded in
`data/state.json`), reports an older firmware version so the cloud offers an update, captures the
`location`, and downloads it. It never contacts or commands the real charger.

```
.venv/bin/python -m tools.firmware_capture capture \
    --state data/state.json --claim-firmware UDGRW070L-04.00.0 --out firmware
```

`data/state.json` is readable only by the user the server runs as (it holds that Auth key and the
API sessions); since 0.7.0 that is uid 10001 in the container. Run the capture on the host as that
user or with `sudo`. (Since 0.9 the image holds the server alone and no Python, so the tool can no
longer be run with `docker exec`; it needs Python 3.11 or later and `pip install -r requirements.txt`.)
Only `ftp`, `http` and `https` locations are downloaded, up to `--max-size`.

## What the Duo image is (UDGRW070L-04.03.2)

- Delivered over **FTP** (`ftp://<do-host>/files/UDGRW070L-04.03.2.bin`), ~3.29 MB.
- A United Chargers **"UC" OTA container** (first 4 bytes `55 43 00 00`), **not** a bare ESP32
  image (no `0xE9` at offset 0). It wraps, in one file:
  - a fixed **0x400-byte header** (see below);
  - a ~2 MiB **SPIFFS** filesystem (the gzipped web-UI assets) that also holds the main-board
    image `/update/GRD077L-01.10.0.bin` as SPIFFS object `0x15` — version `GRD077L-01.10.0`;
  - the ESP32 Wi-Fi application (ESP-IDF v4.4.4) at offset `0x200400` — version `UDGRW070L-04.03.2`
    — with its own **appended SHA-256** as the file's last 32 bytes.
- **Header (0x400 bytes):** magic `55 43 00 00` (`UC\0\0`) @0x00; `u16`@0x04 = `0x0020`; `u32`@0x06 =
  the ESP-app byte size (`0x121FE0`); 6 undecoded bytes @0x0a (`UD\0LR\0`); **two concatenated
  32-char ASCII MD5s** @0x10 — `MD5(ESP-app region)` ‖ `MD5(SPIFFS region)` — **not** a single
  SHA-256; `0x50`–`0x400` is `0xFF` padding.
- **Corrections to earlier notes:** that 64-hex field is two MD5s, **not** a SHA-256; the "32-byte
  trailer" is the ESP app's own appended SHA-256, not a container field; there is **no separate
  `stm.bin`/`stm730.bin` sub-image** (those are ESP32 runtime filenames) and `profilesDUO.bin`/logs
  are created on the device, not shipped. Integrity is unkeyed only (magic + CRC + the two MD5s + a
  `GRx077` model-string check) — **no cryptographic signature.** See `OPEN-FIRMWARE.md`.
- Baked-in hosts: `ocpp.unitedchargers.com` (+ `-stage`, `-dev`), confirming the DNS-override route.

## ⚠️ Installing is a separate, risky step — not done here

This is a **backup / analysis** copy. Flashing firmware (via OCPP `UpdateFirmware` from the local
server, or any other way) can brick the unit or remove local OCPP, and past Grizzl-E releases have
done the latter. Do not install without a full-flash recovery backup and a deliberate decision.
