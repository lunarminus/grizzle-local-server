# Open-source firmware for the Grizzl-E Connect Duo — feasibility & plan

Status: evidence-based scoping from the captured `UDGRW070L-04.03.2` image (static analysis,
adversarially verified). This is owner research on owned hardware; it is **not** a vendor-sanctioned
path and replacing firmware voids the unit's safety listing (see §7).

## 1. What the firmware is (it is NOT an Android/Linux fork)

A United Chargers **"UC" OTA container** bundling firmware for **three microcontrollers**, none of
which runs Android or Linux (no Dalvik/ART/dex, no bionic, no ELF loader, no kernel — verified):

| Part | Chip | Platform | Role |
|---|---|---|---|
| Wi-Fi / OCPP / web UI | **ESP32** (Xtensa LX6, chip_id 0) | **ESP-IDF v4.4.4 + FreeRTOS**, native C++ | networking brain |
| Main board `GRD077L-01.10.0` | **ARM Cortex-M4**, STM32F4-class (likely F413/F423) | **bare-metal FreeRTOS** | safety-critical charge controller |
| Power board | STM32 | embedded | power stage (reflashed by the ESP32 over UART) |

The ESP32 app is C++ speaking OCPP over a TLS WebSocket on the standard IDF stack
(`esp_http_client`, `esp_websocket_client`, esp-tls + mbedTLS, `esp_netif`+lwIP, `nvs`, SPIFFS,
`esp_ota_ops`). The STM32 runs FreeRTOS tasks `EVSE1/EVSE2`, `ADC`, `EEPROM`, `SYSTEM`, `WATCHDOG`,
`UI`, `default` and owns IEC 61851 control-pilot, the contactor, over-current and the watchdog.

## 2. Container & filesystem layout (corrected)

- Fixed **0x400-byte header**: magic `55 43 00 00` (`UC\0\0`) @0x00; `u16`@0x04 = `0x0020`;
  `u32`@0x06 = ESP-app size (`0x121FE0`); 6 undecoded bytes @0x0a (`UD\0LR\0`); **two concatenated
  32-char ASCII MD5s** @0x10 = `MD5(ESP-app region)` ‖ `MD5(SPIFFS region)` (**not** a SHA-256 — the
  old docs and `.bin.json` were wrong); `0x50`–`0x400` is `0xFF` padding.
- `0x400`–`0x200400`: a ~2 MiB **SPIFFS** filesystem (gzipped web-UI assets) that also holds the
  main-board image `/update/GRD077L-01.10.0.bin` as SPIFFS object `0x15`.
- `0x200400`–EOF: the ESP-IDF app (magic `0xE9`, 5 segments, entry `0x400814f0`) with its own
  **appended SHA-256** as the last 32 bytes (what old notes called the "32-byte trailer").
- There is **no separate `stm.bin`/`stm730.bin` sub-image** (ESP32 runtime filenames);
  `profilesDUO.bin`/logs are created on the device, not shipped.
- **The filesystem is SPIFFS, not littlefs** — no littlefs superblock; `littlefs-python` will not
  mount it at any geometry. The `firmware/mainboard/*.bin` here were produced by a *contiguous
  carve* of the SPIFFS region and therefore include SPIFFS framing (the "0xDC header" is a SPIFFS
  object-index/page-pointer list; ~16 regularly-spaced ~222-byte `0xFF` runs are object-lookup /
  erased-page tails). They are **not byte-faithful** (a live `BL` targets flash `0x0800be8c`, which
  is all-`0xFF` in the carve — firmware can't branch into erased flash). **A faithful extraction is
  now implemented:** `firmware/spiffs_extract.py` walks the SPIFFS (page 256 / block 4096; data
  pages ordered by `span_ix`, 5-byte headers stripped) and reconstructs the hole-free 63044-byte
  image `mainboard/GRD077L-01.10.0.clean.bin` (sha256 `401f5a04e037f6be745c3d426a18109480211f1fa450d202bf524c41ef83ef67`) —
  verified by the correct vector table, all 252 spans present, zero holes, and real code at
  `0x0800be8c`. An **SWD/ST-Link** dump or a **capture of the ESP32→STM bootloader UART** remain
  alternatives (and would confirm the SPIFFS copy equals what actually runs).

## 3. Recommended project shape: replace ONLY the ESP32

Keep the stock STM32 main + power boards as a **safety co-processor** and replace only the ESP32
Wi-Fi/OCPP app. This is the division the open EVSE world already uses (OpenEVSE = ESP32 gateway +
separate safety MCU), it avoids re-implementing (and re-certifying) the safety stack, and the server
side is already solved: **grizzle-local-server (this repo) is a working OCPP 1.6-J central system**,
so the open ESP32 app only has to be a good OCPP *client* plus speak the STM32 UART protocol.

Do **not** attempt a full STM32 rewrite: it would mean re-implementing the CP state machine,
GFCI/RCD, over-current, contactor weld-check and the independent watchdog (fire/shock risk), the
STM32 may be read-out-protected (RDP) and un-reflashable, and it voids the safety listing.

## 4. The ESP32↔STM32 UART protocol (the critical interface)

- It is **binary, not ASCII**. The STM32 image has no command strings; the ESP32 strings that look
  like commands (`Station Current %d`, `Set 8A`/`16A`) are `ESP_LOGD` debug lines (tag `STM`), i.e.
  they name the operation, not the wire bytes.
- Likely **USART3** (`0x40004800`, the one UART with a distinct real ISR) — *likely*, not proven.
- **Semantic command set** recovered (encoding unknown): set current setpoint (A); prod-test
  8A/16A + simple mode; enable/disable (legacy + OCPP); `typeRelay`; set/get serial; set security;
  connector-state updates; telemetry up (CP state `cp_p2`/`cp_d2`, grid current, energy). A separate
  **STM reflash path** runs over the same UART (ESP toggles BOOT0/NRST via `InterfaceStmBootloader`,
  3 pins, ST system bootloader).
- **The wire format (sync/length/opcode/checksum), baud, and parser are NOT statically
  recoverable** (ESP side is Xtensa with no disassembler; STM side uses PC-relative addressing and a
  literal-pool-dense ISR region). → **A live logic-analyzer capture on USART3 is a prerequisite, not
  an afterthought.** Candidate bauds from firmware tables: 115200, 256000, 1000000.

## 5. Safety posture (honest)

**The STM32 is an independent safety supervisor — statically confirmed.** The full UART→contactor
trace on the clean image (`GRD077L-01.10.0.clean.bin`), with 3-lens adversarial verification (all
refuted = false), shows **a UART command from the ESP32 cannot force the contactor closed**
(SECURITY-FINDINGS.md Finding 6 Part C; reproduce via `stm_safety_trace.md`). UART can request/deny
charging, flip software enable/stop bits and set the advertised current, but every contactor close
(GPIOB PB2/PB10/PB11/PB12, sole driver `HAL_GPIO_WritePin` `0x08007bd0`, reached only from energize
`0x08004da4`) is gated by the STM32's own physical inputs: the **live CP-pilot ADC** classification
(only J1772 State B-low/C energize; CP sample is ADC-sourced, not UART-writable) and the **hardware
GFCI/RCD fault counter** (EXTI ISR `0x08004ec2`). Boot leaves the pins low → **fail-open**. Software
stop gates are deny-only.

This is a *static* proof, so the honest caveats remain: the `engage` path does no inline CP re-check
(safety there rests on the verified negative "no UART path posts the energize event to a connector");
a session reset zeroes the accumulated GFCI count (a live fault re-trips via EXTI); and a bench test
(CP simulator + GFCI injection, no vehicle/mains) should confirm it empirically. Net: **keep the
STM32 stock** — it is the certified, independent safety path — and still write the open ESP32 app
**defensively** (it owns OCPP/UI and can deny or mis-request, just not force a close).

## 6. Firmware signing & install paths

### There is no firmware signing
Acceptance of a `UC` image is **unkeyed integrity only**: magic byte + a CRC (`CheckFileCRC pass!`) +
the two MD5s (`MD5 Pass!`, and `MD5 disabled!` makes the MD5 check runtime-skippable) + a `GRx077`
model-string compatibility check. None is a cryptographic signature; the only RSA/ECDSA in the image
is the mbedTLS **TLS** stack. All of these are recomputable, so a correctly-formatted custom
container passes every check. The container is fully repackable with open tooling — no vendor key.

### The web-UI "upload a firmware file" path — how its "signing" works
The charger's own web interface accepts a firmware **file upload**, which is the most convenient
install path (no cloud impersonation, no FTP). **Its signing works the same way: it doesn't.** That
upload runs the same app-level acceptance logic — magic + CRC + the two MD5s + the `GRx077` model
string — then splits the container (`/filesystem.bin` → SPIFFS partition, `/firmware.bin` → the
inactive OTA slot via `esp_ota_ops`, and reflashes the STM from `/update/GRD077L…` over the STM
bootloader). So you build a `UC` container wrapping your custom ESP app, recompute CRC + both MD5s
(or exploit `MD5 disabled!`), set the magic and model string, and upload it.

### The ONE real gate: ESP32 Secure Boot (independent of all the above)
App-level acceptance decides whether the running app *writes* your image. **ESP32 Secure Boot v2**
(if its eFuses are burned) decides whether the ROM/2nd-stage bootloader will *execute* it on the
next boot — and that is enforced in the bootloader, not the app, so it gates the web-upload path, the
OCPP/FTP OTA path and a serial reflash **identically**. If Secure Boot is on, an unsigned custom app
is rejected at boot regardless of how you deliver it.

- **Strong hint it is OFF:** the vendor's own shipped image has only an appended SHA-256 (integrity)
  and **no Secure Boot v2 signature block** — a Secure-Boot ESP32 would refuse to boot it, which
  would brick every unit on OTA. So SB v2 is almost certainly not enabled. **Confirm before
  trusting this** by reading the eFuses on your unit: `esptool get_security_info` / `espefuse
  summary`.
- **Flash Encryption** is a separate eFuse and the plaintext OTA tells you nothing about it; if it's
  on, a UART dump reads ciphertext and reflashing a plaintext image needs the key. Read it too.

### Q: if a future firmware pinned the cloud's cert, could we just swap the cert and reflash?
**Yes — assuming you can flash unsigned firmware (the Secure Boot question above).** Certificate
pinning is **not** firmware signing: a pinned CA/leaf cert (or SPKI hash) is just bytes in the image
(an embedded PEM in DROM/rodata, a file in SPIFFS, or an NVS blob). Pinning only protects the TLS
channel against a *network* attacker; it does nothing against someone who controls the firmware.
Replace the embedded trust anchor with your own CA/cert, recompute the container's CRC + MD5s + the
ESP app's appended SHA-256 (no signature to forge, because there is none), and reflash — the device
then validates your local server's cert and the pin is fully bypassed.

Two caveats: (1) if you're already building/flashing your *own* ESP firmware, the pin is moot — your
firmware trusts whatever you tell it (today the stock firmware doesn't even validate the cert, which
is why the DNS-override works). The cert-swap-only trick matters only if you want to keep an
otherwise-stock image and just redirect it. (2) The swap defeats pinning **only if Secure Boot is
off**; if a future firmware both pins the cert *and* ships signed under Secure Boot, the modified
image won't boot, so you couldn't swap-and-reflash. On today's unsigned units, the swap is trivial.

## 7. Milestones

0. **First, before anything:** full ESP32 flash backup (`esptool read_flash 0 ALL`) **and** read the
   eFuse/secure-boot/flash-encryption state (`esptool get_security_info`, `espefuse summary`). Back
   up the OTA container and any STM image you can reach. This gates the whole plan.
1. **Capture the USART3 protocol** with a 3.3 V logic analyzer while the stock ESP32 performs known
   actions (set 8A→16A, enable/disable, start/stop a session); diff to recover
   framing/opcodes/checksum/baud.
2. **Build the ESP-IDF skeleton** — fork `esp32-evse` or the OpenEVSE gateway as a template (mind
   GPL-3.0 if you fork OpenEVSE; MicroOcpp and grizzle-local-server are MIT) — wiring **MicroOcpp**
   (OCPP 1.6-J) to grizzle-local-server + the captured UART protocol; rebuild the web UI.
3. **Bench-test** on isolated hardware (bench supply, CP simulator, **no vehicle, no live mains**);
   verify the STM32 still gates energization. Then install via the web-UI file upload (easiest), the
   OCPP/FTP OTA, or serial — all equivalent given no signature, subject to the Secure Boot gate.

## 8. Hard blockers / open unknowns

- **ESP32 eFuse state** (Secure Boot v2 / Flash Encryption) — determines whether custom firmware
  boots and whether a dump is usable. Read it first.
- **STM32 RDP level** — may make the main/power boards un-dumpable/un-reflashable (fine for the
  keep-it-stock plan; limits recovery).
- **UART wire format** — not static; needs the live capture (§4).
- ~~**STM32 safety independence**~~ — **RESOLVED (static): safe-by-design** — UART cannot force the
  contactor closed; energization is gated by the STM32's own CP-pilot ADC + hardware GFCI (§5,
  SECURITY-FINDINGS Part C). Remaining: a bench confirmation, and the usual "write the ESP app
  defensively" discipline since it can still deny/mis-request.
- ~~**Faithful STM image**~~ — **RESOLVED:** `firmware/spiffs_extract.py` produces the hole-free
  `mainboard/GRD077L-01.10.0.clean.bin` (sha256 `401f5a04…ef83ef67`). An SWD dump would still confirm
  the SPIFFS copy equals what runs on silicon.
- **Legal/safety** — replacing firmware voids UL 2594 / CSA C22.2 No.280 listing (NEC 625, 110.3(B)).

## 9. Reusable open-source building blocks

- **MicroOcpp** (MIT, formerly ArduinoOcpp) — mature OCPP 1.6-J client for ESP32; OpenEVSE's engine.
- **OpenEVSE ESP32 WiFi gateway** (GPL-3.0, ESP-IDF) — architectural twin (comms ESP32 + separate
  safety MCU).
- **esp32-evse** (dzurikmiroslav) — pure ESP-IDF J1772 EVSE with a `board.cfg` hardware abstraction.
- **grizzle-local-server** (this repo, MIT) — the OCPP central system the open client talks to.
- Others: SmartEVSE (ESP32), EVSE-WiFi, ChargeLab OpenOCPP (Apache-2.0).
