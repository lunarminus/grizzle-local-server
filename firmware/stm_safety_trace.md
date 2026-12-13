# Reproducing the STM32 contactor safety trace

This note lets anyone re-verify **SECURITY-FINDINGS.md → Finding 6 Part C** — the static proof that a
UART command from the ESP32 **cannot force the contactor closed**. It is an audit trail of the key
addresses in the clean main-board image and the commands that confirm each link.

## Prerequisites

- `firmware/mainboard/GRD077L-01.10.0.clean.bin` — the byte-faithful image (sha256
  `401f5a04e037f6be745c3d426a18109480211f1fa450d202bf524c41ef83ef67`). It is git-ignored; produce it
  with `spiffs_extract.py` (see `MAINBOARD-GHIDRA.md`).
- `capstone` (`pip install capstone`) for `stm_tools.py`.
- Loads at `0x08000000`, vector table at file offset 0, Thumb-2. **`ARM:LE:32` / objdump default ARM
  mode decode this wrong** — use `stm_tools.py` (Capstone Thumb) or `objdump -Mforce-thumb`.

> Do **not** reuse addresses from the pre-2026-12 "carve" analysis: the old carve diverges from the
> true image at offset `0x0fb`, so every function body above that is offset. All addresses below were
> re-derived on the clean image.

```sh
IMG=firmware/mainboard/GRD077L-01.10.0.clean.bin
py() { python3 -I firmware/stm_tools.py "$IMG" "$@"; }
```

## The spine (UART → … → contactor), with the command that proves each step

| # | Claim | Check |
|---|-------|-------|
| 1 | ESP32 link is **USART3**, ISR `0x0800f024` | vector word at file off `0xdc`; `py xref 0x40004800` |
| 2 | ISR → `HAL_UART_IRQHandler 0x0800bfd8` → comms task `0x08005ad2` → dispatcher `0x0800622c` | `py func 0x0800f024`; `py func 0x08005ad2` |
| 3 | Enable/start cmd (magic `0x4321`) `0x080067a0` → `0x08002d0e` sets stop/enable bits, posts FSM **wake** events (bit3/bit6) | `py func 0x080067a0`; `py func 0x08002d0e` |
| 4 | Contactor pins = **GPIOB PB2/PB10/PB11/PB12**; sole driver `HAL_GPIO_WritePin 0x08007bd0` (`str r1,[r0,#0x18]`=BSRR) | `py func 0x08007bd0`; `py xref 0x40020400` |
| 5 | The four set-leaves `0x0800a0bc/0cc/dc/e8` each have **exactly one caller**, inside close routines `0x08004db4/0x08004de0` | `py callers 0x0800a0bc` (…`0cc`,`dc`,`e8`) |
| 6 | Close routines reached only from energize `0x08004da4`; its only callers are bit8 handler `0x080041c2` and engage `0x08004654` | `py callers 0x08004da4` |
| 7 | **Gate 1 (CP):** bit8 (`0x100`) to a connector is posted only at `0x08004150`/`0x08004498`, both behind the CP `tbb` (`0x08004100`/`0x08004448`, table `04 03 07 07 29 29`) indexed by classifier `0x08009e92` | `py disas 0x080040f8 0x08004160`; `py func 0x08009e92` |
| 8 | CP sample (`0x20002e28 +0xabe`) written by **sensor task `0x08000e4c`** (ADC average), never by UART | `py func 0x08000e4c`; `py stores 0x08000e4c 0x08000ec0 0x0` |
| 9 | **Gate 2 (GFCI):** engage `0x0800462a` hard-gates `ctx+0x928 >= 0xf → fault`; counter bumped only by EXTI fault ISR `0x08004ec2` (EXTI1 conn A / EXTI9_5 conn B) | `py disas 0x0800462a 0x08004660`; `py callers 0x08004ec2` |
| 10 | Boot `MX_GPIO_Init 0x08007cc2` drives GPIOB mask `0x1c04` **low** → fail-open | `py disas 0x08007cb0 0x08007cd0` |

## What to look for (and what it means)

- No comms/UART function appears among the callers in steps 5–6, and UART posts in step 3 are
  bit3/bit6 — **never** the bit8/bit1 that reach energize. So UART = request/deny/config only.
- The CP reading (step 8) and the GFCI counter (step 9) are sourced from the STM32's own ADC/EXTI,
  so the ESP32 cannot forge or override them.
- **Known gap:** the `engage` path (step 9) does no inline CP re-check; the proof there is the
  negative "no UART path posts bit1/bit8 to a *connector* event group" (checked across 85+ post
  sites — high confidence, not absolute). Re-run `py callers` on the posters `0x08002862/68/6e` to
  audit it.

## Object map (clean image)

connA ctx `0x20001ac0` · connB ctx `0x20002474` · global cmd obj `0x20003920` · CP/ADC sensor obj
`0x20002e28` · comms task obj `0x200054d8` · state-setter wake obj `0x20000128`.

Final verification step that code alone cannot give: a **bench test** (CP simulator + GFCI injection,
no vehicle, no live mains) confirming the board never energizes without a real State-C pilot and
opens on a ground fault.
