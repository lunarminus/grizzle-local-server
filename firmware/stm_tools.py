#!/usr/bin/env python3
"""Thumb-2 analysis helpers for the clean STM32F4 main-board image (loads at 0x08000000).

Capstone decodes Thumb reliably (objdump/Ghidra default to ARM mode and are wrong here).
BL/BLX call sites are found by a byte-scan over every 2-byte boundary (robust against the
literal pools that break a linear sweep).

    python3 -I stm_tools.py <image> disas  <addr> <end>
    python3 -I stm_tools.py <image> func   <addr> [maxbytes]     # disas until bx lr / pop {..,pc} / b.w
    python3 -I stm_tools.py <image> callers <addr>               # BL/BLX sites targeting addr
    python3 -I stm_tools.py <image> callees <addr> <end>         # BL/BLX targets within a range
    python3 -I stm_tools.py <image> xref   <word_hex>            # 4-byte-aligned LE words == value (literal refs)
    python3 -I stm_tools.py <image> str-xref <addr>              # callers that load a literal == addr nearby (string refs)
    python3 -I stm_tools.py <image> stores <addr> <end> [off]    # str Rt,[Rn,#off] sites (GPIO BSRR=0x18 ODR=0x14 BSRR-hi)
"""
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_OP_REG

BASE = 0x08000000
img = open(sys.argv[1], "rb").read()
cmd = sys.argv[2]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def off(a): return a - BASE
def inb(a): return 0 <= off(a) < len(img)


def disas(start, end):
    code = img[off(start):off(end)]
    for insn in md.disasm(code, start):
        yield insn


def bl_target(a):
    """If a 32-bit Thumb BL/BLX begins at address a, return (kind, target), else None."""
    o = off(a)
    if o + 4 > len(img) or o < 0:
        return None
    hw1 = img[o] | (img[o + 1] << 8)
    hw2 = img[o + 2] | (img[o + 3] << 8)
    if (hw1 & 0xF800) != 0xF000:
        return None
    if (hw2 & 0xC000) != 0xC000:
        return None
    is_bl = bool(hw2 & 0x1000)            # bit12: 1=BL (Thumb), 0=BLX (to ARM)
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = (~(J1 ^ S)) & 1
    I2 = (~(J2 ^ S)) & 1
    imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if S:
        imm -= (1 << 25)
    pc = a + 4
    if is_bl:
        tgt = pc + imm
        return ("BL", tgt & 0xFFFFFFFF)
    else:
        tgt = (pc & ~3) + (imm & ~3)
        return ("BLX", tgt & 0xFFFFFFFF)


def scan_calls():
    """Yield (site_addr, kind, target) for every BL/BLX in the image (2-byte aligned)."""
    for o in range(0, len(img) - 4, 2):
        r = bl_target(BASE + o)
        if r:
            yield (BASE + o, r[0], r[1])


if cmd == "disas":
    for i in disas(int(sys.argv[3], 0), int(sys.argv[4], 0)):
        print(f"{i.address:#010x}: {i.mnemonic:<8} {i.op_str}")

elif cmd == "func":
    start = int(sys.argv[3], 0)
    maxb = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x400
    for i in disas(start, start + maxb):
        print(f"{i.address:#010x}: {i.mnemonic:<8} {i.op_str}")
        if i.mnemonic == "bx" and i.op_str == "lr":
            break
        if i.mnemonic.startswith("pop") and "pc" in i.op_str:
            break
        if i.mnemonic == "b.w" or i.mnemonic == "b":
            break

elif cmd == "callers":
    tgt = int(sys.argv[3], 0)
    n = 0
    for site, kind, t in scan_calls():
        if t == (tgt & 0xFFFFFFFF) or t == (tgt & ~1 & 0xFFFFFFFF):
            print(f"{site:#010x}  {kind} -> {t:#x}")
            n += 1
    print(f"# {n} call site(s)")

elif cmd == "callees":
    start, end = int(sys.argv[3], 0), int(sys.argv[4], 0)
    seen = {}
    for o in range(off(start), off(end), 2):
        r = bl_target(BASE + o)
        if r:
            seen.setdefault(r[1], []).append(BASE + o)
    for t in sorted(seen):
        print(f"{t:#010x}  x{len(seen[t])}  (from {', '.join(hex(s) for s in seen[t][:4])})")

elif cmd == "xref":
    val = int(sys.argv[3], 0)
    n = 0
    for o in range(0, len(img) - 3, 4):
        w = int.from_bytes(img[o:o + 4], "little")
        if w == val:
            print(f"word@{BASE + o:#010x} == {val:#x}")
            n += 1
    print(f"# {n} literal(s)")

elif cmd == "stores":
    start, end = int(sys.argv[3], 0), int(sys.argv[4], 0)
    want = int(sys.argv[5], 0) if len(sys.argv) > 5 else None
    for i in disas(start, end):
        if i.mnemonic.startswith("str"):
            for op in i.operands:
                if op.type == ARM_OP_MEM:
                    disp = op.mem.disp
                    if want is None or disp == want:
                        print(f"{i.address:#010x}: {i.mnemonic:<8} {i.op_str}")
