#!/usr/bin/env python3
"""Extract files from the SPIFFS filesystem inside a Grizzl-E 'UC' OTA container.

The `UC` container (see README.md / OPEN-FIRMWARE.md) is: a 0x400-byte header, then a
~2 MiB **SPIFFS** image, then the ESP32 app. The web-UI assets *and* the STM32 main-board
image (`/update/GRD077L-01.10.0.bin`) live in that SPIFFS.

SPIFFS here is ESP-IDF-default geometry: page 256 B, block 4096 B (16 pages/block), page 0 of
each block is the object-lookup table (obj_id per page), and every other page is a 5-byte
header (obj_id u16, span_ix u16, flags u8) followed by 251 B of payload. A file is reconstructed
by gathering its data pages (obj_id == file id, index-flag clear) in span_ix order.

This is why a naive *contiguous carve* of the region is wrong: it keeps the per-page headers and
the lookup-table pages inline (the old `mainboard/*.bin` showed a bogus "0xDC header" and ~5.6%
of regularly-spaced 0xFF). This tool follows the filesystem instead and yields byte-faithful files.

Read-only: it never writes to or executes the firmware. Run with `python3 -I` on untrusted images.

Usage:
    python3 -I spiffs_extract.py CONTAINER.bin --list
    python3 -I spiffs_extract.py CONTAINER.bin --name /update/GRD077L-01.10.0.bin --out OUT.bin
    python3 -I spiffs_extract.py CONTAINER.bin --all OUTDIR
"""
import argparse, struct, hashlib, os, sys

FS_OFF, FS_END = 0x400, 0x200400        # SPIFFS region within the container
PAGE, BLOCK = 256, 4096
PPB = BLOCK // PAGE                      # 16 pages per block
IXFLAG = 0x8000                          # top bit of obj_id marks an object-index page
HDR = 5                                  # spiffs_page_header: obj_id(2) span_ix(2) flags(1)


def load_region(path):
    data = open(path, "rb").read()
    region = data[FS_OFF:FS_END]
    if len(region) != FS_END - FS_OFF:
        sys.exit(f"{path}: not a full UC container (region {len(region)} B)")
    return region


def is_lut_page(p):                      # page 0 of each block is the object-lookup table
    return (p % PPB) == 0


def objects(region):
    """Map obj_id -> {'name','size','type'} from each object's index-header page (span 0)."""
    npages = len(region) // PAGE
    out = {}
    for p in range(npages):
        if is_lut_page(p):
            continue
        body = region[p * PAGE:(p + 1) * PAGE]
        obj_id, span_ix, _flags = struct.unpack_from("<HHB", body, 0)
        if obj_id & IXFLAG and span_ix == 0:
            fid = obj_id & ~IXFLAG
            z = body.find(b"\x00", HDR + 5)
            # name follows a u32 size and a 1-byte type; find it robustly by the leading '/'
            slash = body.find(b"/", HDR)
            if slash < 0:
                continue
            size = struct.unpack_from("<I", body, slash - 5)[0]
            otype = body[slash - 1]
            name = body[slash:body.find(b"\x00", slash)].decode("latin1", "replace")
            out[fid] = {"name": name, "size": size, "type": otype, "ixpage": p}
    return out


def extract(region, fid, size):
    """Reconstruct object `fid` from its data pages, ordered by span_ix."""
    npages = len(region) // PAGE
    spans = {}
    for p in range(npages):
        if is_lut_page(p):
            continue
        obj_id, span_ix, _flags = struct.unpack_from("<HHB", region, p * PAGE)
        if obj_id == fid:                # data page (index-flag clear)
            spans[span_ix] = region[p * PAGE + HDR: (p + 1) * PAGE]
    if not spans:
        return None, []
    missing = [s for s in range(max(spans) + 1) if s not in spans]
    buf = b"".join(spans.get(s, b"\xff" * (PAGE - HDR)) for s in range(max(spans) + 1))
    return buf[:size], missing


def main():
    ap = argparse.ArgumentParser(description="Extract files from a Grizzl-E UC container's SPIFFS.")
    ap.add_argument("container")
    ap.add_argument("--list", action="store_true", help="list files and exit")
    ap.add_argument("--name", help="extract the file with this SPIFFS path")
    ap.add_argument("--out", help="output path for --name")
    ap.add_argument("--all", metavar="OUTDIR", help="extract every file into OUTDIR")
    args = ap.parse_args()

    region = load_region(args.container)
    objs = objects(region)

    if args.list or not (args.name or args.all):
        print(f"{'obj_id':>7}  {'size':>8}  name")
        for fid, o in sorted(objs.items(), key=lambda kv: kv[1]["name"]):
            print(f"{fid:#7x}  {o['size']:>8}  {o['name']}")
        if not (args.name or args.all):
            return

    targets = []
    if args.name:
        hit = [(fid, o) for fid, o in objs.items() if o["name"] == args.name]
        if not hit:
            sys.exit(f"no such file: {args.name}")
        targets = [(hit[0][0], hit[0][1], args.out or os.path.basename(args.name))]
    elif args.all:
        os.makedirs(args.all, exist_ok=True)
        for fid, o in objs.items():
            safe = o["name"].lstrip("/").replace("/", "_")
            targets.append((fid, o, os.path.join(args.all, safe)))

    for fid, o, outpath in targets:
        buf, missing = extract(region, fid, o["size"])
        if buf is None:
            print(f"!! {o['name']}: no data pages"); continue
        with open(outpath, "wb") as f:
            f.write(buf)
        note = f" MISSING spans {missing[:8]}" if missing else ""
        print(f"wrote {outpath}  ({len(buf)} B, sha256 {hashlib.sha256(buf).hexdigest()}){note}")


if __name__ == "__main__":
    main()
