#!/usr/bin/env python3
"""Build a 1.44 MB FAT12 floppy image (with VFAT long names) holding a few small files.

Used to hand autounattend.xml + firstlogon.ps1 to Windows Setup without extra tools (no ISO authoring tool on the
host). Standard library only. Usage: make_floppy.py <out.flp> <file> [<file> ...]   (total < 1.4 MB)
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import List, Tuple

SECTOR, TOTAL, SPC, RESERVED, NFATS, ROOT_ENTRIES, FAT_SECTORS = 512, 2880, 1, 1, 2, 224, 9
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = RESERVED + NFATS * FAT_SECTORS + ROOT_SECTORS


def boot_sector() -> bytes:
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xEB\x3C\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<HBHBHHBHHHII", bs, 11, SECTOR, SPC, RESERVED, NFATS, ROOT_ENTRIES, TOTAL, 0xF0, FAT_SECTORS,
                     18, 2, 0, 0)
    struct.pack_into("<BBBI11s8s", bs, 36, 0, 0, 0x29, 0x534F4C42, b"SOLABSEED  ", b"FAT12   ")
    bs[62:64] = b"\xCD\x18"  # not bootable: INT 18h hands over to the next boot device
    bs[510:512] = b"\x55\xAA"
    return bytes(bs)


def short_name(name: str, index: int) -> bytes:
    stem, _, ext = name.upper().rpartition(".")
    stem = "".join(c for c in (stem or name.upper()) if c.isalnum())
    if len(stem) <= 8 and len(ext) <= 3 and name.upper() == f"{stem}.{ext}":
        return f"{stem:<8}{ext:<3}".encode("ascii")
    return f"{stem[:6]}~{index}".ljust(8).encode("ascii") + ext[:3].ljust(3).encode("ascii")


def lfn_entries(name: str, sfn: bytes) -> List[bytes]:
    csum = 0
    for b in sfn:
        csum = (((csum & 1) << 7) + (csum >> 1) + b) & 0xFF
    chars = [name[i] for i in range(len(name))]
    parts = [chars[i:i + 13] for i in range(0, len(chars), 13)]
    out = []
    for seq, part in enumerate(parts, start=1):
        u = [ord(c) for c in part]
        if len(u) < 13:
            u += [0x0000] + [0xFFFF] * (12 - len(u))
        e = bytearray(32)
        e[0] = seq | (0x40 if seq == len(parts) else 0)
        struct.pack_into("<5H", e, 1, *u[0:5])
        e[11], e[12], e[13] = 0x0F, 0, csum
        struct.pack_into("<6H", e, 14, *u[5:11])
        struct.pack_into("<H", e, 26, 0)
        struct.pack_into("<2H", e, 28, *u[11:13])
        out.append(bytes(e))
    return list(reversed(out))


def build(files: List[Tuple[str, bytes]]) -> bytes:
    img = bytearray(TOTAL * SECTOR)
    img[0:SECTOR] = boot_sector()
    fat = [0xFF0, 0xFFF]
    root = bytearray()
    cluster = 2
    for idx, (name, data) in enumerate(files, start=1):
        n = max(1, -(-len(data) // SECTOR))
        first = cluster if data else 0
        for k in range(n if data else 0):
            fat.append(cluster + 1 if k < n - 1 else 0xFFF)
            off = (DATA_START + cluster - 2) * SECTOR
            img[off:off + SECTOR] = data[k * SECTOR:(k + 1) * SECTOR].ljust(SECTOR, b"\0")
            cluster += 1
        sfn = short_name(name, idx)
        if sfn.decode().strip().replace(" ", "") != name.upper().replace(".", ""):
            for e in lfn_entries(name, sfn):
                root += e
        e = bytearray(32)
        e[0:11] = sfn
        e[11] = 0x20
        struct.pack_into("<HI", e, 26, first, len(data))  # first cluster (low word), file size
        root += e
    if len(root) > ROOT_SECTORS * SECTOR or cluster - 2 > TOTAL - DATA_START:
        raise SystemExit("floppy image too small for the given files")
    raw = bytearray()
    for i in range(0, len(fat), 2):  # pack 12-bit entries
        a = fat[i]
        b = fat[i + 1] if i + 1 < len(fat) else 0
        raw += bytes([a & 0xFF, ((a >> 8) & 0x0F) | ((b & 0x0F) << 4), (b >> 4) & 0xFF])
    for f in range(NFATS):
        off = (RESERVED + f * FAT_SECTORS) * SECTOR
        img[off:off + len(raw)] = raw
    off = (RESERVED + NFATS * FAT_SECTORS) * SECTOR
    img[off:off + len(root)] = root
    return bytes(img)


if __name__ == "__main__":
    out, *paths = sys.argv[1:]
    Path(out).write_bytes(build([(Path(p).name, Path(p).read_bytes()) for p in paths]))
    print(f"wrote {out} with {len(paths)} file(s)")
