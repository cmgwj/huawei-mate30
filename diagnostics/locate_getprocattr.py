#!/usr/bin/env python3
"""locate_getprocattr.py — find selinux_getprocattr in a kernel Image by its
five string literals, then report the interior window offsets and verify them
against the old build by instruction comparison.

`selinux_getprocattr` is the only function that references all of
"current", "exec", "fscreate", "keycreate", "sockcreate" as strcmp arguments.

usage: python locate_getprocattr.py <old.img> <new.img>
"""
from __future__ import annotations

import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

STRINGS = [b"current\x00", b"exec\x00", b"fscreate\x00", b"keycreate\x00", b"sockcreate\x00"]
# known relative window offsets inside the OLD function
OLD_FUNC = 0x9154e4
WINDOWS = {"READY0_LO": 0x54, "READY0_HI": 0x58, "READY1_LO": 0x94, "READY1_HI": 0x114}


def sext(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def add_refs(img: bytes, target: int) -> list[int]:
    """positions of `add xD, xN, #imm` whose result equals target"""
    out = []
    page_reg: dict[int, int] = {}
    for pos in range(0x1000, min(len(img) - 8, 0x8000000), 4):
        w = struct.unpack_from("<I", img, pos)[0]
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            page_reg[rd] = (pos & ~0xFFF) + (sext((immhi << 2) | immlo, 21) << 12)
            continue
        if (w & 0xFF800000) == 0x91000000:
            rd = w & 0x1F
            rn = (w >> 5) & 0x1F
            imm = (w >> 10) & 0xFFF
            if rn in page_reg:
                val = page_reg[rn] + imm
                if val == target:
                    out.append(pos)
                page_reg[rd] = val
            continue
        if (w & 0xFFC00000) == 0xF9400000:  # ldr: kills the register
            page_reg.pop(w & 0x1F, None)
    return out


def function_start(img: bytes, site: int, back: int = 0x600) -> int:
    """walk back to the nearest `stp x29, x30, [sp, #-N]!` prologue"""
    for pos in range(site, max(0x1000, site - back), -4):
        w = struct.unpack_from("<I", img, pos)[0]
        if (w & 0xFFC07FFF) == 0xA9807BFD:  # stp x29, x30, [sp, #-imm]!
            return pos
    return 0


def main() -> None:
    old = open(sys.argv[1], "rb").read()
    new = open(sys.argv[2], "rb").read()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    # 1) locate the string block in the new image
    str_addrs = {}
    for s in STRINGS:
        i = new.find(s)
        while i >= 0 and new[i - 1:i] not in (b"\x00", b""):
            i = new.find(s, i + 1)
        if i < 0:
            print(f"string {s!r} NOT FOUND"); continue
        str_addrs[s] = i
        print(f"  string {s.decode(errors='replace').rstrip(chr(0)):12s} @0x{i:x}")

    # 2) intersect referencing functions
    cand: set[int] | None = None
    for s, addr in str_addrs.items():
        sites = add_refs(new, addr)
        fns = {function_start(new, site) for site in sites}
        fns.discard(0)
        print(f"  refs to {s!r}: {len(sites)} sites, {len(fns)} candidate functions")
        cand = fns if cand is None else (cand & fns)
    if not cand:
        raise SystemExit("no common function -- extend the string set")
    print(f"\ncandidate selinux_getprocattr: {[hex(c) for c in sorted(cand)]}")
    for fn in sorted(cand):
        print(f"--- new function @0x{fn:x} (first 8 insns) ---")
        for ins in md.disasm(new[fn:fn + 32], fn):
            print(f"   0x{ins.address:08x}  {ins.mnemonic:8s} {ins.op_str}")
        for name, off in WINDOWS.items():
            site = fn + off
            ins = next(md.disasm(new[site:site + 4], site), None)
            print(f"    {name:10s} -> 0x{site:08x}  {ins.mnemonic + ' ' + ins.op_str if ins else '?'}")
        # old side for the same windows
        for name, off in WINDOWS.items():
            site = OLD_FUNC + off
            ins = next(md.disasm(old[site:site + 4], site), None)
            print(f"    OLD {name:10s} 0x{site:08x}  {ins.mnemonic + ' ' + ins.op_str if ins else '?'}")


if __name__ == "__main__":
    main()
