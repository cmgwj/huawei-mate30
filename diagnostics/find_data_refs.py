#!/usr/bin/env python3
"""find_data_refs.py — locate code that references a given data address, and use
matched functions to migrate that data address between two Images.

Two jobs:
  1. `refs <img> <addr> [--tsv old.tsv]`  list every adrp/add(+ldr) site whose
     resolved target equals <addr>; with --tsv also names the containing function.
  2. `migrate <old.img> <old.tsv> <new.img> <addr>`  find the referencing
     function in the old image, migrate it to the new image, decode the same
     literal there and print the new data address.
"""
from __future__ import annotations

import struct
import sys


def sext(v: int, bits: int) -> int:
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def scan_refs(img: bytes, target: int, lo: int = 0, hi: int | None = None) -> list[tuple[int, str]]:
    """return (site, kind) for instructions materialising `target`"""
    out: list[tuple[int, str]] = []
    hi = hi if hi is not None else len(img) - 8
    page_reg: dict[int, int] = {}
    for pos in range(lo, hi, 4):
        w = struct.unpack_from("<I", img, pos)[0]
        # adrp
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = sext((immhi << 2) | immlo, 21) << 12
            page_reg[rd] = (pos & ~0xFFF) + imm
            continue
        # add xD, xN, #imm12
        if (w & 0xFF800000) == 0x91000000:
            rd = w & 0x1F
            rn = (w >> 5) & 0x1F
            imm = (w >> 10) & 0xFFF
            if rn in page_reg and page_reg[rn] + imm == target:
                out.append((pos, "add"))
                page_reg[rd] = target
            continue
        # ldr xT, [xN, #imm12*8] / str
        if (w & 0xFFC00000) in (0xF9400000, 0xF9000000):
            rt = w & 0x1F
            rn = (w >> 5) & 0x1F
            imm = ((w >> 10) & 0xFFF) * 8
            if rn in page_reg and page_reg[rn] + imm == target:
                out.append((pos, "ldr" if (w & 0xFFC00000) == 0xF9400000 else "str"))
            continue
    return out


def load_tsv(path: str) -> list[tuple[int, str]]:
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 6:
                try:
                    rows.append((int(p[2], 16), p[5]))
                except ValueError:
                    pass
    rows.sort()
    return rows


def containing(rows: list[tuple[int, str]], site: int) -> str:
    lo, hi = 0, len(rows) - 1
    best = "?"
    while lo <= hi:
        mid = (lo + hi) // 2
        if rows[mid][0] <= site:
            best = rows[mid][1]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def main() -> None:
    if len(sys.argv) < 4:
        print(__doc__)
        raise SystemExit(2)
    cmd = sys.argv[1]
    if cmd == "refs":
        img = open(sys.argv[2], "rb").read()
        target = int(sys.argv[3], 0)
        tsv = None
        if "--tsv" in sys.argv:
            tsv = load_tsv(sys.argv[sys.argv.index("--tsv") + 1])
        hits = scan_refs(img, target, 0x1000, min(len(img), 0x8000000))
        print(f"target 0x{target:x}: {len(hits)} references")
        for site, kind in hits[:20]:
            who = containing(tsv, site) if tsv else ""
            print(f"  0x{site:08x} {kind:4s} {who}")
    elif cmd == "migrate":
        old_path, tsv_path, new_path = sys.argv[2:5]
        target = int(sys.argv[5], 0)
        old = open(old_path, "rb").read()
        new = open(new_path, "rb").read()
        rows = load_tsv(tsv_path)
        hits = scan_refs(old, target, 0x1000, min(len(old), 0x8000000))
        if not hits:
            print("no reference in the old image"); return
        seen = {}
        for site, kind in hits:
            fn = containing(rows, site)
            seen.setdefault(fn, []).append((site, kind))
        print(f"target 0x{target:x} referenced by: {', '.join(seen)}")
        # migrate the first referencing function by byte voting
        for fn, sites in seen.items():
            fn_off = None
            for off, name in rows:
                if name == fn:
                    fn_off = off
                    break
            if fn_off is None:
                continue
            votes = {}
            for k in range(8):
                w = old[fn_off + k * 8: fn_off + k * 8 + 16]
                if len(w) < 16 or w.count(0) > 12:
                    continue
                i = new.find(w)
                if i < 0 or new.find(w, i + 1) >= 0:
                    continue
                d = i - (fn_off + k * 8)
                votes[d] = votes.get(d, 0) + 1
            if not votes:
                print(f"  {fn}: no votes"); continue
            delta, cnt = max(votes.items(), key=lambda kv: kv[1])
            print(f"  {fn}@0x{fn_off:x} -> delta {delta:+#x} (votes={cnt})")
            for site, kind in sites:
                new_site = site + delta
                # decode the literal at the migrated site
                for p in range(max(0, new_site - 8), new_site + 8, 4):
                    hit = scan_refs(new, 0, p, p + 8)
                    # scan_refs can't resolve single instruction; do it inline
                w = struct.unpack_from("<I", new, new_site)[0]
                # walk back to the adrp that feeds this add/ldr
                for back in range(4, 40, 4):
                    w2 = struct.unpack_from("<I", new, new_site - back)[0]
                    if (w2 & 0x9F000000) == 0x90000000:
                        rd = w2 & 0x1F
                        immlo = (w2 >> 29) & 0x3
                        immhi = (w2 >> 5) & 0x7FFFF
                        imm = sext((immhi << 2) | immlo, 21) << 12
                        page = ((new_site - back) & ~0xFFF) + imm
                        if (w & 0xFF800000) == 0x91000000:
                            imm12 = (w >> 10) & 0xFFF
                            print(f"    site 0x{site:x}({kind}) -> new 0x{new_site:x} => data 0x{page + imm12:x}")
                        elif (w & 0xFFC00000) == 0xF9400000:
                            imm12 = ((w >> 10) & 0xFFF) * 8
                            print(f"    site 0x{site:x}({kind}) -> new 0x{new_site:x} => data 0x{page + imm12:x}")
                        break
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
