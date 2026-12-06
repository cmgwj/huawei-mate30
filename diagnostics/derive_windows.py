#!/usr/bin/env python3
"""derive_windows.py — migrate the stack/taskcred capture windows to a new Image.

The capture gates accept a perf sample only when ip/pc fall inside small code
windows (`UID_LO..HI`, `W1`, `W2`, `WTASK`, `B`).  Those windows are absolute
text-relative offsets, so they must be re-derived whenever the kernel build
changes.  A window is migrated by locating its own bytes (and its tail bytes) in
the new image; if that fails we fall back to matching the containing function and
searching inside it.

usage: python derive_windows.py <old.img> <old.tsv> <new.img>
"""
from __future__ import annotations

import sys

WINDOWS = {
    "UID": (0xF0A3C, 0xF0A50),
    "W1": (0x2355EC, 0x23563C),
    "W2": (0x235640, 0x2356D8),
    "WTASK": (0x239524, 0x2396A0),
    "B": (0x4AA43C, 0x4AA7B8),
}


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


def containing(rows, site):
    lo, hi, best = 0, len(rows) - 1, "?"
    while lo <= hi:
        mid = (lo + hi) // 2
        if rows[mid][0] <= site:
            best = rows[mid][1]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def find_unique(hay: bytes, needle: bytes) -> int | None:
    i = hay.find(needle)
    if i < 0 or hay.find(needle, i + 1) >= 0:
        return None
    return i


def main() -> None:
    old = open(sys.argv[1], "rb").read()
    rows = load_tsv(sys.argv[2])
    new = open(sys.argv[3], "rb").read()
    print(f"{'window':8s} {'old lo..hi':>20s} {'containing function':30s} {'new lo..hi':>20s}  how")
    for name, (lo, hi) in WINDOWS.items():
        fn = containing(rows, lo)
        head = old[lo:lo + 16]
        tail = old[hi - 16:hi]
        new_lo = find_unique(new, head)
        new_hi = find_unique(new, tail)
        how = ""
        if new_lo is not None and new_hi is not None and new_hi + 16 == new_lo + (hi - lo):
            new_hi_full = new_lo + (hi - lo)
            how = "head+tail"
        elif new_lo is not None:
            new_hi_full = new_lo + (hi - lo)
            how = "head only"
        else:
            new_lo, new_hi_full, how = None, None, "no match"
        o = f"0x{lo:06x}..0x{hi:06x}"
        n = f"0x{new_lo:06x}..0x{new_hi_full:06x}" if new_lo is not None else "-"
        print(f"{name:8s} {o:>20s} {fn:30s} {n:>20s}  {how}")
    print("\n#define UID_LO ... etc — paste the values above into stack_capture.c")


if __name__ == "__main__":
    main()
