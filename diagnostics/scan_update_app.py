#!/usr/bin/env python3
"""scan_update_app.py — locate the Huawei UPDATE.APP file table and extract BOOT.

UPDATE.APP is a container of {name[16], offset, size, ...} entries.  Rather than
assume a fixed header layout (it differs between "legacy" and "signed" packages)
this scanner looks for the table itself: a run of zero-padded ASCII partition
names inside a 0x60-byte stride, then validates the (offset,size) pairs against
the container size.

usage:
  python scan_update_app.py scan   <update_full_base.zip> [--mb 96]
  python scan_update_app.py extract <update_full_base.zip> <NAME> <out.bin>
"""
from __future__ import annotations

import re
import struct
import sys
import zipfile

ENTRY = 0x60
NAME_LEN = 16
KNOWN = (b"VERSION", b"PTABLE", b"BOOT", b"KERNEL", b"RAMDISK", b"SYSTEM",
         b"USERDATA", b"CUST", b"VENDOR", b"MODEM", b"XLOADER", b"FW_LPM3",
         b"FASTBOOT", b"RECOVERY", b"DTS", b"ENG_SYSTEM", b"ELABEL")


def stream(zip_path: str, limit: int | None = None):
    z = zipfile.ZipFile(zip_path)
    entry = z.getinfo("UPDATE.APP")
    f = z.open(entry)
    total = 0
    while True:
        want = 1 << 20
        if limit is not None:
            want = min(want, limit - total)
            if want <= 0:
                break
        chunk = f.read(want)
        if not chunk:
            break
        total += len(chunk)
        yield total - len(chunk), chunk
    f.close()
    z.close()


def find_names(zip_path: str, limit_mb: int):
    """Return list of (abs_offset, name) for ASCII partition names."""
    pat = re.compile(rb"[A-Z][A-Z0-9_]{2,15}\x00{1,13}")
    hits = []
    tail = b""
    base = 0
    for off, chunk in stream(zip_path, limit_mb << 20):
        buf = tail + chunk
        start = len(tail)
        for m in pat.finditer(buf):
            name = m.group(0).rstrip(b"\x00")
            if name in KNOWN:
                abs_off = off + m.start() - start
                hits.append((abs_off, name.decode()))
        tail = buf[-32:]
        base = off + len(chunk)
        print(f"\rscanned {base >> 20} MB, hits={len(hits)}", end="", file=sys.stderr)
    print("", file=sys.stderr)
    return hits


def report(hits):
    print(f"total name hits: {len(hits)}")
    for off, name in hits[:40]:
        print(f"  0x{off:08x}  {name}")
    if not hits:
        return
    # cluster: names appearing within 0x1000 of each other form the table
    hits.sort()
    clusters = []
    cur = [hits[0]]
    for h in hits[1:]:
        if h[0] - cur[-1][0] <= 0x1000:
            cur.append(h)
        else:
            clusters.append(cur)
            cur = [h]
    clusters.append(cur)
    best = max(clusters, key=len)
    print(f"\nlargest cluster: {len(best)} names, starts at 0x{best[0][0]:08x}")


def extract(zip_path: str, want: str, out_path: str):
    hits = find_names(zip_path, 96)
    target = [h for h in hits if h[1] == want]
    if not target:
        raise SystemExit(f"{want} not found in first 96 MB")
    name_off = target[0][0]
    # the entry starts at name_off; offset/size follow somewhere in its 0x60 block.
    # read that block plus a bit of slack from the (already streamed) head.
    head = b""
    for off, chunk in stream(zip_path, name_off + ENTRY + 0x200):
        head += chunk
        if len(head) > name_off + ENTRY + 0x100:
            break
    block = head[name_off:name_off + ENTRY]
    print(f"entry block for {want} at 0x{name_off:x}:")
    print("  " + " ".join(f"{b:02x}" for b in block))
    # try every 4-byte aligned pair of u32 within the block as (offset,size)
    best = None
    total_size = zipfile.ZipFile(zip_path).getinfo("UPDATE.APP").file_size
    for i in range(NAME_LEN, ENTRY - 4, 4):
        off_v, size_v = struct.unpack_from("<II", block, i)
        if 0 < off_v < total_size and 0 < size_v <= total_size - off_v:
            if size_v > (4 << 20) and off_v > 0x1000:
                if best is None or size_v > best[2]:
                    best = (off_v, i, size_v)
    if not best:
        raise SystemExit("could not locate (offset,size) in the entry block")
    off_v, field_at, size_v = best
    print(f"  -> offset=0x{off_v:x} size={size_v} ({size_v >> 20} MB) field_at=0x{field_at:x}")
    print(f"extracting {want} -> {out_path}")
    with open(out_path, "wb") as fh:
        skip = off_v
        for _, chunk in stream(zip_path):
            if skip >= len(chunk):
                skip -= len(chunk)
                continue
            fh.write(chunk[skip:])
            skip = 0
            if fh.tell() >= size_v:
                break
    print(f"done: {out_path}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "scan":
        lim = 96
        if "--mb" in sys.argv:
            lim = int(sys.argv[sys.argv.index("--mb") + 1])
        report(find_names(sys.argv[2], lim))
    elif cmd == "extract":
        extract(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(__doc__)
        sys.exit(2)
