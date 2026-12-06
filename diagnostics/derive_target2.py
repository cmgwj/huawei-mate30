#!/usr/bin/env python3
"""derive_target2.py — second half of the port: ashmem family, fops/misc data,
and the interior bind offsets, all derived from pointer/signature evidence.

Key fact used: in a CFI kernel `struct file_operations` slots point at the *CFI
jump stubs*, not at the function bodies.  So once the stubs are known they act as
a fingerprint: the 8-byte-quad run that contains them IS `ashmem_fops`, and the
quad that points at `ashmem_fops` is `ashmem_misc.fops` (miscdevice+0x10).

usage: python derive_target2.py <new.img> <cfi_open> <cfi_ioctl> <cfi_mmap>
"""
from __future__ import annotations

import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


def qwords(img: bytes) -> list[int]:
    n = len(img) // 8
    return list(struct.unpack_from(f"<{n}Q", img, 0))


def find_qword(img: bytes, value: int, limit: int = 8) -> list[int]:
    needle = struct.pack("<Q", value)
    out, i = [], 0
    while True:
        i = img.find(needle, i)
        if i < 0 or len(out) >= limit:
            return out
        if i % 8 == 0:
            out.append(i)
        i += 1


def dump_quads(img: bytes, off: int, count: int = 12) -> None:
    for k in range(count):
        q = struct.unpack_from("<Q", img, off + k * 8)[0]
        print(f"    +0x{k*8:02x}  0x{q:016x}")


def main() -> None:
    if len(sys.argv) < 5:
        print(__doc__)
        raise SystemExit(2)
    img = open(sys.argv[1], "rb").read()
    cfi = {"open": int(sys.argv[2], 0), "ioctl": int(sys.argv[3], 0), "mmap": int(sys.argv[4], 0)}
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    print("== ashmem_fops: quads containing the CFI stubs ==")
    votes: dict[int, int] = {}
    for name, addr in cfi.items():
        hits = find_qword(img, addr)
        print(f"  cfi_{name}=0x{addr:x} referenced at: {[hex(h) for h in hits]}")
        for h in hits:
            votes[h] = votes.get(h, 0) + 1
    if not votes:
        raise SystemExit("no stub references found -- check the stub addresses")
    # the fops struct is the *base* of a run of quads that includes the stub slots
    anchors = sorted(votes)
    print(f"  anchor slots: {[hex(a) for a in anchors]}")
    base = min(anchors) & ~0x7F
    print(f"  candidate fops base 0x{base:x}:")
    dump_quads(img, base, 14)

    print("\n== ashmem_misc: quad pointing at the fops base ==")
    for b in range(base, base + 0x80, 8):
        hits = find_qword(img, b, 4)
        if hits:
            print(f"  value 0x{b:x} (fops base+0x{b-base:x}) appears at {[hex(h) for h in hits]}")
            for h in hits:
                off_in_struct = 0x10
                if h >= off_in_struct:
                    print(f"    -> ashmem_misc would be 0x{h - off_in_struct:x} (miscdevice+0x10 slot)")
                    dump_quads(img, h - 0x10, 6)

    print("\n== bind gadget inside ashmem_ioctl (CFI stub -> body) ==")
    # the stub is `b <body>`; walk the body and print the first 60 instructions
    ioctl_body = None
    stub = cfi["ioctl"]
    for pos in range(stub, stub + 16, 4):
        w = struct.unpack_from("<I", img, pos)[0]
        if (w & 0xFC000000) == 0x14000000:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            ioctl_body = pos + imm * 4
            print(f"  stub 0x{stub:x}: b 0x{ioctl_body:x}")
            break

    print("\n== struct file layout probe (from ashmem_ioctl body) ==")
    if ioctl_body:
        for ins in md.disasm(img[ioctl_body:ioctl_body + 4 * 40], ioctl_body):
            if ins.mnemonic in ("ldr", "str", "ldur", "stur") and "x0" in ins.op_str:
                print(f"  0x{ins.address:x}  {ins.mnemonic} {ins.op_str}")


if __name__ == "__main__":
    main()
