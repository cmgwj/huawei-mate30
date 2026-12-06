#!/usr/bin/env python3
"""derive_target.py — one-shot re-derivation of every TAS305 offset for a new build.

Inputs : old raw Image, old kallsyms.tsv (text-relative offsets), new raw Image.
Outputs: a target.h fragment with the new offsets, plus a diagnostics table.

Method
  1. multi-window byte voting  -> new address of every function we care about
  2. CFI jump-stub search      -> the `b <func>` stub that CFI calls through
  3. adrp/add + literal decode -> data symbols referenced by matched functions
Nothing is guessed silently: every value carries the evidence that produced it.

usage: python derive_target.py <old.img> <old.tsv> <new.img> [--emit]
"""
from __future__ import annotations

import struct
import sys
from dataclasses import dataclass

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

WIN = 6
WLEN = 16
MIN_VOTES = 2


@dataclass
class Sym:
    name: str
    old: int
    new: int | None
    votes: int
    notes: str = ""


def load_tsv(path: str) -> dict[str, int]:
    t: dict[str, int] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 6:
                try:
                    t.setdefault(p[5], int(p[2], 16))
                except ValueError:
                    pass
    return t


def find_unique(hay: bytes, needle: bytes) -> int | None:
    i = hay.find(needle)
    if i < 0 or hay.find(needle, i + 1) >= 0:
        return None
    return i


def vote(old: bytes, new: bytes, off: int) -> tuple[int | None, int]:
    votes: dict[int, int] = {}
    for k in range(WIN):
        w = old[off + k * 8: off + k * 8 + WLEN]
        if len(w) < WLEN or w.count(0) > WLEN - 4:
            continue
        hit = find_unique(new, w)
        if hit is None:
            continue
        d = hit - (off + k * 8)
        votes[d] = votes.get(d, 0) + 1
    if not votes:
        return None, 0
    d, c = max(votes.items(), key=lambda kv: kv[1])
    return off + d, c


def bl_targets(img: bytes, target: int) -> list[int]:
    """positions of `b <target>` instructions (imm26, ARM64 unconditional branch)"""
    hits = []
    for pos in range(0, len(img) - 4, 4):
        w = struct.unpack_from("<I", img, pos)[0]
        if (w & 0xFC000000) != 0x14000000:
            continue
        imm = w & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        if pos + imm * 4 == target:
            hits.append(pos)
    return hits


def jump_stubs(img: bytes, target: int, near: list[int]) -> list[int]:
    """fast path: scan the hint windows first, else full scan"""
    out = []
    for lo, hi in [(max(0, n - 0x4000), min(len(img), n + 0x4000)) for n in near]:
        for pos in range(lo, hi - 4, 4):
            w = struct.unpack_from("<I", img, pos)[0]
            if (w & 0xFC000000) != 0x14000000:
                continue
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            if pos + imm * 4 == target:
                out.append(pos)
    return sorted(set(out)) or bl_targets(img, target)


def main() -> None:
    if len(sys.argv) < 4:
        print(__doc__)
        raise SystemExit(2)
    old = open(sys.argv[1], "rb").read()
    tsv = load_tsv(sys.argv[2])
    new = open(sys.argv[3], "rb").read()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True

    funcs = [
        # ashmem family (bodies)
        "ashmem_ioctl", "compat_ashmem_ioctl", "ashmem_mmap", "ashmem_open",
        "ashmem_release", "ashmem_show_fdinfo", "ashmem_set_prot_mask",
        # configfs / generic helpers used by the fake fops
        "configfs_read_file", "configfs_write_bin_file", "noop_llseek",
        "ashmem_llseek", "ashmem_read_iter", "generic_file_splice_read",
        # selinux helpers
        "sel_write_context", "selinux_getprocattr", "security_compute_av",
        "avc_compute_av", "avc_has_perm_noaudit", "avc_denied",
        "slow_avc_audit", "avc_update_node", "selinux_sb_eat_lsm_opts",
        "selinux_complete_init",
        # misc used by the chain's own bookkeeping
        "rb_erase", "rb_insert_color", "task_pid_nr_ns", "prepare_creds",
        "commit_creds", "cred_alloc_blank", "get_task_cred",
        "misc_open", "seq_read", "simple_read_from_buffer", "memcpy", "strncpy",
        "kmem_cache_free", "kfree", "printk",
    ]
    syms: list[Sym] = []
    for name in funcs:
        off = tsv.get(name)
        if off is None:
            syms.append(Sym(name, -1, None, 0, "no_symbol"))
            continue
        new_off, votes = vote(old, new, off)
        syms.append(Sym(name, off, new_off, votes,
                        "ok" if votes >= MIN_VOTES else ("weak" if votes else "NO_MATCH")))

    print(f"{'symbol':28s} {'old':>10s} {'new':>10s} {'delta':>10s}  votes note")
    for s in syms:
        o = f"0x{s.old:x}" if s.old >= 0 else "-"
        n = f"0x{s.new:x}" if s.new else "-"
        d = f"{s.new - s.old:+#x}" if (s.new and s.old >= 0) else "-"
        print(f"{s.name:28s} {o:>10s} {n:>10s} {d:>10s}  {s.votes:5d} {s.notes}")

    good = {s.name: s.new for s in syms if s.new and s.votes >= MIN_VOTES}
    print(f"\naccepted: {len(good)}/{len(syms)}")

    # ---- CFI jump stubs -----------------------------------------------------
    print("\n== CFI jump stubs (search `b <func>` near the old stub cluster 0x2412xxx-0x2429xxx) ==")
    cfi_targets = {
        "OFF_CONFIGFS_READ_FILE_CFI": "configfs_read_file",
        "OFF_CONFIGFS_WRITE_BIN_CFI": "configfs_write_bin_file",
        "OFF_NOOP_LLSEEK_CFI": "noop_llseek",
        "OFF_ASHMEM_LLSEEK_CFI": "ashmem_llseek",
        "OFF_ASHMEM_READ_ITER_CFI": "ashmem_read_iter",
        "OFF_ASHMEM_IOCTL_CFI": "ashmem_ioctl",
        "OFF_COMPAT_ASHMEM_IOCTL_CFI": "compat_ashmem_ioctl",
        "OFF_ASHMEM_MMAP_CFI": "ashmem_mmap",
        "OFF_ASHMEM_OPEN_CFI": "ashmem_open",
        "OFF_ASHMEM_RELEASE_CFI": "ashmem_release",
        "OFF_ASHMEM_SHOW_FDINFO_CFI": "ashmem_show_fdinfo",
    }
    old_cfi_lo, old_cfi_hi = 0x2400000, 0x2500000
    cluster_hint = []
    for key, fname in cfi_targets.items():
        if fname in good and tsv.get(fname) is not None:
            pass
    stubs = {}
    for key, fname in cfi_targets.items():
        tgt = good.get(fname)
        if not tgt:
            print(f"  {key:32s} SKIP (function not matched)")
            continue
        cands = jump_stubs(new, tgt, cluster_hint)
        cands_cfi = [c for c in cands if 0x2300000 <= c <= 0x2600000]
        pick = cands_cfi if cands_cfi else cands
        if pick:
            stubs[key] = pick[0]
            cluster_hint.append(pick[0])
            extra = f" (+{len(pick) - 1} more)" if len(pick) > 1 else ""
            print(f"  {key:32s} 0x{pick[0]:08x}{extra}  -> {fname}@0x{tgt:x}")
        else:
            print(f"  {key:32s} NOT FOUND for {fname}@0x{tgt:x}")

    # ---- data symbols via adrp/add in matched functions ----------------------
    print("\n== data symbols via adrp/add decoding ==")
    data_probes = {
        "memstart_addr": ["memstart_addr", "kimage_voffset"],
    }
    del data_probes

    def literals(func_off: int, n_ins: int = 400) -> dict[int, list[int]]:
        """map target-address -> list of instruction addresses that materialise it"""
        found: dict[int, list[int]] = {}
        regs: dict[str, int] = {}
        code = new[func_off:func_off + n_ins * 4]
        for ins in md.disasm(code, func_off):
            if ins.mnemonic == "adrp" and ins.operands:
                try:
                    reg = ins.reg_name(ins.operands[0].reg)
                    found.setdefault(0, [])
                    regs[reg] = ins.operands[1].imm
                except Exception:
                    pass
            elif ins.mnemonic in ("add", "ldr", "str") and len(ins.operands) >= 2:
                try:
                    reg_dst = ins.reg_name(ins.operands[0].reg)
                    mem = ins.operands[1].mem
                    base = ins.reg_name(mem.base)
                    if base in regs:
                        addr = regs[base] + mem.disp
                        found.setdefault(addr, []).append(ins.address)
                except Exception:
                    pass
        return found

    # ashmem_misc: the miscdevice struct referenced by ashmem_open / ashmem_fops
    for probe_name in ("ashmem_open", "ashmem_release"):
        tgt = good.get(probe_name)
        if not tgt:
            continue
        lits = literals(tgt, 120)
        print(f"  literals in {probe_name}@0x{tgt:x}:")
        for addr, sites in sorted(lits.items()):
            if addr == 0 or addr < 0x1000:
                continue
            if any(k in addr.to_bytes(8, "little") for k in ()):
                pass
            print(f"    0x{addr:08x}  used at {', '.join(f'0x{s:x}' for s in sites[:4])}")

    print("\n== summary ==")
    print(f"  functions accepted : {len(good)}")
    print(f"  cfi stubs found    : {len(stubs)}")
    if "--emit" in sys.argv:
        print("\n---- target.h fragment ----")
        print(f'#define TAS305_BUILD "104.2.0.120SP10C00"')
        for key, val in stubs.items():
            print(f"#define {key:32s} 0x{val:08x}ULL")
        for name, off in sorted(good.items()):
            if name == "ashmem_ioctl":
                print(f"#define OFF_ASHMEM_IOCTL                 0x{off:08x}ULL")


if __name__ == "__main__":
    main()
