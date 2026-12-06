#!/usr/bin/env python3
"""match_symbols2.py — migrate text-relative offsets between kernel Images by
multi-window voting.

For each symbol we take several 16-byte windows spread over the head of the old
function and locate each window in the new image.  A window only counts if it is
unique in the new image; the symbol is accepted when at least two windows agree
on the same delta.  Functions that changed structurally (e.g. a patched CVE
path) end up with no agreement and are reported as candidates for disassembly.

usage: python match_symbols2.py <old.img> <new.img> <kallsyms.tsv> [nwin] [wlen]
"""
from __future__ import annotations

import sys

WINDOWS = 6
WLEN = 16
SPAN = 0x60
MIN_VOTES = 2


def load_tsv(path: str) -> dict[str, int]:
    table: dict[str, int] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 6:
                continue
            try:
                off = int(parts[2], 16)
            except ValueError:
                continue
            table.setdefault(parts[5], off)
    return table


def find_unique(hay: bytes, needle: bytes) -> int | None:
    i = hay.find(needle)
    if i < 0:
        return None
    if hay.find(needle, i + 1) >= 0:
        return None
    return i


def main() -> None:
    if len(sys.argv) < 4:
        print(__doc__)
        raise SystemExit(2)
    old_path, new_path, tsv_path = sys.argv[1:4]
    nwin = int(sys.argv[4]) if len(sys.argv) > 4 else WINDOWS
    wlen = int(sys.argv[5]) if len(sys.argv) > 5 else WLEN
    old = open(old_path, "rb").read()
    new = open(new_path, "rb").read()
    table = load_tsv(tsv_path)
    syms = [
        "ashmem_ioctl", "ashmem_mmap", "ashmem_open", "ashmem_release",
        "ashmem_show_fdinfo", "ashmem_set_prot_mask",
        "configfs_read_file", "configfs_write_bin_file",
        "generic_file_splice_read", "noop_llseek",
        "security_compute_av", "avc_has_perm_noaudit", "avc_update_node",
        "avc_alloc_node", "avc_compute_av", "slow_avc_audit", "avc_denied",
        "context_struct_compute_av", "selinux_complete_init",
        "selinux_sb_eat_lsm_opts", "superblock_has_perm", "inode_has_perm",
        "worker_thread", "rcu_gp_kthread", "do_exit", "init_task",
        "security_task_fix_setuid", "set_security_override_from_ctx",
        "strncpy", "memcpy", "printk", "kfree", "kmem_cache_free",
        "seq_read", "simple_read_from_buffer", "unix_bind", "unix_stream_connect",
    ]
    print(f"old={len(old)} B   new={len(new)} B   symbols={len(table)}   windows={nwin}x{wlen}")
    print(f"{'symbol':32s} {'old':>10s} {'new':>10s} {'delta':>10s}  votes  verdict")
    accepted = []
    for name in syms:
        off = table.get(name)
        if off is None:
            print(f"{name:32s} {'-':>10s} {'-':>10s} {'-':>10s}      -  no_symbol")
            continue
        votes: dict[int, int] = {}
        for k in range(nwin):
            w = old[off + k * 8: off + k * 8 + wlen]
            if len(w) < wlen or w.count(0) > wlen - 4:
                continue
            hit = find_unique(new, w)
            if hit is None:
                continue
            delta = hit - (off + k * 8)
            votes[delta] = votes.get(delta, 0) + 1
        if not votes:
            print(f"{name:32s} 0x{off:x} {'-':>10s} {'-':>10s}      0  NO_MATCH")
            continue
        delta, count = max(votes.items(), key=lambda kv: kv[1])
        status = "ok" if count >= MIN_VOTES else "weak(1)"
        new_off = off + delta
        print(f"{name:32s} 0x{off:x} 0x{new_off:x} {delta:+#x}      {count}  {status}")
        if count >= MIN_VOTES:
            accepted.append((name, off, new_off, delta))
    print(f"\naccepted: {len(accepted)}")
    if len(accepted) >= 2:
        uniq = sorted({d for _, _, _, d in accepted})
        print(f"distinct deltas: {[hex(d) for d in uniq]}")
        print("=> UNIFORM" if len(uniq) == 1 else "=> NON-UNIFORM (per-symbol migration)")


if __name__ == "__main__":
    main()
