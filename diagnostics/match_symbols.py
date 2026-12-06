#!/usr/bin/env python3
"""match_symbols.py — migrate text-relative symbol offsets between two kernel Images.

Both images are Huawei raw arm64 Images where file offset == text-relative offset
(the kallsyms table stores text-relative values, `_text` = 0).  For each requested
symbol we take a byte pattern from the OLD image and locate it in the NEW image;
identical code => identical bytes, so the match gives the new offset directly.

A symbol that does not match is either patched or reshuffled -- that is exactly
the signal we need for the CVE check, so it is reported, never silently dropped.

usage: python match_symbols.py <old.img> <new.img> <kallsyms.tsv> [pattern_len]
"""
from __future__ import annotations

import sys

SKIP_ZERO = 8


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
            name = parts[5]
            table.setdefault(name, off)
    return table


def pattern(old: bytes, off: int, length: int) -> bytes | None:
    chunk = old[off:off + length]
    if len(chunk) < length:
        return None
    if chunk.count(0) > length - SKIP_ZERO:
        return None
    return chunk


def main() -> None:
    if len(sys.argv) < 4:
        print(__doc__)
        raise SystemExit(2)
    old_path, new_path, tsv_path = sys.argv[1:4]
    plen = int(sys.argv[4]) if len(sys.argv) > 4 else 64
    old = open(old_path, "rb").read()
    new = open(new_path, "rb").read()
    table = load_tsv(tsv_path)
    print(f"old={old_path} ({len(old)} B)")
    print(f"new={new_path} ({len(new)} B)")
    print(f"symbols in table: {len(table)}, pattern len: {plen}")
    want = [
        # chain-critical code
        "ashmem_ioctl", "ashmem_compat_ioctl", "ashmem_mmap", "ashmem_open",
        "ashmem_release", "ashmem_show_fdinfo",
        "configfs_read_file", "configfs_write_bin_file",
        "generic_file_splice_read", "noop_llseek",
        # selinux / avc
        "security_compute_av", "avc_has_perm_noaudit", "avc_update_node",
        "selinux_complete_init", "slow_avc_audit", "avc_denied",
        "sidtab_search", "context_struct_compute_av",
        # scheduler / task plumbing used by the chain
        "worker_thread", "rcu_gp_kthread", "init_task", "do_exit",
        "set_security_override_from_ctx", "security_task_fix_setuid",
        # controls: expected to be byte-identical
        "strncpy", "memcpy", "printk", "kfree", "kmalloc_trace",
    ]
    rows = []
    for name in want:
        off = table.get(name)
        if off is None:
            rows.append((name, None, None, None, "no_symbol"))
            continue
        pat = pattern(old, off, plen)
        if pat is None:
            rows.append((name, off, None, None, "no_pattern"))
            continue
        hits = []
        start = 0
        while True:
            i = new.find(pat, start)
            if i < 0:
                break
            hits.append(i)
            start = i + 1
        if not hits:
            rows.append((name, off, None, None, "NO_MATCH"))
        elif len(hits) > 1:
            rows.append((name, off, hits[0], hits[0] - off, f"ambiguous x{len(hits)}"))
        else:
            rows.append((name, off, hits[0], hits[0] - off, "ok"))
    print(f"{'symbol':30s} {'old':>10s} {'new':>10s} {'delta':>10s}  status")
    deltas = []
    for name, old_off, new_off, delta, status in rows:
        o = f"0x{old_off:x}" if old_off is not None else "-"
        n = f"0x{new_off:x}" if new_off is not None else "-"
        d = f"{delta:+#x}" if isinstance(delta, int) else "-"
        if status in ("ok", "ambiguous x2", "ambiguous x3") and isinstance(delta, int):
            deltas.append(delta)
        print(f"{name:30s} {o:>10s} {n:>10s} {d:>10s}  {status}")
    if deltas:
        uniq = sorted(set(deltas))
        print(f"\ndistinct deltas among matches: {[hex(d) for d in uniq]}")
        if len(uniq) == 1:
            print("=> UNIFORM shift: every matched symbol moved by the same delta")
        else:
            print("=> NON-uniform: build differs structurally; per-symbol migration required")


if __name__ == "__main__":
    main()
