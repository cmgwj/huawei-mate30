#!/usr/bin/env python3
"""
trace_probe.py — 从设备 tracefs 采集 sched_blocked_reason 记录，提取
(funname, offset, size, caller=绝对地址)，用于**在不运行 exploit 的前提下**
校验某份 target 符号表的 .text 偏移是否与真机内核一致。

原理
----
`/sys/kernel/tracing/per_cpu/cpuN/trace_pipe_raw` 里的记录结构（format 文件给出）：

    offset 0   : u16 common_type    (= 事件 ID)
    offset 8   : s32 pid
    offset 16  : void *caller        <- 绝对地址（含 KASLR）
    offset 24  : bool io_wait
    offset 32  : u64 delay
    offset 40  : unsigned long offset   <- 相对 funname 的偏移
    offset 48  : unsigned long size     <- funname 符号大小
    offset 56  : char funname[20]
    offset 76  : char modname[12]

因此单条记录就给出：caller = KASLR_base + sym_addr(funname) + offset。
对同一符号的多条记录，`caller - offset` 必须恒等于 `base + sym_addr`。
把候选符号表（name->link_off）代入：

    base_candidate = caller - (link_off + offset)

正确的符号表会让**所有**记录的 base_candidate 落到同一个 512K 对齐值上；
错误的符号表则散开（或不对齐）。这样就能在提权之前判定偏移表是否可用。

用法
----
  # 1) 采集（默认 1.0s，写 work/trace_capture.json）
  python3 tools/trace_probe.py capture

  # 2) 用真实内核源码里的符号表校验（JSON: {"worker_thread": 0x1028e0, ...}）
  python3 tools/trace_probe.py validate work/trace_capture.json --symbols syms.json

  # 3) 用 target 自带 slide 表校验（默认读 LIO-AL00 的 slide.c）
  python3 tools/trace_probe.py validate work/trace_capture.json
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time

ADB = os.environ.get("REPRO_ADB", "adb")
TRACE = "/sys/kernel/tracing"
EVENT = "/sys/kernel/tracing/events/sched/sched_blocked_reason/enable"
EVENT_ID_PATH = "/sys/kernel/tracing/events/sched/sched_blocked_reason/id"

KASLR_ALIGN = 0x80000  # 512 KiB：本平台实测 slide 粒度（LIO-AL00 slide=0x2596c80000）


# --------------------------------------------------------------------------- #
# adb helpers
# --------------------------------------------------------------------------- #
def sh(cmd, check=True, binary=False):
    """Run one remote shell command. Returns bytes (binary) or str."""
    proc = subprocess.run([ADB, "shell", cmd], capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            "adb shell %r failed rc=%d: %s"
            % (cmd, proc.returncode, proc.stderr.decode("utf-8", "replace")[:400])
        )
    if binary:
        return proc.stdout
    return proc.stdout.decode("utf-8", "replace")


def shq(path, value):
    """echo <value> > <path>; returns True on rc==0."""
    return sh("echo %s > %s; echo rc=$?" % (value, path), check=False).strip().endswith(
        "rc=0"
    )


def read_remote(path):
    return sh("cat %s 2>&1" % path, check=False).strip()


# --------------------------------------------------------------------------- #
# raw page parsing
# --------------------------------------------------------------------------- #
RB_TYPE_PADDING = 30
RB_TYPE_TIME_EXTEND = 31


def parse_ring_pages(blob, event_id):
    """Walk a raw ring-buffer dump and yield event records.

    Layout (5.10 arm64): struct buffer_data_page { u64 time_stamp; long commit;
    u8 data[]; } => data starts at 16.  `commit` (low 12 bits) is the number of
    bytes written in this page.
    """
    out = []
    base = 0
    n = len(blob)
    while base + 16 <= n:
        commit = struct.unpack_from("<Q", blob, base + 8)[0]
        data_len = commit & 0xFFF
        end = base + 16 + data_len
        if end > n:
            end = n
        pos = base + 16
        while pos + 4 <= end:
            hdr = struct.unpack_from("<I", blob, pos)[0]
            type_len = hdr & 0x1F
            if type_len == RB_TYPE_PADDING:
                pos += 8
                continue
            if type_len == RB_TYPE_TIME_EXTEND:
                pos += 12
                continue
            if type_len == 0:
                # padding-to-end of page
                break
            rec_len = type_len * 4
            rec = pos + 4
            if rec + rec_len > end:
                break
            eid = struct.unpack_from("<H", blob, rec)[0]
            if eid == event_id:
                out.append(parse_blocked(blob, rec, rec_len))
            pos = rec + rec_len
        # next page: data pages are PAGE_SIZE aligned in the pipe dump
        nxt = (base + 4096) & ~0xFFF
        if nxt <= base:
            break
        base = nxt
    return out


def parse_blocked(blob, rec, rec_len):
    def u(fmt, off, default=0):
        if off + struct.calcsize(fmt) > rec + rec_len:
            return default
        return struct.unpack_from(fmt, blob, rec + off)[0]

    pid = u("<i", 8)
    caller = u("<Q", 16)
    off = u("<Q", 40)
    size = u("<Q", 48)
    name = blob[rec + 56 : rec + 76].split(b"\x00", 1)[0].decode("ascii", "replace")
    mod = blob[rec + 76 : rec + 88].split(b"\x00", 1)[0].decode("ascii", "replace")
    return {
        "pid": pid,
        "caller": caller,
        "off": off,
        "size": size,
        "name": name,
        "mod": mod,
    }


# --------------------------------------------------------------------------- #
# capture
# --------------------------------------------------------------------------- #
def capture(duration, out_path, keep_buffer=False):
    if sh("id").find("uid=2000") < 0:
        print("[!] 警告：当前不是 shell uid", file=sys.stderr)

    event_id = int(read_remote(EVENT_ID_PATH) or "0")
    if event_id == 0:
        raise RuntimeError("读不到 event id: " + EVENT_ID_PATH)

    buf_kb = read_remote(TRACE + "/buffer_size_kb") or "1410"
    buf_kb = int(re.sub(r"\D", "", buf_kb) or 1410)

    print("[*] event_id=%d, buffer %d -> 8192 KiB" % (event_id, buf_kb))
    shq(TRACE + "/tracing_on", 0)
    shq(EVENT, 1)
    shq(TRACE + "/buffer_size_kb", 8192)
    shq(TRACE + "/trace", "")  # clear
    shq(TRACE + "/tracing_on", 1)

    # 制造阻塞：sleep 会走 hrtimer_nanosleep；同时让系统自身 kworker/rcu 产生样本
    print("[*] 采样 %.1fs ..." % duration)
    sh("sleep %s" % duration, check=False)
    time.sleep(0.2)

    shq(TRACE + "/tracing_on", 0)
    shq(EVENT, 0)

    ncpu = int(sh("cat /proc/cpuinfo | grep -c ^processor").strip() or "1")
    records = []
    for cpu in range(ncpu):
        path = "%s/per_cpu/cpu%d/trace_pipe_raw" % (TRACE, cpu)
        blob = sh("timeout 2 cat %s" % path, check=False, binary=True)
        recs = parse_ring_pages(blob, event_id)
        records.extend(recs)
        print("[*] cpu%d: %d bytes, %d records" % (cpu, len(blob), len(recs)))

    if not keep_buffer:
        shq(TRACE + "/buffer_size_kb", buf_kb)

    # 聚合
    agg = {}
    for r in records:
        key = (r["name"], r["off"], r["size"], r["mod"])
        a = agg.get(key)
        if a is None:
            a = {"name": r["name"], "off": r["off"], "size": r["size"], "mod": r["mod"],
                 "callers": {}, "count": 0}
            agg[key] = a
        a["count"] += 1
        a["callers"][hex(r["caller"])] = a["callers"].get(hex(r["caller"]), 0) + 1

    data = {
        "event_id": event_id,
        "ncpu": ncpu,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "sites": sorted(agg.values(), key=lambda x: -x["count"]),
        "total_records": len(records),
    }
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print("[+] %d 条记录 -> %s" % (len(records), out_path))

    # 人读摘要：caller - off 常量（= base + sym_addr）
    print("\n  %-28s %-8s %-6s %s" % ("symbol", "off", "size", "distinct caller-off values"))
    for s in data["sites"][:20]:
        vals = {}
        for c, cnt in s["callers"].items():
            delta = int(c, 16) - s["off"]
            vals[hex(delta)] = vals.get(hex(delta), 0) + cnt
        top = sorted(vals.items(), key=lambda kv: -kv[1])[:3]
        print("  %-28s 0x%-6x 0x%-4x %s" % (s["name"], s["off"], s["size"],
              ", ".join("%s x%d" % (k, v) for k, v in top)))
    return 0


# --------------------------------------------------------------------------- #
# validate
# --------------------------------------------------------------------------- #
DEFAULT_SYMS_FROM = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "lion-port", "src", "targets", "LIO-AN00", "slide.c",
)


def load_syms_json(path):
    with open(path) as f:
        raw = json.load(f)
    return {k: int(v, 0) if isinstance(v, str) else v for k, v in raw.items()}


def load_syms_from_slide_c(path):
    """从 slide.c 的 {name, 0x..., size} 表里抓 link_off。"""
    syms = {}
    txt = open(path, encoding="utf-8", errors="replace").read()
    for m in re.finditer(r'\{\s*"([A-Za-z0-9_]+)"\s*,\s*(0x[0-9a-fA-F]+)ULL', txt):
        syms[m.group(1)] = int(m.group(2), 16)
    return syms


def validate(capture_path, syms, verbose=False):
    with open(capture_path) as f:
        data = json.load(f)
    print("[*] %d 条记录, %d 个站点, 候选符号表 %d 项"
          % (data["total_records"], len(data["sites"]), len(syms)))

    votes = {}
    detail = {}
    unknown = 0
    for s in data["sites"]:
        link = syms.get(s["name"])
        if link is None:
            unknown += 1
            continue
        for c, cnt in s["callers"].items():
            caller = int(c, 16)
            base = caller - (link + s["off"])
            if base & (KASLR_ALIGN - 1):
                continue  # 该组合不对齐，直接丢弃
            votes[base] = votes.get(base, 0) + cnt
            detail.setdefault(base, set()).add(s["name"])

    if not votes:
        print("\n[FAIL] 没有任一对 (symbol, caller) 能得到 512K 对齐的 base。")
        print("       => 该符号表与真机内核 .text 布局不一致（换 build 了）。")
        # 诊断：展示每个站点最小偏移量，方便算系统性漂移
        print("\n  诊断（caller - off）:")
        for s in data["sites"][:12]:
            deltas = sorted({int(c, 16) - s["off"] for c in s["callers"]})
            print("    %-24s off=0x%-5x min_delta=%s%s"
                  % (s["name"], s["off"], hex(deltas[0]),
                     " (x%d)" % len(deltas) if len(deltas) > 1 else ""))
        return 1

    best, n = max(votes.items(), key=lambda kv: kv[1])
    print("\n[+] best base = %s  (votes=%d, symbols=%s)"
          % (hex(best), n, ", ".join(sorted(detail[best]))))
    print("    base 512K 对齐: %s" % ("YES" if best % KASLR_ALIGN == 0 else "NO"))
    print("    slide        = %s" % hex(best - 0xFFFFFFC010000000))
    others = sorted(votes.items(), key=lambda kv: -kv[1])[:5]
    if len(others) > 1:
        print("    其它候选   : %s" % ", ".join("%s x%d" % (hex(k), v) for k, v in others[1:]))
    print("\n[OK] 符号表与该内核一致。KASLR base 可用于 SLIDE_BASE=%s" % hex(best))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("capture")
    c.add_argument("duration", nargs="?", type=float, default=1.0)
    c.add_argument("-o", "--out", default="work/trace_capture.json")
    c.add_argument("--keep-buffer", action="store_true")

    v = sub.add_parser("validate")
    v.add_argument("capture")
    v.add_argument("--symbols", help="JSON {name: link_off}")
    v.add_argument("--slide-c", default=DEFAULT_SYMS_FROM, help="从 slide.c 抓符号")
    v.add_argument("-v", "--verbose", action="store_true")

    a = ap.parse_args()
    if a.cmd == "capture":
        return capture(a.duration, a.out, a.keep_buffer)
    syms = load_syms_json(a.symbols) if a.symbols else load_syms_from_slide_c(a.slide_c)
    return validate(a.capture, syms, a.verbose)


if __name__ == "__main__":
    sys.exit(main())
