#!/system/bin/sh
# collect_fingerprint.sh — dump build/kernel/SELinux fingerprint used for exploit porting.
# Run: adb shell sh /data/local/tmp/collect.sh  >  baseline.txt
# Safe: read-only, no kernel writes, no mounts.

echo "=== collected_at ==="
date
echo "=== device ==="
getprop ro.build.display.id
getprop ro.build.version.incremental
getprop ro.build.fingerprint
getprop ro.product.model
getprop ro.build.version.release
getprop ro.build.version.sdk
getprop ro.media.aosp.version
getprop ro.boot.flash.locked
echo "=== kernel ==="
uname -a
cat /proc/version
echo "=== boot ==="
cat /proc/sys/kernel/random/boot_id
echo "=== selinux ==="
cat /sys/fs/selinux/enforce
cat /sys/fs/selinux/mls 2>/dev/null
cat /sys/fs/selinux/avc/cache_threshold 2>/dev/null
echo "=== config ==="
zcat /proc/config.gz 2>/dev/null | grep -E 'CONFIG_(ASHMEM|MODULE_SIG_FORCE|MODULE_SIG_ALL|MODVERSIONS|CFI_CLANG|KPROBES|SECURITY_SELINUX_DEVELOP|RANDOMIZE_BASE|ARM64_VA_BITS|SLAB_FREELIST_HARDENED|HARDENED_USERCOPY)='
echo "=== perf ==="
cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null
echo "=== tracefs ==="
ls -l /sys/kernel/tracing/tracing_on 2>/dev/null
ls -l /sys/kernel/tracing/events/sched/sched_blocked_reason/format 2>/dev/null
echo "=== ashmem ==="
ls -l /dev/ashmem 2>/dev/null
echo "=== kallsyms ==="
head -c 32 /proc/kallsyms 2>/dev/null | od -An -tx1
echo "=== cpuinfo ==="
grep -c processor /proc/cpuinfo 2>/dev/null
echo "=== loadavg ==="
cat /proc/loadavg
echo "=== end ==="
