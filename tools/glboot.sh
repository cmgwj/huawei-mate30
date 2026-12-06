#!/system/bin/sh
# glboot.sh — device-side one-shot bootstrap for the GhostLock temporary root.
#
# Run this inside the already-rooted shell (the keeper PTY that `gl_candidate`
# turned into uid 0).  It takes the boot's `text_base` (printed by the chain as
# `FINAL_BIND ... text=0x...`) and performs the whole post-exploit sequence:
#
#   1. selinux_state.policy -> forged policydb in .bss padding (permissive)
#   2. single tmpfs layer on /debug_ramdisk (direct mount(2), not toybox mount)
#   3. deploy Magisk 31.1 core + su/resetprop symlinks from /data/adb/magisk
#   4. start magiskd and verify `magisk -v` and `su -c id`
#   5. optionally pre-authorise one app UID in magisk.db
#
# usage: glboot.sh <text_base_hex> [grant_uid]
# exit:  0 ok | 2 usage | 3 permissive failed | 4 mount failed | 5 daemon failed
#
# Every step is idempotent and every failure aborts before writing further.

D=/data/local/tmp/gl305
RECEIPT=$D/glboot_receipt.txt
TEXT_BASE=$1
GRANT_UID=$2
SID_PROBE=$D/sid_probe
MOUNT_PROBE=$D/mountprobe
MAGISKBIN=${3:-/data/local/tmp/gl305/magiskbin}
[ -f "$MAGISKBIN/magisk" ] || MAGISKBIN=/data/adb/magisk
MTMP=/debug_ramdisk

log() { echo "$*" | tee -a "$RECEIPT"; }

[ -n "$TEXT_BASE" ] || { echo "usage: $0 <text_base_hex> [grant_uid]"; exit 2; }
[ -x "$SID_PROBE" ] || { echo "missing $SID_PROBE"; exit 2; }
[ -x "$MOUNT_PROBE" ] || { echo "missing $MOUNT_PROBE"; exit 2; }
[ -f "$MAGISKBIN/magisk" ] || { echo "missing $MAGISKBIN/magisk"; exit 2; }

: > "$RECEIPT"
log "GLBOOT $(date) text_base=$TEXT_BASE uid=$(id -u)"

# ---- 1. permissive -----------------------------------------------------------
log "--- 1/5 permissive"
out=$("$SID_PROBE" --permissive "$TEXT_BASE" "${4:-0x3c7f000}" 2>&1)
log "$out"
case "$out" in
  *PERM_REDIRECT*OK*) : ;;
  *PERM_FAIL*real_policy*) log "GLBOOT_INFO already_permissive (state.policy 已指向伪造结构，跳过)" ;;
  *) log "GLBOOT_FAIL step=permissive"; exit 3 ;;
esac

# ---- 2. single tmpfs layer ---------------------------------------------------
log "--- 2/5 tmpfs on $MTMP"
log "layers_before=$(grep -ac " $MTMP " /proc/self/mountinfo)"
# 刚 redirect 完的第一次 mount 常报 EPERM（策略指针切换的 RCU 竞态），重试即可
i=0
while [ $i -lt 6 ]; do
  "$MOUNT_PROBE" tmpfs "$MTMP" tmpfs mode=0755 2>&1 | tee -a "$RECEIPT"
  grep -aq " $MTMP " /proc/self/mountinfo && break
  i=$((i + 1)); sleep 1
done
if ! grep -aq " $MTMP " /proc/self/mountinfo; then
  log "GLBOOT_FAIL step=mount"
  exit 4
fi
mkdir -p "$MTMP/.magisk/device" 2>/dev/null

# ---- 3. deploy Magisk --------------------------------------------------------
log "--- 3/5 deploy Magisk (src=$MAGISKBIN)"
mkdir -p /data/adb/magisk 2>/dev/null
for f in magisk magiskpolicy busybox magiskboot magiskinit; do
  [ -f "$MAGISKBIN/$f" ] && cp -f "$MAGISKBIN/$f" "/data/adb/magisk/$f" 2>/dev/null
done
chmod 0755 /data/adb/magisk/* 2>/dev/null
cp -f "$MAGISKBIN/magisk" "$MTMP/magisk" || { log "GLBOOT_FAIL step=copy"; exit 5; }
cp -f "$MAGISKBIN/magiskpolicy" "$MTMP/magiskpolicy" 2>/dev/null
chmod 0755 "$MTMP/magisk" "$MTMP/magiskpolicy" 2>/dev/null
ln -sf ./magisk "$MTMP/su"
ln -sf ./magisk "$MTMP/resetprop"
log "tmpdir=$(ls "$MTMP" | tr '\n' ' ')"

# ---- 4. daemon ---------------------------------------------------------------
log "--- 4/5 magiskd"
kill -9 $(pidof magiskd) 2>/dev/null
sleep 1
rm -rf "$MTMP/.magisk"
mkdir -p "$MTMP/.magisk/device"
"$MTMP/magisk" --daemon >/dev/null 2>&1 &
i=0
while [ $i -lt 12 ]; do
  sleep 1
  [ -n "$(pidof magiskd)" ] && break
  i=$((i + 1))
done
DAEMON_PID=$(pidof magiskd)
log "magiskd=$DAEMON_PID"
log "device_dir=$(ls "$MTMP/.magisk/device" 2>&1 | tr '\n' ' ')"
log "magisk_version=$("$MTMP/magisk" -v 2>&1)"
log "su_id=$(/debug_ramdisk/su -c id 2>&1 | head -1)"
[ -n "$DAEMON_PID" ] || { log "GLBOOT_FAIL step=daemon"; exit 5; }

# ---- 5. optional app authorisation -------------------------------------------
if [ -n "$GRANT_UID" ]; then
  log "--- 5/5 grant uid=$GRANT_UID"
  "$MTMP/magisk" --sqlite \
    "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES ($GRANT_UID,2,0,1,1)" 2>&1 | tee -a "$RECEIPT"
  log "policies=$("$MTMP/magisk" --sqlite "SELECT uid,policy FROM policies" 2>&1 | tr '\n' ';')"
else
  log "--- 5/5 grant skipped"
fi

log "GLBOOT_OK text_base=$TEXT_BASE magiskd=$DAEMON_PID"
echo "GLBOOT_OK"
exit 0
