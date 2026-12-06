#!/system/bin/sh
# glroot.sh — post-root, on-device maintenance for the GhostLock temporary root.
# Runs through Magisk's su, so it needs no PC once a bootstrap has happened in
# the current boot.
#
# usage: glroot.sh <command> [args]
#   status                     show root / Magisk / policy state
#   grant <uid>                authorise an app UID (ALLOW, forever)
#   revoke <uid>               revoke an app UID (DENY)
#   restart-daemon             kill + restart magiskd from the current tmpfs
#   rollback                   stop magiskd, restore the real selinux policy
#   textbase                   print the boot's text_base as seen in the receipt
#
# exit: 0 ok | 2 usage | 3 device state mismatch

D=/data/local/tmp/gl305
RECEIPT=$D/glboot_receipt.txt
MTMP=/debug_ramdisk
M=$MTMP/magisk
S=$D/gl305_state.txt      # text_base / real_policy / fake_policy ledger

say() { echo "$*"; }

state_get() { [ -f "$S" ] && sed -n "s/^$1=//p" "$S" | head -1; }

case "$1" in
  status)
    say "boot=$(cat /proc/sys/kernel/random/boot_id)"
    say "uid=$(id -u) ctx=$(cat /proc/self/attr/current)"
    say "enforce=$(cat /sys/fs/selinux/enforce) mls=$(cat /sys/fs/selinux/mls)"
    say "magiskd=$(pidof magiskd)"
    say "mount=$(grep -ac ' ' )" 2>/dev/null
    say "layers=$(grep -ac " $MTMP " /proc/self/mountinfo)"
    [ -x "$M" ] && say "magisk=$($M -v 2>&1)"
    [ -x "$MTMP/su" ] && say "su_id=$($MTMP/su -c id 2>&1 | head -1)"
    [ -f "$S" ] && say "ledger=$(tr '\n' ';' < "$S")"
    ;;

  grant|revoke)
    uid=$2
    [ -n "$uid" ] || { say "usage: $0 grant|revoke <uid>"; exit 2; }
    if [ "$1" = grant ]; then pol=2; else pol=1; fi
    [ -x "$M" ] || { say "no magisk at $M"; exit 3; }
    "$M" --sqlite "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES ($uid,$pol,0,1,1)"
    say "policies=$("$M" --sqlite "SELECT uid,policy FROM policies" 2>&1 | tr '\n' ';')"
    say "note: SuInfo caches for ~3s; give it a moment before testing"
    ;;

  restart-daemon)
    kill -9 $(pidof magiskd) 2>/dev/null
    sleep 1
    rm -rf "$MTMP/.magisk"
    mkdir -p "$MTMP/.magisk/device"
    "$M" --daemon >/dev/null 2>&1 &
    i=0; while [ $i -lt 12 ]; do sleep 1; [ -n "$(pidof magiskd)" ] && break; i=$((i+1)); done
    say "magiskd=$(pidof magiskd) version=$($M -v 2>&1)"
    ;;

  rollback)
    kill -9 $(pidof magiskd) 2>/dev/null
    sleep 1
    tb=$(state_get text_base); fake=$(state_get fake_policy); real=$(state_get real_policy)
    if [ -n "$tb" ] && [ -n "$real" ]; then
      # state.policy lives at text_base + 0x3d70e00 + 0x58
      addr=$(printf '0x%x' $((tb + 0x3d70e58)))
      say "restore state.policy at $addr -> $real"
      "$D/krw_client" write-cmp "$addr" "$(state_get fake_le)" "$(state_get real_le)" 2>&1
      say "readback=$("$D/krw_client" read "$addr" 8 2>&1)"
    else
      say "no ledger at $S; a reboot also restores the policy pointer"
    fi
    say "enforce=$(cat /sys/fs/selinux/enforce) mls=$(cat /sys/fs/selinux/mls)"
    ;;

  textbase)
    state_get text_base
    ;;

  *)
    sed -n '3,16p' "$0"
    exit 2
    ;;
esac
