#!/system/bin/sh
# grant.sh <uid> [policy]  —— policy: 2=ALLOW(默认) 1=DENY
UID_ARG=$1
POL=${2:-2}
M=/debug_ramdisk/magisk
[ -n "$UID_ARG" ] || { echo "usage: $0 <uid> [policy]"; exit 2; }
"$M" --sqlite "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES ($UID_ARG,$POL,0,1,1)"
echo "--- policies ---"
"$M" --sqlite "SELECT uid,policy FROM policies"