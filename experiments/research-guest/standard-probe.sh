#!/bin/bash
# PID 1 entry point for the retained standard guest and private copied upper.
set -eu
exec >/dev/console 2>&1
mkdir -p /proof /control /workspace /data
mount -t virtiofs proof /proof
mount -t virtiofs -o ro control /control
mount -t virtiofs workspace /workspace
exec >/proof/standard-metadata.txt 2>&1
uname -a
cat /proc/uptime
cat /etc/os-release
disk=
for serial in /sys/block/vd*/serial; do
    if test "$(cat "$serial")" = research-data; then disk="/dev/$(basename "$(dirname "$serial")")"; fi
done
test -n "$disk"
mount -t ext4 "$disk" /data
test "$(cat /data/canary)" = research-disk-canary
printf 'data_uuid=%s\n' "$(blkid -s UUID -o value "$disk")"
bash /control/metadata-shell.sh /data /workspace
for repeat in 1 2 3; do
    grep -E 'MemTotal|MemFree|MemAvailable' /proc/meminfo
    sleep 1
done
sync
umount /data
echo STANDARD_PROBE_COMPLETE
/safeyolo/tools/bin/busybox poweroff -f
