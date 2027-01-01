#!/bin/bash
# The same distribution kernel is current; this tests reboot, not an upgrade.
set -eu
marker=/var/lib/research-guest/reboot-before
if ! test -f "$marker"; then
    cat /proc/sys/kernel/random/boot_id > "$marker"
    uname -r >> "$marker"
    cp "$marker" /proof/reboot-before.txt
    sync
    systemctl reboot
    exec sleep infinity
fi
before=$(head -n 1 "$marker")
after=$(cat /proc/sys/kernel/random/boot_id)
test "$before" != "$after"
cat "$marker"
printf 'after_boot_id=%s\n' "$after"
uname -r
cat /var/lib/research-guest/boots
test "$(cat /home/agent/tty-canary)" = tty-persisted
findmnt -no SOURCE,FSTYPE,OPTIONS /
ip -j address
ip route
cp /proc/sys/kernel/random/boot_id /proof/reboot-after.txt
echo 'REBOOT_RECONNECTED; synthetic shell state persisted; kernel unchanged; no coding-provider or Coord recovery was established'
