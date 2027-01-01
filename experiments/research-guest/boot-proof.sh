#!/bin/bash
# Runs as root inside the disposable conventional Debian guest.
set -eu
exec >/dev/hvc0 2>&1
mkdir -p /proof /var/lib/research-guest
mount -t virtiofs proof /proof
count=0
if test -f /var/lib/research-guest/boots; then
    count=$(cat /var/lib/research-guest/boots)
fi
count=$((count + 1))
echo "$count" > /var/lib/research-guest/boots
{
    echo "RESEARCH_GUEST_BOOT=$count"
    date -u +%FT%TZ
    uname -a
    cat /etc/os-release
    ps -p 1 -o comm=
    systemctl --version | head -n 1
    cat /proc/uptime
    grep -E 'MemTotal|MemAvailable|MemFree' /proc/meminfo
    findmnt -no SOURCE,FSTYPE,OPTIONS /
    ip -j address
    ip route
    ip route get 192.0.2.1 || true
    ls /sys/bus/virtio/drivers/vmw_vsock_virtio_transport 2>/dev/null || true
    df -B1 /
    echo RESEARCH_BOOT_PROOF_COMPLETE
} | tee "/proof/boot-$count.txt"
if test -f /proof/run-control-probe; then
    mkdir -p /control
    mount -t virtiofs -o ro control /control
    /bin/bash /control/probe.sh > "/proof/integration-$count.txt" 2>&1
fi
sync
systemctl poweroff
