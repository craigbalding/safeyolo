#!/bin/bash
# Only the explicitly attached, disposable research-data disk is writable here.
set -eu
phase=$(cat /control/storage-phase)
test "$(cat /sys/block/vdb/serial)" = research-data
test "$(blockdev --getsize64 /dev/vdb)" = 134217728
mkdir -p /data /wrong-filesystem /crypt /workspace
if test "$phase" = first; then
    test -z "$(blkid -s TYPE -o value /dev/vdb || true)"
    mkfs.ext4 -q -L research-data /dev/vdb
fi
test "$(blkid -s TYPE -o value /dev/vdb)" = ext4
if mount -t erofs /dev/vdb /wrong-filesystem; then
    umount /wrong-filesystem
    echo 'Unexpected mount with the wrong filesystem type' >&2
    exit 1
fi
mount -t ext4 /dev/vdb /data
if test "$phase" = first; then printf research-disk-canary > /data/canary; fi
test "$(cat /data/canary)" = research-disk-canary
printf 'disk phase=%s uuid=%s canary=preserved\n' "$phase" "$(blkid -s UUID -o value /dev/vdb)"
id agent >/dev/null 2>&1 || useradd --uid 1000 --create-home --shell /bin/bash agent
mount -t virtiofs workspace /workspace
python3 /control/metadata-probe.py /data /workspace
bash /control/metadata-shell.sh /data /workspace
dpkg -i /control/debs/*.deb
umask 077
printf 'synthetic-research-key-only' > /run/research-synthetic.key
printf 'wrong-synthetic-key' > /run/research-wrong.key
if test "$phase" = first; then
    printf 'SY2149-SYNTHETIC-SESSION-ONLY' > /data/plaintext-session.log
    truncate -s 64M /data/luks-synthetic.img
    cryptsetup luksFormat --batch-mode --type luks2 --key-file /run/research-synthetic.key /data/luks-synthetic.img
fi
if mount -t ext4 -o loop /data/luks-synthetic.img /crypt; then
    umount /crypt
    echo 'Locked storage unexpectedly mounted as plaintext' >&2
    exit 1
fi
if cryptsetup open --key-file /run/research-wrong.key /data/luks-synthetic.img research-wrong; then
    cryptsetup close research-wrong
    echo 'Wrong synthetic key unexpectedly opened storage' >&2
    exit 1
fi
cryptsetup open --key-file /run/research-synthetic.key /data/luks-synthetic.img research-luks
if test "$phase" = first; then mkfs.ext4 -q /dev/mapper/research-luks; fi
mount /dev/mapper/research-luks /crypt
if test "$phase" = first; then cp /data/plaintext-session.log /crypt/session.log; fi
test "$(cat /crypt/session.log)" = SY2149-SYNTHETIC-SESSION-ONLY
umount /crypt
cryptsetup close research-luks
test ! -e /dev/mapper/research-luks
if test "$phase" = first; then rm /data/plaintext-session.log; fi
if grep -aFq SY2149-SYNTHETIC-SESSION-ONLY /dev/vdb; then
    echo 'plaintext_residual=observed outside the encrypted container after deleting the migration source'
else
    echo 'plaintext_residual=not found by this bounded marker scan; no absence guarantee'
fi
printf 'LUKS_PROBE_COMPLETE phase=%s; correct key retained data; wrong key and locked plaintext mount refused; mapping closed\n' "$phase"
for repeat in 1 2 3; do
    grep -E 'MemTotal|MemFree|MemAvailable' /proc/meminfo
    sleep 1
done
if command -v cargo >/dev/null 2>&1; then cargo --version; else echo 'cargo_build=unproven; no Cargo toolchain installed'; fi
sync
umount /data
