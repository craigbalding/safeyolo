#!/bin/bash
# Linux x86_64 Debian 13. Synthetic files only, no host mounts or networking.
set -euo pipefail
cd "$(dirname "$0")"
: "${KERNEL:?set KERNEL to the Debian vmlinuz}"
: "${MODULES:?set MODULES to its module directory}"
: "${STATIC_BB:?set STATIC_BB to the outer static BusyBox}"
if [[ -n ${BUSYBOX_ROOT:-} ]]; then
    export NOMMU_ONLY=1
    PIE_BB="$BUSYBOX_ROOT/bin/busybox"
fi
: "${PIE_BB:?set PIE_BB to the inner PIE BusyBox}"
if [[ ${NOMMU_ONLY:-0} != 1 ]]; then : "${TOYBOX:?set TOYBOX to glibc Toybox}"; fi
target=${CARGO_TARGET_DIR:-"$PWD/../target"}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
root="$scratch/ram"
mkdir -p "$root"/{bin,dev,sys,proc,tmp,run}
if [[ -n ${PREVIEW_SCRIPT:-} ]]; then
    cp -- "$PREVIEW_SCRIPT" "$root/request.sh"
    printf '%s' "${INTENT:?supply INTENT with PREVIEW_SCRIPT}" >"$root/intent"
elif [[ ${PREVIEW_SUITE:-0} == 1 ]]; then
    touch "$root/preview-suite"
fi
cp "$STATIC_BB" "$root/bin/busybox"
ln -s busybox "$root/bin/sh"
profile=${SMOKE_PROFILE:-debug}
case "$profile" in debug|release) ;; *) echo "Use debug or release" >&2; exit 2 ;; esac
cp "$target/$profile/smoke" "$root/"
echo "Smoke host profile $profile"
sha256sum "$root/smoke" "$PIE_BB" | awk '{print $1}'
if [[ ${NOMMU_ONLY:-0} != 1 ]]; then cp "$target/x86_64-hyperlight-none/debug/core-edit" "$root/"; fi
ldd "$root/smoke" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | while read -r lib; do
    cp -L --parents "$lib" "$root"
done
if [[ -n ${BUSYBOX_ROOT:-} ]]; then
    # Preserve the upstream links and loader. Never run the inner binary on the host.
    mkdir "$scratch/image"
    cp -a "$BUSYBOX_ROOT/." "$scratch/image/"
    mkdir -p "$scratch/image"/{dev,proc,sys,work}
    if [[ -n ${BASH_DRIVER:-} ]]; then
        install -D -m755 "$BASH_DRIVER" "$scratch/image/usr/local/bin/hl_bashdriver"
        sha256sum "$BASH_DRIVER" | awk '{print $1}'
        touch "$root/snapshot-suite"
    fi
    (cd "$scratch/image"; find . -mindepth 1 -printf '%P\n' | cpio -o -H newc >"$root/tools.cpio")
else
    bash make-image.sh "$PIE_BB" "${TOYBOX:-}" "$root/tools.cpio"
fi
printf 'Inner initrd bytes %s\n' "$(stat -c %s "$root/tools.cpio")"
if [[ -n ${COMPARE_CPIO:-} ]]; then
    cp "$COMPARE_CPIO" "$root/other.cpio"
    sha256sum "$root/other.cpio"
fi
for name in irqbypass kvm ccp kvm-amd; do
    xzcat "$(find "$MODULES" -name "$name.ko.xz" -print -quit)" >"$root/$name.ko"
done
cat >"$root/init" <<'INIT'
#!/bin/sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
for name in irqbypass kvm ccp kvm-amd; do insmod /$name.ko; done
ls -l /dev/kvm
failed=0
if [ -f /snapshot-suite ]; then
    /smoke snapshot /tools.cpio || failed=1
elif [ -f /other.cpio ]; then
    /smoke compare || failed=1
elif [ -f /request.sh ]; then
    /smoke preview /tools.cpio "$(cat /intent)" /request.sh || failed=1
elif [ -f /preview-suite ]; then
    /smoke preview /tools.cpio || failed=1
elif [ ! -f /core-edit ]; then
    /smoke stage || failed=1
else
    /smoke core || failed=1
    for prog in busybox toybox; do
        echo "direct $prog"
        /smoke "/bin/$prog sed -n s/30/120/p /config" || failed=1
        echo "pipeline $prog"
        /smoke "/bin/busybox sh /$prog.sh" || failed=1
    done
fi
echo "smoke_failed=$failed"
poweroff -f
INIT
chmod +x "$root/init"
(cd "$root"; find . | cpio -o -H newc >"$scratch/init.cpio")
timeout "${SMOKE_TIMEOUT:-300}" qemu-system-x86_64 -accel tcg -cpu max,vendor=AuthenticAMD,+svm \
    -m 1024 -nodefaults -display none -serial stdio -no-reboot -nic none \
    -kernel "$KERNEL" -initrd "$scratch/init.cpio" -append 'console=ttyS0 quiet panic=1' \
    "$@" | tee "$scratch/log"
grep -q '^smoke_failed=0' "$scratch/log"
