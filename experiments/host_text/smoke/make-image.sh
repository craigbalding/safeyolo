#!/bin/bash
# Linux x86_64. Inputs must be trusted PIE builds for the local glibc or the supplied musl loader.
set -euo pipefail
out=$(realpath -m "$3")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root"/{bin,dev,etc,proc,sys,tmp,work}
cp "$1" "$root/bin/busybox"
if [[ ${NOMMU_ONLY:-0} == 1 ]]; then
    ${MUSL_LOADER:+"$MUSL_LOADER"} "$1" --list | while read -r applet; do
        ln -s busybox "$root/bin/$applet"
    done
else
    cp "$2" "$root/bin/toybox"
fi
for exe in "$root"/bin/*; do
    [[ -L $exe ]] && continue
    if [[ -n ${MUSL_LOADER:-} ]]; then
        mkdir -p "$root/lib"
        cp -L "$MUSL_LOADER" "$root/lib/ld-musl-x86_64.so.1"
        continue
    fi
    ldd "$exe" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | while read -r lib; do
        cp -L --parents "$lib" "$root"
    done
done
if [[ ${NOMMU_ONLY:-0} != 1 ]]; then
    printf 'name=example\ntimeout=30\n' > "$root/config"
    for tool in busybox toybox; do
        printf '/bin/%s grep ^timeout= /config | /bin/%s sed s/30/120/\n' "$tool" "$tool" >"$root/$tool.sh"
    done
fi
(cd "$root"; find . -mindepth 1 -printf '%P\n' | cpio -o -H newc > "$out")
