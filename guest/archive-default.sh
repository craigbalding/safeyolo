#!/usr/bin/env bash
# Archive finished default-guest files without changing backend metadata.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo 'Usage: archive-default.sh CONSUMER_PLATFORM BUILT_DIRECTORY ARCHIVE_DIRECTORY' >&2
    exit 64
fi
platform=$1
assets=$(cd -- "$2" && pwd)
mkdir -p -- "$3"
destination=$(cd -- "$3" && pwd)
case "$platform" in
    linux/amd64|linux/arm64) files=(rootfs-tree cache-paths.txt) ;;
    darwin/arm64) files=(Image initramfs.cpio.gz rootfs-base.ext4) ;;
    *) echo "Unsupported consumer platform: $platform" >&2; exit 64 ;;
esac
for file in "${files[@]}" build-base.txt; do
    [[ -e "$assets/$file" ]] || { echo "Missing finished build output: $assets/$file" >&2; exit 1; }
done
if [[ -f "$assets/build-inputs.json" ]]; then
    files+=(build-inputs.json)
fi
if [[ "$platform" == linux/* ]]; then
    [[ -d "$assets/rootfs-tree" && -f "$assets/cache-paths.txt" ]] || exit 1
else
    for file in "${files[@]}"; do [[ -f "$assets/$file" ]] || exit 1; done
fi
temporary=$(mktemp "$destination/.guest.tar.zst.XXXXXX")
trap 'rm -f -- "$temporary"' EXIT
# GNU tar reads Linux subuid-owned files as guest root. pax retains numeric
# owners, modes, hard/symbolic links, ACLs and xattrs; sparse ext4 holes remain
# holes after a matching GNU tar extraction. Remove access/change-time fields
# so reading the same stopped inputs produces the same archive on a retry.
# Resolve the selected GNU tar before sudo can replace PATH.
sudo -n "$(command -v tar)" --format=pax --numeric-owner --acls --xattrs --xattrs-include='*' \
    --sparse --sort=name --pax-option=delete=atime,delete=ctime \
    -C "$assets" -cf - -- "${files[@]}" | zstd -T1 -3 -q -c > "$temporary"
mv -- "$temporary" "$destination/guest.tar.zst"
if [[ "$platform" == darwin/arm64 && -d "$assets/kernel-analysis" ]]; then
    temporary=$(mktemp "$destination/.kernel-analysis.tar.zst.XXXXXX")
    tar --sort=name -C "$assets/kernel-analysis" -cf - . | zstd -T1 -3 -q -c > "$temporary"
    "${SAFEYOLO_BUILD_PYTHON:-python3}" -c \
        'import json,sys; print(json.load(open(sys.argv[1]))["image_sha256"])' \
        "$assets/kernel-analysis/manifest.json" > "$destination/kernel-image.sha256"
    image_digest=$(sha256sum "$assets/Image")
    [[ "sha256:${image_digest%% *}" == "$(cat "$destination/kernel-image.sha256")" ]] || {
        echo 'Kernel analysis does not match the archived Image.' >&2; exit 1;
    }
    mv -- "$temporary" "$destination/kernel-analysis.tar.zst"
else
    rm -f -- "$destination/kernel-analysis.tar.zst" "$destination/kernel-image.sha256"
fi
cp -- "$assets/build-base.txt" "$destination/build-base.txt"
if [[ -f "$assets/build-inputs.json" ]]; then
    cp -- "$assets/build-inputs.json" "$destination/build-inputs.json"
fi
read -r archive_bytes < <(wc -c < "$destination/guest.tar.zst")
# Keep the selected du when sudo replaces PATH, as with tar above.
du_command=$(command -v du)
apparent_sizes=$(sudo -n "$du_command" -sc --apparent-size -B1 -- "${files[@]/#/$assets/}")
allocated_sizes=$(sudo -n "$du_command" -sc -B1 -- "${files[@]/#/$assets/}")
read -r apparent_bytes _ <<< "${apparent_sizes##*$'\n'}"
read -r allocated_bytes _ <<< "${allocated_sizes##*$'\n'}"
printf '%s archive_bytes=%s apparent_bytes=%s allocated_bytes=%s\n' \
    "$platform" "$archive_bytes" "$apparent_bytes" "$allocated_bytes"
