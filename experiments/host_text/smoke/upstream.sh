#!/bin/bash
# Export the tested Linux amd64 BusyBox rootfs from the official multi-arch build.
# Only copy files from the build image. No container process runs.
set -euo pipefail
dest=${1:?supply a new directory for the exported rootfs}
image=ghcr.io/hyperlight-dev/hyperlight-unikraft/busybox@sha256:9429eabccfa5cc95576b3eb6ca985ee4d2953d48c6aac8028da85c7fb87e6d55
mkdir -- "$dest"
container=$(docker create --platform linux/amd64 "$image" /bin/true)
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/busybox-root/." "$dest/"
echo "0f05a8a77776302297e09006088d7b0404fabd43444a80647e6a1450fe698171  $dest/bin/busybox" | sha256sum -c
