#!/usr/bin/env bash
# Prepare the complete patched runtime for the host package producer.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/native_package.sh"
(($# == 1)) || { package_error 'Usage: acquire_runsc.sh DESTINATION'; exit 2; }
destination=$1
platform=$(host_platform)
case "$platform" in
  linux-amd64) architecture=x86_64; bazel_sha=7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c;;
  linux-arm64) architecture=arm64; bazel_sha=10ba9cb76d4ee748d274dcc2981992bb12b74a203dc41a9c2eceeb8f29359366;;
  *) package_error 'gVisor runtime acquisition is for Linux'; exit 1;;
esac
[[ ! -e $destination && ! -L $destination ]] || { package_error "runtime destination already exists: $destination"; exit 1; }
build_input=$(file_sha256 "$script_dir/build_runsc.sh")
portforward_input=$(file_sha256 "$script_dir/gvisor/portforward.patch")
host_uds_input=$(file_sha256 "$script_dir/gvisor/host-uds-paths.patch")
# Keep one bounded component while binding every patch and the build recipe.
runtime_input=$(printf '%s\n' "$portforward_input" "$host_uds_input" "$build_input" | sha256sum)
runtime_input=${runtime_input%% *}
selected=${SAFEYOLO_RUNSC_ARTIFACTS:-}
stage=
cleanup_runsc() { [[ -z $stage ]] || rm -rf -- "$stage"; }
trap cleanup_runsc EXIT

if [[ -z $selected ]]; then
  build_environment=$(runsc_build_environment)
  runtime_input=$(printf '%s\n' "$runtime_input" "$build_environment" | sha256sum)
  runtime_input=${runtime_input%% *}
  cache=${XDG_CACHE_HOME:-$HOME/.cache}/safeyolo/gvisor/release-20261109.0-safeyolo.1/$runtime_input/$platform
  mkdir -p "$cache"
  selected=$cache/runtime
  if [[ ! -d $selected ]]; then
    # Bazel fetches the Go toolchain pinned by this upstream source.
    # Reuse an installed pinned Bazel when available.
    if [[ $(bazel --version 2>/dev/null || true) != 'bazel 9.3.1' ]]; then
      mkdir -p "$cache/tools"
      if [[ ! -f $cache/tools/bazel ]]; then
        download=$(mktemp "$cache/tools/download.XXXXXX")
        # Include receive resets. Curl truncates this output file before retrying;
        # all download errors share the same finite attempt and time limits.
        curl -fLsS --proto '=https' --proto-redir '=https' \
          --retry 3 --retry-all-errors --retry-max-time 120 --connect-timeout 15 --max-time 120 \
          "https://github.com/bazelbuild/bazel/releases/download/9.3.1/bazel-9.3.1-linux-$architecture" -o "$download"
        [[ $(file_sha256 "$download") == "$bazel_sha" ]] || { package_error 'Bazel checksum differs'; exit 1; }
        chmod +x "$download"
        mv -- "$download" "$cache/tools/bazel"
      fi
      [[ $(file_sha256 "$cache/tools/bazel") == "$bazel_sha" ]] || { package_error 'cached Bazel checksum differs'; exit 1; }
      export PATH="$cache/tools:$PATH"
    fi
    build=$(mktemp -d "$cache/build.XXXXXX")
    echo "Building the patched runtime in $build; failed source and compiler outputs are retained there" >&2
    git init "$build/source"
    git -C "$build/source" remote add origin https://github.com/google/gvisor.git
    git -C "$build/source" fetch --depth=1 origin a0e6be6fb5e03d8ebea13592f36a097c7e9a41b9
    git -C "$build/source" checkout --detach FETCH_HEAD
    "$script_dir/build_runsc.sh" "$build/source" "$build/runtime"
    (cd "$build/runtime"; sha256sum runsc gvisor-bin/* > SHA256SUMS)
    # Concurrent producers may finish the same pinned input. Keep the winner
    # and leave this build available rather than replacing its directory.
    if ! mv -T -- "$build/runtime" "$selected"; then
      [[ -d $selected ]] || exit 1
    fi
  fi
  (cd "$selected"; sha256sum -c SHA256SUMS)
fi
verify_runsc_payload "$selected" "$platform"
mkdir -p "$(dirname -- "$destination")"
stage=$(mktemp -d "$(dirname -- "$destination")/gvisor.XXXXXX")
mkdir "$stage/gvisor-bin"
while IFS= read -r name; do cp -- "$selected/$name" "$stage/$name"; done < <(runsc_files)
verify_runsc_payload "$stage" "$platform"
mv -T -- "$stage" "$destination"
stage=
echo "Prepared gVisor release-20261109.0-safeyolo.1 $platform" >&2
