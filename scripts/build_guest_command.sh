#!/usr/bin/env bash
# Build the Linux guest helper separately from host-platform executables.
set -euo pipefail
repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
profile=${SAFEYOLO_BUILD_PROFILE:-production}
options=()
case "$profile" in
  production) options+=(--release); directory=release ;;
  debug) directory=debug ;;
  *) echo 'SAFEYOLO_BUILD_PROFILE must be production or debug' >&2; exit 2 ;;
esac
target=${SAFEYOLO_GUEST_TARGET:-}
build_target=$target
compiler_env=()
if [[ -z $build_target ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) build_target=x86_64-unknown-linux-musl ;;
    Linux-aarch64|Linux-arm64) build_target=aarch64-unknown-linux-musl ;;
    *)
      echo 'A Linux guest artifact is required; build it on Linux or set SAFEYOLO_GUEST_TARGET to a configured Linux cross-build target' >&2
      exit 1 ;;
  esac
  # GNU build hosts need the musl wrapper. On a native musl host, cc already
  # targets musl. Host and guest builds keep their separate link settings.
  compiler=musl-gcc
  if [[ $("${RUSTC:-rustc}" -vV | sed -n 's/^host: //p') == "$build_target" ]]; then compiler=cc; fi
  cc_variable=CC_${build_target//-/_}
  linker_variable=CARGO_TARGET_$(printf '%s' "$build_target" | tr '[:lower:]-' '[:upper:]_')_LINKER
  compiler_env=("$cc_variable=${!cc_variable:-$compiler}" "$linker_variable=${!linker_variable:-$compiler}")
fi
options+=(--target "$build_target")
revision=${SAFEYOLO_BUILD_REVISION:-}
if [[ -z $revision && -z $(git -C "$repository" status --porcelain) ]]; then
  revision=$(git -C "$repository" rev-parse HEAD)
fi
revision_env=()
if [[ -n $revision ]]; then revision_env=(SAFEYOLO_BUILD_REVISION="$revision"); fi
revision=${revision:-unknown}
target_dir=${SAFEYOLO_GUEST_TARGET_DIR:-$repository/guest/command/target}
artifact=$target_dir/${target:+$target/}$directory/safeyolo-guest
if [[ ${1:-} != --coord-only ]]; then
  (cd "$repository"; env "${revision_env[@]}" ${compiler_env[@]+"${compiler_env[@]}"} \
    CARGO_TARGET_DIR=$target_dir scripts/cargo_with_space.sh build \
    --manifest-path guest/command/Cargo.toml --locked "${options[@]}")
  guest_source=$target_dir/$build_target/$directory/safeyolo-guest
  # Preserve the default artifact paths used by installation and CI consumers.
  mkdir -p "$(dirname -- "$artifact")"
  if [[ $guest_source != "$artifact" ]]; then cp -- "$guest_source" "$artifact"; fi
  printf 'safeyolo-guest 0.1.0 commit=%s profile=%s\n' "$revision" "$profile" > "$artifact.version"
  if command -v sha256sum >/dev/null 2>&1; then
    digest=$(sha256sum "$artifact"); digest=${digest%% *}
  else
    digest=$(shasum -a 256 "$artifact"); digest=${digest%% *}
  fi
  printf '%s\n' "$digest" > "$artifact.sha256"
  echo "$artifact"
fi

# Guest-only fixtures do not load a Coord executable.
if [[ ${1:-} == --guest-only ]]; then exit 0; fi

# The supervisor and MCP adapter run in the Linux guest, also on macOS hosts.
# Keep Coord's dependency cache in the proxy tree. Copy both guest executables
# to the guest artifact directory used by installation and CI consumers.
coord_target_dir=${CARGO_TARGET_DIR:-$repository/proxy/target}
if [[ ${1:-} == --coord-only ]]; then options+=(--message-format=json); fi
(cd "$repository"; env "${revision_env[@]}" ${compiler_env[@]+"${compiler_env[@]}"} \
  CARGO_TARGET_DIR=$coord_target_dir scripts/cargo_with_space.sh build \
  --manifest-path proxy/Cargo.toml --locked --package safeyolo-coord --bin safeyolo-coord "${options[@]}")
coord_source=$coord_target_dir/$build_target/$directory/safeyolo-coord
coord_artifact=$(dirname -- "$artifact")/safeyolo-coord
mkdir -p "$(dirname -- "$coord_artifact")"
if [[ $coord_source != "$coord_artifact" ]]; then cp -- "$coord_source" "$coord_artifact"; fi
printf 'safeyolo-coord 0.1.0 commit=%s profile=%s\n' "$revision" "$profile" > "$coord_artifact.version"
if command -v sha256sum >/dev/null 2>&1; then digest=$(sha256sum "$coord_artifact"); else digest=$(shasum -a 256 "$coord_artifact"); fi
printf '%s\n' "${digest%% *}" > "$coord_artifact.sha256"
echo "$coord_artifact"
