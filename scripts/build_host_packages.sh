#!/usr/bin/env bash
# Assemble the installed native layout from checked platform artifacts.
set -euo pipefail
repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$repository/scripts/native_package.sh"
output= directory= artifacts= guest_artifacts= runtime_artifacts= vm_artifacts= hyperlight_artifacts=
profile=production
while (($#)); do
  case "$1" in
    --output|--directory|--artifacts|--guest-artifacts|--runtime-artifacts|--vm-artifacts|--hyperlight-artifacts|--profile)
      option=$1
      (($# >= 2)) || { package_error "$option requires a value"; exit 2; }
      case "$option" in
        --output) output=$2;; --directory) directory=$2;; --artifacts) artifacts=$2;; --guest-artifacts) guest_artifacts=$2;;
        --runtime-artifacts) runtime_artifacts=$2;; --vm-artifacts) vm_artifacts=$2;; --profile) profile=$2;;
        --hyperlight-artifacts) hyperlight_artifacts=$2;;
      esac
      shift 2;;
    --help)
      echo 'Usage: scripts/build_host_packages.sh --output DIRECTORY [--profile production|debug] [--artifacts HOST_BIN_DIRECTORY] [--guest-artifacts LINUX_BIN_DIRECTORY] --runtime-artifacts DIRECTORY [--vm-artifacts DIRECTORY] [--hyperlight-artifacts DIRECTORY]'
      echo 'Runtime inputs: tmux and its required private libraries. macOS VM inputs: safeyolo-vm, build metadata/dSYM and vsock-term with .version/.sha256 receipts.'
      echo '--directory assembles an unpacked bundle instead of a tar.gz. Prepared guest images remain separate inputs to installation.'
      echo '--hyperlight-artifacts includes a bundle produced by scripts/build_hyperlight_jobs.py, with portable pinned job definitions.'
      exit 0;;
    *) package_error "unknown argument: $1"; exit 2;;
  esac
done
[[ -n $output || -n $directory ]] || { package_error '--output or --directory is required'; exit 2; }
[[ -z $output || -z $directory ]] || { package_error 'choose --output or --directory'; exit 2; }
[[ $profile =~ ^(production|debug)$ ]] || { package_error 'profile must be production or debug'; exit 2; }
platform=$(host_platform)
runtime= libc=glibc
if [[ $platform == linux-* ]]; then
  runtime=$(linux_runtime)
  libc=${runtime%% *}
fi
revision=$(git -C "$repository" rev-parse HEAD)
[[ -z $(git -C "$repository" status --porcelain --untracked-files=all) ]] || { package_error 'use a clean committed source checkout'; exit 1; }
[[ ${SAFEYOLO_BUILD_REVISION:-$revision} == "$revision" ]] || { package_error 'build revision differs from this source'; exit 1; }
if [[ -z $artifacts ]]; then
  options=() target_profile=debug
  if [[ $profile == production ]]; then options+=(--release); target_profile=release; fi
  host_environment=()
  if [[ $libc == musl ]]; then
    # Host preparation loads shadow's allocator. Keep this host build dynamic;
    # the separately built guest helpers retain their static musl target.
    host_flags=(-C target-feature=-crt-static)
    if [[ ${CARGO_ENCODED_RUSTFLAGS+x} == x ]]; then
      encoded_flags=${CARGO_ENCODED_RUSTFLAGS}
      for flag in "${host_flags[@]}"; do encoded_flags+=${encoded_flags:+$'\x1f'}$flag; done
      host_environment+=("CARGO_ENCODED_RUSTFLAGS=$encoded_flags")
    else
      host_environment+=("RUSTFLAGS=${RUSTFLAGS:-} ${host_flags[*]}")
    fi
  fi
  (cd "$repository"; env "${host_environment[@]}" SAFEYOLO_BUILD_REVISION=$revision CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1} scripts/cargo_with_space.sh build \
    --manifest-path proxy/Cargo.toml --locked --bin safeyolo --bin safeyolo-proxy --bin safeyolo-coord --bin safeyolo-troubleshoot ${options[@]+"${options[@]}"})
  artifacts=${CARGO_TARGET_DIR:-$repository/proxy/target}/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}$target_profile
fi
if [[ -z $guest_artifacts ]]; then
  SAFEYOLO_BUILD_REVISION=$revision SAFEYOLO_BUILD_PROFILE=$profile "$repository/scripts/build_guest_command.sh"
  target_profile=debug
  [[ $profile != production ]] || target_profile=release
  guest_artifacts=${SAFEYOLO_GUEST_TARGET_DIR:-$repository/guest/command/target}/${SAFEYOLO_GUEST_TARGET:+$SAFEYOLO_GUEST_TARGET/}$target_profile
fi
verify_native_artifacts "$artifacts" "$guest_artifacts" "$profile" "$platform"
[[ -n $runtime_artifacts ]] || { package_error '--runtime-artifacts is required; supply prepared tmux bytes'; exit 1; }
native_executable "$runtime_artifacts/tmux" "$platform"
if [[ $platform == darwin-arm64 ]]; then
  [[ -n $vm_artifacts ]] || { package_error '--vm-artifacts is required on macOS'; exit 1; }
  for binary in safeyolo-vm safeyolo-vm.build-info.json vsock-term vsock-term.version vsock-term.sha256; do require_file "$vm_artifacts/$binary"; done
  [[ -d $vm_artifacts/safeyolo-vm.dSYM ]] || { package_error 'VM helper debug symbols are missing'; exit 1; }
fi
name=$(host_package_name "$platform" "$profile")
temporary=
if [[ -n $output ]]; then
  mkdir -p "$output"
  temporary=$(mktemp -d "$output/native-package.XXXXXX")
  trap 'rm -rf -- "$temporary"' EXIT
  directory=$temporary/$name
fi
[[ ! -e $directory ]] || { package_error "bundle directory already exists: $directory"; exit 1; }
mkdir -p "$directory/bin" "$directory/libexec" "$directory/lib" "$directory/assets/guest" "$directory/assets/launchers" "$directory/assets/contrib/lib" "$directory/assets/docs"
if [[ -n $hyperlight_artifacts ]]; then
  hyperlight_files=(safeyolo-hyperlight runtime.json python.cpio core.elf checker.py service_checker.py artifact_checker.py network_checker.py template_probe.py
    hyperlight.json hyperlight-unikraft.json hyperlight-service.json hyperlight-unikraft-service.json
    hyperlight-artifact.json hyperlight-unikraft-artifact.json hyperlight-network.json hyperlight-unikraft-network.json)
  for artifact in "${hyperlight_files[@]}"; do
    require_file "$hyperlight_artifacts/$artifact"
  done
  native_executable "$hyperlight_artifacts/safeyolo-hyperlight" "$platform"
  mkdir -p "$directory/assets/hyperlight"
  for artifact in "${hyperlight_files[@]}"; do
    cp "$hyperlight_artifacts/$artifact" "$directory/assets/hyperlight/"
  done
  [[ -d $hyperlight_artifacts/licenses ]] || { package_error 'Hyperlight bundle license notices are missing'; exit 1; }
  cp -R "$hyperlight_artifacts/licenses" "$directory/assets/hyperlight/"
fi
for binary in safeyolo safeyolo-proxy safeyolo-coord safeyolo-troubleshoot; do cp "$artifacts/$binary" "$directory/bin/"; done
cp "$runtime_artifacts/tmux" "$directory/libexec/"
if [[ $platform == linux-* ]]; then
  "$repository/scripts/acquire_runsc.sh" "$directory/gvisor-runtime"
  # SafeYolo uses neither cloud checkpoint storage nor the metrics server.
  # Omit their executables from both profiles; keep the upstream cache intact.
  rm -f -- "$directory/gvisor-runtime/gvisor-bin/checkpointgofer" \
    "$directory/gvisor-runtime/gvisor-bin/runsc-metric-server"
  cp -R "$directory/gvisor-runtime/"* "$directory/libexec/"
  rm -rf "$directory/gvisor-runtime"
  chmod 0755 "$directory/libexec" "$directory/libexec/gvisor-bin"
  if [[ $profile == production ]]; then
    # Remove source-level debug data only from packaging copies. Keep the
    # original upstream cache and debug bundles intact for debugging.
    while IFS= read -r binary; do
      # Bazel outputs can be read-only. Replace our copy after stripping it.
      objcopy --remove-section='.debug*' --remove-section='.zdebug*' \
        "$directory/libexec/$binary" "$directory/libexec/$binary.stripped"
      mv -- "$directory/libexec/$binary.stripped" "$directory/libexec/$binary"
    done < <(runsc_files)
  fi
fi
cp "$repository/scripts/tmux_runtime.sh" "$directory/bin/tmux"
cp "$repository/scripts/watch_backlog_factory.sh" "$directory/bin/watch-backlog-factory"
mkdir -p "$directory/assets/licenses"
cp "$repository/proxy/licenses/"*.txt "$directory/assets/licenses/"
# ldd resolves the entire Linux dependency closure. On macOS walk non-system
# dylibs, whose install names are resolved by the private launcher's directory.
libraries=()
if [[ $platform == darwin-arm64 ]]; then
  pending=("$runtime_artifacts/tmux") index=0
  while ((index < ${#pending[@]})); do
    dependencies=$(otool -L "${pending[index]}")
    while IFS= read -r library; do
      case "$library" in /usr/lib/*|/System/*) continue;; esac
      [[ $library == /* ]] || { package_error "unresolved tmux dependency: $library"; exit 1; }
      found=0
      for known in ${libraries[@]+"${libraries[@]}"}; do [[ $known != "$library" ]] || found=1; done
      if (( ! found )); then libraries+=("$library"); pending+=("$library"); fi
    done < <(printf '%s\n' "$dependencies" | sed -n '2,$s/^[[:space:]]*\([^[:space:]]*\).*/\1/p')
    ((index += 1))
  done
else
  dependencies=$(ldd "$runtime_artifacts/tmux")
  [[ $dependencies != *'not found'* ]] || { package_error "tmux library is missing: $dependencies"; exit 1; }
  while IFS= read -r library; do
    case "${library##*/}" in libc.so.*|libc.musl-*|libm.so.*|libpthread.so.*|librt.so.*|libdl.so.*|ld-linux*) continue;; esac
    libraries+=("$library")
  done < <(printf '%s\n' "$dependencies" | awk '$2=="=>" && $3 ~ /^\// {print $3}')
fi
for library in ${libraries[@]+"${libraries[@]}"}; do cp -L "$library" "$directory/lib/"; done
for binary in safeyolo-guest safeyolo-coord; do
  cp "$guest_artifacts/$binary" "$guest_artifacts/$binary.version" "$guest_artifacts/$binary.sha256" "$directory/assets/guest/"
done
for asset in guest-init guest-init-static guest-init-per-run guest-proxy-forwarder guest-shell-bridge guest-desktop; do
  cp "$repository/cli/src/safeyolo/$asset.sh" "$directory/assets/guest/$asset"
done
cp "$repository/guest/rootfs/safeyolo-sudo" "$directory/assets/guest/guest-sudo"
cp "$repository/cli/src/safeyolo/launchers/"*.sh "$directory/assets/launchers/"
mkdir -p "$directory/assets/skills"
mkdir -p "$directory/assets/github-checks"
cp "$repository/jobs/checks/"*.py "$directory/assets/github-checks/"
cp "$repository/tools/review_evidence.py" "$directory/assets/github-checks/review_evidence_verifier.py"
cp "$repository/tools/assurance/check_map_checksum.py" "$directory/assets/github-checks/"
# Ship workflow skills without the optional repository-only Python GitHub
# checker or its installed instructions.
tar -C "$repository/cli/src/safeyolo/agent_context/skills" \
  --exclude='__pycache__' --exclude='*.pyc' \
  --exclude='safeyolo/scripts/github_checks.py' --exclude='safeyolo/references/github-checks.md' -cf - . | \
  tar -C "$directory/assets/skills" -xf -
awk '
  /^- Read \[GitHub composite checks\]/ { omit = 1; next }
  omit && /^- / { omit = 0 }
  !omit { print }
' "$repository/cli/src/safeyolo/agent_context/skills/safeyolo/SKILL.md" \
  > "$directory/assets/skills/safeyolo/SKILL.md"
cp -R "$repository/cli/src/safeyolo/services" "$directory/assets/"
cp "$repository/LICENSE" "$directory/"
if [[ -d $runtime_artifacts/licenses ]]; then
  cp -R "$runtime_artifacts/licenses" "$directory/assets/"
fi
# Retain installed Ubuntu package notices for the runtime bytes we copy.
# Prepared or other-platform artifacts carry their notices alongside tmux.
if [[ $platform == linux-* ]] && command -v dpkg-query >/dev/null 2>&1; then
  mkdir -p "$directory/assets/licenses"
  for runtime_file in "$runtime_artifacts/tmux" ${libraries[@]+"${libraries[@]}"}; do
    if provider=$(dpkg-query -S "$(readlink -f "$runtime_file")" 2>/dev/null); then
      provider=${provider%%: /*}
      provider=${provider%%:*}
      if [[ -f /usr/share/doc/$provider/copyright ]]; then
        cp "/usr/share/doc/$provider/copyright" "$directory/assets/licenses/$provider-copyright"
      fi
    fi
  done
  cp -R /usr/share/common-licenses "$directory/assets/licenses/"
fi
cp "$repository/docs/AGENTS.md" "$repository/docs/signals.md" "$directory/assets/docs/"
cp "$repository/docs/github-check-jobs.md" "$directory/assets/docs/"
cp "$repository/repo-map.toml" "$directory/assets/"
for asset in claude-host-setup claude-coord-host-setup codex-host-setup codex-command codex-coord-host-setup pi-host-setup pi-coord-host-setup mise-shell-host-setup coord-mcp-bootstrap safeyolo-coord-mcp-launcher; do
  cp "$repository/contrib/$asset.sh" "$directory/assets/contrib/"
done
cp "$repository/contrib/pi-coord-extension.ts" "$directory/assets/contrib/"
cp "$repository/contrib/lib/"*.sh "$directory/assets/contrib/lib/"
if [[ $platform == darwin-arm64 ]]; then
  cp "$vm_artifacts/safeyolo-vm" "$vm_artifacts/safeyolo-vm.build-info.json" "$vm_artifacts/vsock-term" "$vm_artifacts/vsock-term.version" "$vm_artifacts/vsock-term.sha256" "$directory/bin/"
  cp -R "$vm_artifacts/safeyolo-vm.dSYM" "$directory/bin/"
fi
cp "$repository/scripts/install_native.sh" "$directory/install_native.sh"
cp "$repository/scripts/install_host_package.sh" "$directory/install.sh"
cp "$repository/scripts/native_package.sh" "$directory/native_package.sh"
chmod 0755 "$directory/bin/"{safeyolo,safeyolo-proxy,safeyolo-coord,safeyolo-troubleshoot,tmux} "$directory/libexec/tmux" "$directory/assets/guest/"{guest-*,safeyolo-guest,safeyolo-coord} "$directory/"*.sh
minimum=
runtime_binaries=("$directory/libexec/tmux")
if [[ -n $hyperlight_artifacts ]]; then
  runtime_binaries+=("$directory/assets/hyperlight/safeyolo-hyperlight")
fi
for library in ${libraries[@]+"${libraries[@]}"}; do runtime_binaries+=("$directory/lib/${library##*/}"); done
if [[ $platform == darwin-arm64 ]]; then
  minimum_versions=()
  for binary in "$directory/bin/"{safeyolo,safeyolo-proxy,safeyolo-coord,safeyolo-troubleshoot,safeyolo-vm} "${runtime_binaries[@]}"; do
    value=$(otool -l "$binary" | awk '
      $1=="cmd" {command=$2} (command=="LC_BUILD_VERSION" && $1=="minos") || (command=="LC_VERSION_MIN_MACOSX" && $1=="version") {print $2}' | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
    [[ $value =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { package_error "macOS deployment minimum is missing: $binary"; exit 1; }
    minimum_versions+=("$value")
  done
  minimum=$(printf '%s\n' "${minimum_versions[@]}" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
elif [[ $libc == musl ]]; then
  minimum=${runtime#* }
else
  minimum=$(readelf --version-info "$directory/bin/"{safeyolo,safeyolo-proxy,safeyolo-coord,safeyolo-troubleshoot} "${runtime_binaries[@]}" | sed -n 's/.*Name: GLIBC_\([0-9.]*\).*/\1/p' | sort -V | tail -1)
fi
printf 'source_commit=%s\nprofile=%s\nplatform=%s\nminimum_runtime=%s\nguest_compatibility=v1\nguest_repository=ghcr.io/craigbalding/safeyolo-guest\nguest_discovery_tag=compat-v1\n' "$revision" "$profile" "$platform" "$minimum" > "$directory/package-info"
if [[ $libc == musl ]]; then printf 'libc=musl\n' >> "$directory/package-info"; fi
if [[ $platform == linux-* ]]; then
  printf 'runsc_version=release-20261109.0-safeyolo.1\nrunsc_source=https://github.com/google/gvisor/commit/a0e6be6fb5e03d8ebea13592f36a097c7e9a41b9\nrunsc_origin=bundled\n' >> "$directory/package-info"
fi
(cd "$directory"; find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort | while IFS= read -r file; do printf '%s  %s\n' "$(file_sha256 "$file")" "$file"; done > SHA256SUMS)
verify_native_package "$directory"
if [[ -n $output ]]; then
  tar -czf "$output/$name.tar.gz" -C "$temporary" "$name"
  # The same CLI and discovery metadata can acquire guest bytes before the
  # complete host archive arrives. No guest selection is frozen at build time.
  tar -czf "$output/$name-guest-download.tar.gz" -C "$temporary" \
    "$name/bin/safeyolo" "$name/package-info"
  # The public bootstrap stays bound to the release that supplies this package.
  # Publishing this file follows the existing host-release procedure.
  sed "s/^release=$/release=host-$revision/" \
    "$repository/install.sh" > "$output/install-safeyolo.sh"
  chmod 0755 "$output/install-safeyolo.sh"
  echo "Built SafeYolo bundle: $output/$name.tar.gz"
else echo "Built SafeYolo bundle: $directory"; fi
