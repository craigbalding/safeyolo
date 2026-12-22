#!/usr/bin/env bash
# Install verified files and initialize once; preserve matching installed state.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
temporary= staged_root= install_lock=
cleanup_install() {
  if [[ -n $temporary ]]; then rm -rf -- "$temporary"; temporary=; fi
  if [[ -n $staged_root ]]; then rm -rf -- "$staged_root"; staged_root=; fi
  if [[ -n $install_lock ]]; then rmdir "$install_lock"; install_lock=; fi
}

preview_command_install() {
  local purpose=$1
  shift
  printf 'Host command:' >&2
  printf ' %q' "$@" >&2
  printf '\n  %s\n' "$purpose" >&2
}

run_command_install() {
  local purpose=$1 status
  shift
  if ((${#command_install[@]})); then preview_command_install "$purpose" "$@"; fi
  "$@" || {
    status=$?
    printf 'Command installation failed (exit %s):' "$status" >&2
    printf ' %q' "$@" >&2
    if [[ -f $root/config.toml ]]; then
      printf '\nInstallation files at %s remain.\n' "$root" >&2
    else
      printf '\nNo instance was activated at %s.\n' "$root" >&2
    fi
    printf 'Completed host preparation remains. Repair the reported privilege or command-directory failure and retry with this root, or select a writable --command-dir.\n' >&2
    return "$status"
  }
}

# The bootstrap calls this in its own shell so it can join its guest child
# after independent host preparation and before guest selection or activation.
install_native() {
local guest_download_completion=$1
shift
root=${SAFEYOLO_CONFIG_DIR:-${SAFEYOLO_HOME:-$HOME/.safeyolo}}
bundle= platform_assets= command_dir= guest_index=
download_guest=true
move_bundle=false
runtime_override=false
host_arguments=()
build_arguments=()
while (($#)); do
  case "$1" in
    --instance-dir|--bundle|--platform-assets|--guest-index|--command-dir|--artifacts|--guest-artifacts|--runtime-artifacts|--vm-artifacts|--profile|--system-runsc)
      option=$1
      (($# >= 2)) || { echo "$option requires a value" >&2; exit 2; }
      [[ -n $2 ]] || { echo "$option requires a nonempty value" >&2; exit 2; }
      case "$option" in
        --instance-dir) root=$2;; --bundle) bundle=$2;; --platform-assets) platform_assets=$2;;
        --command-dir) command_dir=$2;;
        --guest-index) guest_index=$2;;
        --system-runsc) host_arguments+=("$option" "$2"); runtime_override=true;;
        *) build_arguments+=("$option" "$2");;
      esac
      shift 2;;
    --help)
      echo 'Usage: install_native.sh [--instance-dir PATH] [--bundle UNPACKED_BUNDLE] [--guest-index sha256:DIGEST | --platform-assets DIRECTORY | --no-guest-download] [--command-dir DIRECTORY] [--system-runsc PATH] [--yes]'
      echo 'From source: scripts/install_native.sh --instance-dir PATH --runtime-artifacts DIRECTORY [--artifacts HOST_BIN_DIRECTORY] [--guest-artifacts LINUX_BIN_DIRECTORY] [--vm-artifacts DIRECTORY] [--profile production|debug]'
      echo 'The public bootstrap uses --move-bundle to consume its temporary extraction. Ordinary --bundle input is copied and remains reusable.'
      echo 'Installation checks the bundle, acquires its compatible default guest and creates configuration, trust and tokens internally. The default instance directory is HOME/.safeyolo (or SAFEYOLO_CONFIG_DIR). Repeat preserves a matching installation without upgrading. Conflicting or older state requires a separate instance directory. --platform-assets uses prepared/offline guest inputs; --no-guest-download supports contributor or proxy-only installation.'
      echo 'New Linux bundles include the complete pinned gVisor runtime. Host preparation shows exact commands and explains required packages, unused UID/GID allocations, private-runtime access and AppArmor changes before consent. --yes accepts those changes; --system-runsc selects a complete compatible system payload. Proxy-only --no-guest-download skips preparation unless --system-runsc explicitly selects a runtime.'
      echo 'Installs safeyolo and safeyolo-troubleshoot in HOME/.local/bin when that directory is already on PATH, otherwise /usr/local/bin (using sudo if needed). --command-dir selects another command location. Existing unrelated commands are preserved.'
      echo 'Every host sudo command and its effects are shown before execution, including cached/passwordless authorization. Guest extraction and cleanup need no host sudo. A user-writable --command-dir avoids command-link sudo.'
      echo '--guest-index pins first acquisition to an exact compatible OCI index. Repeated installation retains its installed guest; use guest upgrade for a later change.'
      exit 0;;
    --no-guest-download) download_guest=false; shift;;
    --move-bundle) move_bundle=true; shift;;
    --yes) host_arguments+=(--yes); shift;;
    *) echo "Unknown argument: $1" >&2; exit 2;;
  esac
done
if [[ -n $guest_index ]]; then
  [[ $guest_index =~ ^sha256:[0-9a-f]{64}$ && -z $platform_assets && $download_guest == true ]] || {
    echo '--guest-index requires a SHA-256 index and guest download without --platform-assets' >&2; exit 2
  }
fi
[[ -n $root ]] || { echo '--instance-dir requires a nonempty directory' >&2; exit 2; }
source "$script_dir/native_package.sh"
host_platform >/dev/null
[[ $root == /* ]] || root=$PWD/$root
check_fresh_root() {
  local name
  for name in config.toml policy.toml bin libexec lib assets package-info SHA256SUMS LICENSE install.sh install_native.sh native_package.sh data certs logs builtin-services services; do
    [[ ! -e $root/$name && ! -L $root/$name ]] || {
      echo "Existing path $root/$name was preserved. Choose a fresh --instance-dir and separate --command-dir." >&2; return 1
    }
  done
}
move_install_input() {
  local input=$1 directory=$2
  mv -n "$input" "$directory/"
  [[ ! -e $input && ! -L $input ]] || {
    echo "Existing path $directory/${input##*/} was preserved. Installation is incomplete. Choose a fresh --instance-dir and separate --command-dir." >&2; return 1
  }
}
if [[ -e $root && ! -d $root ]]; then
  echo "Instance path $root is not a directory; choose a fresh root." >&2; exit 1
fi
if [[ -n $platform_assets && $(uname -s) == Linux ]]; then
  host_arguments+=(--platform-assets "$platform_assets")
fi
existing=false
if [[ -e $root/config.toml || -L $root/config.toml || -e $root/policy.toml || -L $root/policy.toml || -e $root/data/admin_token ]]; then
  existing=true
  if [[ ! -f $root/install_native.sh || ! -f $root/native_package.sh || ! -f $root/config.toml || ! -f $root/policy.toml ]]; then
    echo "Existing or incomplete instance at $root was preserved; use its installed command or choose a fresh root with --instance-dir and a separate --command-dir." >&2; exit 1
  fi
  [[ -n $bundle ]] || bundle=$root
fi
if $move_bundle && { $existing || [[ -z $bundle ]]; }; then
  echo '--move-bundle requires a temporary unpacked bundle and a fresh instance.' >&2; exit 2
fi
if [[ -z $bundle ]]; then
  mkdir -p "$(dirname -- "$root")"
  temporary=$(mktemp -d "$(dirname -- "$root")/native-install.XXXXXX")
  "$script_dir/build_host_packages.sh" --directory "$temporary/bundle" ${build_arguments[@]+"${build_arguments[@]}"}
  bundle=$temporary/bundle
else
  [[ ${#build_arguments[@]} == 0 ]] || { echo 'Build inputs cannot be combined with --bundle' >&2; exit 2; }
fi
echo 'SafeYolo: checking the host package.' >&2
verify_native_package "$bundle"
if $existing; then
  cmp -s "$root/package-info" "$bundle/package-info" || {
    echo "Host package differs from the installed host at $root. State was preserved. Repeat is not an upgrade; use the installed command or a separate --instance-dir and --command-dir." >&2; exit 1
  }
  cmp -s "$root/SHA256SUMS" "$bundle/SHA256SUMS" || {
    echo "Host package bytes differ from the installed host at $root. State was preserved. Repeat is not an upgrade; use the installed command or a separate --instance-dir and --command-dir." >&2; exit 1
  }
  # The normal repeat supplies the installed directory itself. A distinct
  # supplied bundle still requires an independent check of the installed files.
  if [[ ! $bundle -ef $root ]]; then verify_native_package "$root"; fi
  for file in data/admin_token data/agent_token data/instance_id certs/mitmproxy-ca.pem certs/mitmproxy-ca-cert.pem; do
    require_file "$root/$file"
  done
fi
if ! $existing && [[ -n $platform_assets ]]; then
  if [[ $(uname -s) == Darwin ]]; then
    for asset in Image initramfs.cpio.gz rootfs-base.ext4; do require_file "$platform_assets/$asset"; done
  else
    [[ -d $platform_assets/rootfs-tree ]] || { package_error "prepared rootfs-tree is missing: $platform_assets"; exit 1; }
  fi
fi
if [[ -d $root ]]; then root=$(cd -- "$root" && pwd -P); fi
if [[ -z $command_dir ]]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) command_dir=$HOME/.local/bin ;;
    *":/usr/local/bin:"*) command_dir=/usr/local/bin ;;
    *) echo 'No conventional command directory is on PATH. Select an existing PATH directory with --command-dir; your shell settings were preserved.' >&2; exit 1;;
  esac
fi
command_on_path=false
case ":$PATH:" in *":$command_dir:"*) command_on_path=true ;; esac
[[ $command_dir == /* ]] || command_dir=$PWD/$command_dir
command_names=(safeyolo)
if [[ -f $bundle/bin/safeyolo-troubleshoot ]]; then command_names+=(safeyolo-troubleshoot); fi
# Elevate only command-directory and link operations, after explaining them.
command_parent=$command_dir
while [[ ! -d $command_parent ]]; do command_parent=$(dirname "$command_parent"); done
command_install=()
need_link=false
for name in "${command_names[@]}"; do
  if [[ ! -L $command_dir/$name ]]; then need_link=true; fi
done
if [[ ! -w $command_parent ]] && $need_link; then
  command -v sudo >/dev/null || {
    echo "Cannot write command directory $command_dir and sudo is unavailable; select a writable command directory with --command-dir." >&2
    exit 1
  }
  command_install=(sudo)
fi
check_command_entry() {
  local name=$1 command_entry=$command_dir/$1 command_target=$root/bin/$1 discovered
  if $command_on_path; then
    discovered=$(command -v "$name" || true)
    if [[ -n $discovered && ! $discovered -ef $command_target ]]; then
      echo "Existing command $discovered was preserved. Select a separate --command-dir or move that command yourself before retrying." >&2; return 1
    fi
  fi
  if [[ -e $command_entry || -L $command_entry ]]; then
    if [[ ! -L $command_entry ]] || { [[ ! $command_entry -ef $command_target ]] && [[ $(readlink "$command_entry") != "$command_target" ]]; }; then
      echo "Existing command $command_entry was preserved. Move or rename it yourself, or select another command directory with --command-dir." >&2
      return 1
    fi
  fi
}
for name in "${command_names[@]}"; do check_command_entry "$name"; done
command_mkdir=(${command_install[@]+"${command_install[@]}"} mkdir -p "$command_dir")
link_options=(-s)
if [[ $(uname -s) == Darwin ]]; then link_options+=(-h); else link_options+=(-T); fi
install_command_link() {
  local action=$1 name=$2
  if [[ ! -L $command_dir/$name ]]; then
    "$action" "$command_purpose" ${command_install[@]+"${command_install[@]}"} ln "${link_options[@]}" "$root/bin/$name" "$command_dir/$name"
  fi
}
command_purpose="install the command in $command_dir because your account cannot write $command_parent; --command-dir can select a user-writable directory to avoid sudo"
if ((${#command_install[@]})); then
  if [[ ! -d $command_dir ]]; then preview_command_install "$command_purpose" "${command_mkdir[@]}"; fi
  for name in "${command_names[@]}"; do install_command_link preview_command_install "$name"; done
fi
if $existing; then
  if [[ $(uname -s) == Linux ]] && { $download_guest || [[ -n $platform_assets ]] || $runtime_override; }; then
    host_preparation=$("$root/bin/safeyolo" --instance-dir "$root" host prepare ${host_arguments[@]+"${host_arguments[@]}"} --json)
    [[ $host_preparation != *'"state": "cancelled"'* ]] || return 3
  fi
  if [[ -f $root/share/guest-selection.json ]]; then
    temporary=$(mktemp -d "$(dirname -- "$root")/native-repeat.XXXXXX")
    "$root/bin/safeyolo" --instance-dir "$root" guest acquire --package-info "$root/package-info" --write-selection "$temporary/guest-selection.json" >/dev/null
  fi
fi
if ! $existing; then
  # Existing prepared inputs and unrelated files can remain in a fresh root.
  # Never overwrite a partially initialized instance or another host package.
  check_fresh_root
  mkdir -p "$(dirname -- "$root")"
  lock_path=$root.install-lock
  mkdir "$lock_path" 2>/dev/null || {
    echo "Another installation may be using $root. If no installer is running, remove the empty $lock_path directory and retry." >&2; exit 1
  }
  install_lock=$lock_path
  staged_root=$(mktemp -d "$(dirname -- "$root")/safeyolo-install.XXXXXX")
  guest_host_arguments=(--namespace-root "$root")
  if [[ $(uname -s) == Linux ]] && { $download_guest || [[ -n $platform_assets ]] || $runtime_override; }; then
    host_preparation=$("$bundle/bin/safeyolo" --instance-dir "$root" host prepare --package-root "$bundle" --installed-root "$root" \
      --write-settings "$staged_root/host-settings.toml" ${host_arguments[@]+"${host_arguments[@]}"} --json)
    [[ $host_preparation != *'"state": "cancelled"'* ]] || return 3
    require_file "$staged_root/host-settings.toml"
    guest_host_arguments+=(--host-settings "$staged_root/host-settings.toml")
  fi
  # Host preparation uses the fully verified bundle and retains its own
  # consent. It can finish while the separate guest child downloads/extracts.
  # Join before consuming the child's exact index or moving package files.
  if [[ -n $guest_download_completion ]]; then "$guest_download_completion"; fi
  [[ -z $guest_index ]] || guest_host_arguments=(--index "$guest_index" ${guest_host_arguments[@]+"${guest_host_arguments[@]}"})
  # Only the public bootstrap transfers ownership of its disposable extraction.
  # Contributor and offline bundles remain reusable, as before.
  package_inputs=("$bundle/bin" "$bundle/libexec" "$bundle/assets")
  [[ ! -d $bundle/lib ]] || package_inputs+=("$bundle/lib")
  package_inputs+=("$bundle/package-info" "$bundle/SHA256SUMS" "$bundle/LICENSE" "$bundle/install.sh" "$bundle/install_native.sh" "$bundle/native_package.sh")
  if $move_bundle; then
    mv "${package_inputs[@]}" "$staged_root/"
  else
    cp -R "${package_inputs[@]}" "$staged_root/"
  fi
  if [[ -z $platform_assets ]] && $download_guest; then
    [[ ! -e $root/share && ! -L $root/share ]] || {
      echo "Guest inputs at $root/share were preserved. Supply them with --platform-assets or retain them with --no-guest-download." >&2; exit 1
    }
    echo 'SafeYolo: acquiring and verifying the compatible guest.' >&2
    platform_assets=$("$staged_root/bin/safeyolo" --instance-dir "$staged_root" guest acquire --package-info "$staged_root/package-info" --write-selection "$staged_root/guest-selection.json" ${guest_host_arguments[@]+"${guest_host_arguments[@]}"}) || {
      acquisition_status=$?
      echo 'Guest acquisition failed. No instance was activated. Completed host preparation remains as reported above. Retry after repairing the prerequisite; verified guest inputs remain reusable.' >&2; exit "$acquisition_status"
    }
    install_platform_assets "$platform_assets" "$staged_root/share"
    mv "$staged_root/guest-selection.json" "$staged_root/share/guest-selection.json"
  elif [[ -n $platform_assets ]]; then
    install_platform_assets "$platform_assets" "$staged_root/share"
  fi
  echo 'SafeYolo: initializing configuration, identity and trust.' >&2
  "$staged_root/bin/safeyolo" --instance-dir "$staged_root" init >/dev/null
  cat >> "$staged_root/config.toml" <<'EOF'
gateway_builtin_services_dir = "assets/services"
gateway_services_dir = "data/services"
EOF
  if [[ -f $staged_root/host-settings.toml ]]; then
    cat "$staged_root/host-settings.toml" >> "$staged_root/config.toml"
    rm "$staged_root/host-settings.toml"
  fi
  mkdir -p "$staged_root/data/services"
  if [[ -d $staged_root/share && -d $root/share ]]; then
    for input in "$staged_root/share/"*; do
      [[ ! -e $root/share/${input##*/} && ! -L $root/share/${input##*/} ]] || {
        echo "Prepared input $root/share/${input##*/} was preserved. Choose a fresh --instance-dir or retain your prepared inputs with --no-guest-download." >&2; exit 1
      }
    done
  fi
fi
if ! $existing; then
  # Downloads can take time. Preserve an instance initialized meanwhile.
  check_fresh_root
fi
for name in "${command_names[@]}"; do check_command_entry "$name"; done
if [[ ! -d $command_dir ]]; then run_command_install "$command_purpose" "${command_mkdir[@]}"; fi
if ! $existing; then
  echo "SafeYolo: activating the verified installation at $root." >&2
  mkdir -p "$root"
  # Publish config last. Never replace a path created during activation.
  # A partial activation is preserved and refused on the next invocation.
  for input in "$staged_root/"*; do
    [[ ${input##*/} != config.toml ]] || continue
    if [[ ${input##*/} == share && -d $root/share ]]; then
      for asset in "$input/"*; do move_install_input "$asset" "$root/share"; done
    else
      move_install_input "$input" "$root"
    fi
  done
  if [[ $(uname -s) == Linux ]] && { $download_guest || [[ -n $platform_assets ]] || $runtime_override; }; then
    # The staged config selects the final runtime paths. Grant access only
    # after those files exist, while keeping config publication last.
    "$root/bin/safeyolo" --instance-dir "$staged_root" host grant-runtime-access >/dev/null
  fi
  move_install_input "$staged_root/config.toml" "$root"
fi
for name in "${command_names[@]}"; do
  install_command_link run_command_install "$name"
  check_command_entry "$name"
  [[ $command_dir/$name -ef $root/bin/$name ]] || {
    echo "Command entry $command_dir/$name does not select $root/bin/$name. Installation at $root was preserved. Check the command directory and retry, or select a separate --command-dir." >&2; exit 1
  }
done
if [[ ${SAFEYOLO_INSTALL_LAUNCH:-false} != true ]]; then
  "$command_dir/safeyolo" --instance-dir "$root" cli install-handoff
fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  trap 'install_status=$?; cleanup_install; if [[ $install_status == 3 && ${SAFEYOLO_INSTALL_CALLER:-} != bootstrap ]]; then exit 0; fi; exit "$install_status"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  install_native '' "$@"
fi
