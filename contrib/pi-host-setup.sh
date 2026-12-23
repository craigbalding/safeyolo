#!/usr/bin/env bash
# SafeYolo host setup script for Pi coding agent.
#
# This script stages only SafeYolo-owned context and writes a foreground
# command. Pi authentication and all other Pi state are created and retained
# inside the agent; no host ~/.pi path is inspected or copied.
#
# See contrib/HOST_SCRIPT_GUIDE.md for the host-script contract.

set -euo pipefail
umask 077

: "${SAFEYOLO_AGENT_NAME:?run via agent create/configure --host-script (see HOST_SCRIPT_GUIDE.md)}"
: "${SAFEYOLO_AGENT_HOME:?run via agent create/configure --host-script (see HOST_SCRIPT_GUIDE.md)}"

AGENT_HOME="$SAFEYOLO_AGENT_HOME"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=lib/stage-safeyolo-context.sh
. "$SCRIPT_DIR/lib/stage-safeyolo-context.sh"

# Pi's package and runtime are deliberately reviewed pins. The tarball is
# fetched by exact package/version, checked against the published integrity,
# and only then installed with lifecycle scripts disabled.
PI_PACKAGE="@earendil-works/pi-coding-agent"
PI_VERSION="1.10.0"
PI_INTEGRITY="sha512-9300XHCA+1ZeRH8QeDhA2JVKhDhRAtyUZ5/goIzDMy0dfmNH+K4/wtLZczrSy10KyULW3c2a6E8XLmHqr6rArg=="

# The script never reads any host Pi path. The only host-side filesystem work
# is SafeYolo's own baseline and the native read-only skill link.
stage_safeyolo_context "$AGENT_HOME" pi

# Publish the bundled credential helper without following a guest-created link.
pi_gateway_path="$AGENT_HOME/.safeyolo/pi-gateway.mjs"
if [ -L "$pi_gateway_path" ] || { [ -e "$pi_gateway_path" ] && [ ! -f "$pi_gateway_path" ]; }; then
    echo "pi-host-setup: unsafe Pi gateway helper path" >&2
    exit 1
fi
pi_gateway_tmp="$(mktemp "$AGENT_HOME/.safeyolo/.pi-gateway.XXXXXX")"
install -m 0600 "$SCRIPT_DIR/pi-gateway.mjs" "$pi_gateway_tmp"
mv -f -- "$pi_gateway_tmp" "$pi_gateway_path"

pi_fail() {
    echo "pi-host-setup: $1" >&2
    exit 1
}

pi_validate_agent_home() {
    local owner mode mode_value
    [ -d "$AGENT_HOME" ] && [ ! -L "$AGENT_HOME" ] || return 1
    owner="$(stat -c '%u' "$AGENT_HOME" 2>/dev/null || stat -f '%u' "$AGENT_HOME" 2>/dev/null)" || return 1
    [ "$owner" = "$(id -u)" ] || return 1
    mode="$(stat -c '%a' "$AGENT_HOME" 2>/dev/null || stat -f '%Lp' "$AGENT_HOME" 2>/dev/null)" || return 1
    mode_value=$((0$mode))
    [ $((mode_value & 022)) -eq 0 ]
}

pi_validate_launcher_destination() {
    local path="$AGENT_HOME/.safeyolo-command"
    local owner links mode mode_value
    if [ -L "$path" ]; then
        return 1
    fi
    if [ ! -e "$path" ]; then
        return 0
    fi
    [ -f "$path" ] || return 1
    owner="$(stat -c '%u' "$path" 2>/dev/null || stat -f '%u' "$path" 2>/dev/null)" || return 1
    links="$(stat -c '%h' "$path" 2>/dev/null || stat -f '%l' "$path" 2>/dev/null)" || return 1
    mode="$(stat -c '%a' "$path" 2>/dev/null || stat -f '%Lp' "$path" 2>/dev/null)" || return 1
    [ "$owner" = "$(id -u)" ] || return 1
    [ "$links" = 1 ] || return 1
    mode_value=$((0$mode))
    [ $((mode_value & 022)) -eq 0 ]
}

pi_launcher_tmp=""
pi_cleanup_launcher() {
    if [ -n "$pi_launcher_tmp" ] && [ -e "$pi_launcher_tmp" ]; then
        rm -f -- "$pi_launcher_tmp" 2>/dev/null || true
    fi
}
trap pi_cleanup_launcher EXIT

pi_validate_agent_home ||
    pi_fail "unsafe agent home directory; refusing to write the Pi launcher"
pi_validate_launcher_destination ||
    pi_fail "unsafe existing Pi launcher; refusing to replace it"

if [ "${SAFEYOLO_PI_COORD_SUPERVISOR:-0}" = "1" ]; then
    : "${SAFEYOLO_FACTORY_SNAPSHOT:?set the approved factory snapshot}"
    : "${SAFEYOLO_FACTORY_ROLE:?set the role bound by the factory snapshot}"
    # Shared context has already staged the checked runtime and set coord_host.
    extension_src="$SCRIPT_DIR/pi-coord-extension.ts"
    [ -f "$extension_src" ] || pi_fail "Pi Coord extension source is missing"
    "$coord_host" factory-stage \
        "$AGENT_HOME/.safeyolo/coord-supervisor.json" \
        "$AGENT_HOME/.safeyolo/AGENTS.md" \
        "$SAFEYOLO_AGENT_NAME" "$SAFEYOLO_FACTORY_SNAPSHOT" "$SAFEYOLO_FACTORY_ROLE" pi
    install -d -m 0700 "$AGENT_HOME/.pi/agent/extensions"
    _stage_validate_dir_metadata "$AGENT_HOME/.pi/agent/extensions"
    install -m 0600 "$extension_src" \
        "$AGENT_HOME/.pi/agent/extensions/safeyolo-coord.ts"
fi

pi_launcher_tmp="$(mktemp "$AGENT_HOME/.safeyolo-command.tmp.XXXXXX")" ||
    pi_fail "could not create a temporary Pi launcher"

cat > "$pi_launcher_tmp" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

: "${SAFEYOLO_PI_NODE_SPEC:=node@22.19.0}"
: "${SAFEYOLO_PI_PREFIX:=$HOME/.local}"
PI_PACKAGE="@earendil-works/pi-coding-agent"
PI_VERSION="1.10.0"
PI_INTEGRITY="sha512-9300XHCA+1ZeRH8QeDhA2JVKhDhRAtyUZ5/goIzDMy0dfmNH+K4/wtLZczrSy10KyULW3c2a6E8XLmHqr6rArg=="
PI_MIN_NODE="22.19.0"

export MISE_DATA_DIR="${MISE_DATA_DIR:-$HOME/.mise}"
export MISE_CONFIG_DIR="${MISE_CONFIG_DIR:-$HOME/.mise}"
export MISE_CACHE_DIR="${MISE_CACHE_DIR:-$HOME/.mise/cache}"
export MISE_OVERRIDE_CONFIG_FILENAMES="/etc/safeyolo/mise-project-config-disabled.toml"
export MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES="none"
export PATH="$SAFEYOLO_PI_PREFIX/bin:$HOME/.local/bin:$MISE_DATA_DIR/shims:${PATH}"

# shellcheck source=lib/harness-version.sh
. "$HOME/.safeyolo/harness-version.sh"
sy_harness_initialize pi "$@"
PI_VERSION="$SY_HARNESS_VERSION"
if [ "$PI_VERSION" != 1.10.0 ]; then PI_INTEGRITY=""; fi

sy_setup() {
    "$HOME/.safeyolo/safeyolo-coord" client-setup pi "$@"
}
sy_setup runtime

pi_fail() {
    echo "pi-host-setup: $1. Saved settings and authentication are retained. Repair this stage, then repeat launch for the same agent." >&2
    exit 1
}

pi_version_tuple() {
    local version="$1"
    case "$version" in
        v*) version="${version#v}" ;;
    esac
    case "$version" in
        ''|*[!0-9.]*|*.*.*.*) return 1 ;;
    esac
    local major minor patch extra
    IFS=. read -r major minor patch extra <<EOF_VERSION
$version
EOF_VERSION
    [ -n "${major:-}" ] && [ -n "${minor:-}" ] && [ -n "${patch:-}" ] &&
        [ -z "${extra:-}" ] || return 1
    printf '%s %s %s\n' "$major" "$minor" "$patch"
}

pi_node_is_supported() {
    local version
    version="$(node --version 2>/dev/null)" || return 1
    local major minor patch
    read -r major minor patch < <(pi_version_tuple "$version") || return 1
    if [ "$major" -gt 22 ]; then
        return 0
    fi
    if [ "$major" -eq 22 ] && [ "$minor" -gt 19 ]; then
        return 0
    fi
    [ "$major" -eq 22 ] && [ "$minor" -eq 19 ] && [ "$patch" -ge 0 ]
}

pi_validate_node() {
    command -v node >/dev/null 2>&1 || return 1
    pi_node_is_supported
}

if [ -f /etc/alpine-release ]; then
    if ! pi_validate_node; then
        sy_setup runtime -- sudo -n apk add nodejs npm >/dev/null ||
            pi_fail "Alpine requires native nodejs/npm with Node >= $PI_MIN_NODE; package installation failed"
    fi
else
    if ! pi_validate_node; then
        command -v mise >/dev/null 2>&1 ||
            pi_fail "mise is required to install Node >= $PI_MIN_NODE"
        sy_setup runtime -- mise use -g "$SAFEYOLO_PI_NODE_SPEC" >/dev/null ||
            pi_fail "could not install the requested Node runtime; need Node >= $PI_MIN_NODE"
    fi
fi

pi_validate_node || pi_fail "unsupported Node runtime; Pi requires Node >= $PI_MIN_NODE"

pi_prefix="$SAFEYOLO_PI_PREFIX"
pi_package_dir="$pi_prefix/lib/node_modules/$PI_PACKAGE"
pi_package_json="$pi_package_dir/package.json"
pi_bin="$pi_prefix/bin/pi"

pi_path_is_safe() {
    local path="$1"
    local current="/"
    local component
    local old_ifs="$IFS"
    local path_components
    IFS=/
    read -r -a path_components <<< "${path#/}"
    IFS="$old_ifs"
    for component in "${path_components[@]}"; do
        [ -n "$component" ] || continue
        current="$current$component"
        [ -L "$current" ] && return 1
        if [ -e "$current" ] && [ ! -d "$current" ] &&
           [ "$current" != "$pi_package_json" ]; then
            return 1
        fi
        current="$current/"
    done
}

pi_validate_dir() {
    local path="$1"
    local owner mode mode_value
    [ -d "$path" ] && [ ! -L "$path" ] || return 1
    owner="$(stat -c '%u' "$path" 2>/dev/null || stat -f '%u' "$path" 2>/dev/null)" || return 1
    [ "$owner" = "$(id -u)" ] || return 1
    mode="$(stat -c '%a' "$path" 2>/dev/null || stat -f '%Lp' "$path" 2>/dev/null)" || return 1
    mode_value=$((0$mode))
    [ $((mode_value & 022)) -eq 0 ]
}

pi_validate_optional_file() {
    local path="$1"
    local owner links mode mode_value
    if [ ! -e "$path" ]; then
        [ ! -L "$path" ]
        return
    fi
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    owner="$(stat -c '%u' "$path" 2>/dev/null || stat -f '%u' "$path" 2>/dev/null)" || return 1
    links="$(stat -c '%h' "$path" 2>/dev/null || stat -f '%l' "$path" 2>/dev/null)" || return 1
    mode="$(stat -c '%a' "$path" 2>/dev/null || stat -f '%Lp' "$path" 2>/dev/null)" || return 1
    [ "$owner" = "$(id -u)" ] || return 1
    [ "$links" = 1 ] || return 1
    mode_value=$((0$mode))
    case "$path" in
        */auth.json) [ "$mode_value" -eq 384 ] || return 1 ;;
    esac
    [ $((mode_value & 022)) -eq 0 ]
}

pi_validate_launcher() {
    local target owner links mode mode_value
    if [ -L "$pi_bin" ]; then
        target="$(readlink "$pi_bin")" || return 1
        [ "$target" = "../lib/node_modules/$PI_PACKAGE/dist/bundle/cli.js" ] ||
            return 1
        [ -x "$pi_bin" ] || return 1
        return 0
    fi
    [ -f "$pi_bin" ] || return 1
    owner="$(stat -c '%u' "$pi_bin" 2>/dev/null || stat -f '%u' "$pi_bin" 2>/dev/null)" || return 1
    links="$(stat -c '%h' "$pi_bin" 2>/dev/null || stat -f '%l' "$pi_bin" 2>/dev/null)" || return 1
    mode="$(stat -c '%a' "$pi_bin" 2>/dev/null || stat -f '%Lp' "$pi_bin" 2>/dev/null)" || return 1
    [ "$owner" = "$(id -u)" ] || return 1
    [ "$links" = 1 ] || return 1
    mode_value=$((0$mode))
    [ $((mode_value & 022)) -eq 0 ] && [ -x "$pi_bin" ]
}

pi_identity_is_healthy() {
    pi_path_is_safe "$pi_package_json" || return 1
    [ -f "$pi_package_json" ] && [ ! -L "$pi_package_json" ] || return 1
    pi_validate_launcher || return 1
    local package_identity
    package_identity="$(node -e '
const fs = require("fs");
const p = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
process.stdout.write(`${p.name}\t${p.version}`);
' "$pi_package_json" 2>/dev/null)" || return 1
    [ "$package_identity" = "$PI_PACKAGE	$PI_VERSION" ] || return 1
    "$pi_bin" --version >/dev/null 2>&1
}

sy_setup readiness
if ! pi_identity_is_healthy; then
    if ! command -v npm >/dev/null 2>&1; then
        if [ -f /etc/alpine-release ]; then
            sy_setup runtime -- sudo -n apk add nodejs npm >/dev/null ||
                pi_fail "Alpine requires native nodejs/npm to repair the Pi installation"
        else
            command -v mise >/dev/null 2>&1 ||
                pi_fail "npm is unavailable and mise cannot repair the Pi installation"
            sy_setup runtime -- mise use -g "$SAFEYOLO_PI_NODE_SPEC" >/dev/null ||
                pi_fail "could not provision npm for the reviewed Pi installation"
        fi
    fi
    pi_path_is_safe "$pi_prefix" ||
        pi_fail "unsafe Pi install prefix; refusing to follow a symlinked path"
    mkdir -p "$pi_prefix/bin"
    pi_path_is_safe "$pi_prefix" ||
        pi_fail "unsafe Pi install prefix after creation"

    # Keep a verified package across failed/interrupted installation. Recheck
    # its digest before every reuse. npm retains its own dependency cache.
    pi_cache="$HOME/.safeyolo/pi-package"
    pi_path_is_safe "$pi_cache" || pi_fail "unsafe Pi package cache path"
    mkdir -p "$pi_cache"
    pi_validate_dir "$pi_cache" || pi_fail "unsafe Pi package cache directory"
    pi_cached_tarball="$pi_cache/pi-$PI_VERSION.tgz"
    pi_validate_optional_file "$pi_cached_tarball" || pi_fail "unsafe cached Pi package"
    pi_tmp_dir="$(mktemp -d "$pi_cache/stage.XXXXXX")"
    pi_tarball=""
    pi_digest_file=""
    pi_cleanup() {
        if [ -n "$pi_tarball" ] && [ -f "$pi_tarball" ]; then
            rm -f -- "$pi_tarball"
        fi
        if [ -n "$pi_digest_file" ] && [ -f "$pi_digest_file" ]; then
            rm -f -- "$pi_digest_file"
        fi
        rmdir "$pi_tmp_dir" 2>/dev/null || true
    }
    trap pi_cleanup EXIT
    if [ -f "$pi_cached_tarball" ]; then
        pi_tarball="$pi_cached_tarball"
    else
        pi_pack_name="$(sy_setup download -- npm pack --ignore-scripts --pack-destination "$pi_tmp_dir" "$PI_PACKAGE@$PI_VERSION" | tail -n 1)" ||
            pi_fail "could not acquire the reviewed Pi package $PI_PACKAGE@$PI_VERSION"
        case "$pi_pack_name" in
            *[!A-Za-z0-9._-]*|'') pi_fail "the reviewed Pi package did not produce a bounded tarball" ;;
            *.tgz) pi_tarball="$pi_tmp_dir/$pi_pack_name" ;;
            *) pi_fail "the reviewed Pi package did not produce a bounded tarball" ;;
        esac
    fi
    [ -f "$pi_tarball" ] || pi_fail "the reviewed Pi package tarball is unavailable"
    pi_digest_file="$pi_tmp_dir/digest.bin"
    if [ -z "$PI_INTEGRITY" ]; then
        PI_INTEGRITY="$(sy_setup lookup -- npm view "$PI_PACKAGE@$PI_VERSION" dist.integrity)" ||
            pi_fail "cannot read the selected package integrity; saved version is unchanged"
        [[ "$PI_INTEGRITY" =~ ^sha512-[A-Za-z0-9+/]+=*$ ]] ||
            pi_fail "the selected package has no supported integrity value; saved version is unchanged"
    fi
    sy_setup integrity -- openssl dgst -sha512 -binary "$pi_tarball" > "$pi_digest_file" ||
        pi_fail "cannot verify the reviewed Pi package integrity"
    pi_actual_integrity="sha512-$(openssl base64 -A -in "$pi_digest_file" 2>/dev/null)" ||
        pi_fail "cannot verify the reviewed Pi package integrity"
    if [ "$pi_actual_integrity" != "$PI_INTEGRITY" ]; then
        rm -f -- "$pi_tarball"
        pi_fail "Pi package integrity differs from the reviewed pin; refusing installation. The invalid cached package was removed; retry reacquires it"
    fi
    if [ "$pi_tarball" != "$pi_cached_tarball" ]; then
        mv -- "$pi_tarball" "$pi_cached_tarball"
    fi
    pi_tarball=""

    sy_setup install -- npm install --global --prefix "$pi_prefix" --engine-strict --ignore-scripts "$pi_cached_tarball" >/dev/null ||
        pi_fail "could not install Pi $PI_VERSION; check its Node engine requirement and the selected runtime, then verify or rollback an exact version"
    sy_setup readiness
    pi_identity_is_healthy ||
        pi_fail "Pi installation identity or executable verification failed"
fi

sy_harness_finish

sy_setup gateway
pi_path_is_safe "$HOME/.safeyolo" || pi_fail "unsafe SafeYolo baseline path"
pi_validate_dir "$HOME/.safeyolo" || pi_fail "unsafe SafeYolo baseline directory"
pi_baseline="$HOME/.safeyolo/AGENTS.md"
if [ -L "$pi_baseline" ] ||
   { [ -e "$pi_baseline" ] && [ ! -f "$pi_baseline" ]; }; then
    pi_fail "unsafe SafeYolo baseline path"
fi

pi_skills="$HOME/.pi/agent/skills"
pi_path_is_safe "$HOME/.pi" || pi_fail "unsafe Pi state parent path"
pi_path_is_safe "$HOME/.pi/agent" || pi_fail "unsafe Pi agent state path"
pi_path_is_safe "$pi_skills" || pi_fail "unsafe Pi skill path"
pi_validate_dir "$HOME/.pi" || pi_fail "unsafe Pi state parent directory"
pi_validate_dir "$HOME/.pi/agent" || pi_fail "unsafe Pi agent state directory"
pi_validate_dir "$pi_skills" || pi_fail "unsafe Pi skill directory"
for pi_state_file in auth.json settings.json models.json; do
    pi_validate_optional_file "$HOME/.pi/agent/$pi_state_file" ||
        pi_fail "unsafe Pi agent state file"
done

# Gateway selection is an explicit action. Other Pi arguments retain their
# native meaning, including --provider, --model and structured modes.
case "${1:-}" in
    --gateway|--gateway-*)
        if [ "$1" = --gateway ]; then shift; fi
        exec node "$HOME/.safeyolo/pi-gateway.mjs" configure "$@"
        ;;
esac
if [ "$#" -eq 0 ] && [ -t 0 ] && [ -t 2 ]; then
    node "$HOME/.safeyolo/pi-gateway.mjs" offer
fi
pi_skill="$pi_skills/safeyolo"
if [ ! -L "$pi_skill" ] || [ "$(readlink "$pi_skill")" != "/safeyolo/skills/safeyolo" ]; then
    pi_fail "SafeYolo Pi skill link is missing or unsafe"
fi

args=(--approve)
pi_state="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
if [ -f "$pi_state/settings.json" ] && grep -q '"defaultProvider"[[:space:]]*:[[:space:]]*"safeyolo-' "$pi_state/settings.json"; then
    pi_selection=()
    while IFS= read -r -d '' pi_field; do
        pi_selection+=("$pi_field")
    done < <(node "$HOME/.safeyolo/pi-gateway.mjs" selection "$@")
    [ "${#pi_selection[@]}" -eq 2 ] || pi_fail "saved Pi gateway selection could not be read; run --gateway to repair it"
    if [ -n "${pi_selection[0]}" ]; then
        args+=(--provider "${pi_selection[0]}" --model "${pi_selection[1]}")
    fi
fi
if [ -f "$pi_baseline" ]; then
    args+=(--append-system-prompt "$(cat "$pi_baseline")")
fi

sy_setup ready
exec "$pi_bin" "${args[@]}" "$@"
EOF
install -m 0755 "$pi_launcher_tmp" "$AGENT_HOME/.safeyolo-interactive-command"
if [ "${SAFEYOLO_PI_COORD_SUPERVISOR:-0}" = "1" ]; then
    "$coord_host" supervised-launcher "$pi_launcher_tmp" pi
fi
chmod 700 "$pi_launcher_tmp"
pi_validate_launcher_destination ||
    pi_fail "unsafe existing Pi launcher; refusing to replace it"
mv -f -- "$pi_launcher_tmp" "$AGENT_HOME/.safeyolo-command" ||
    pi_fail "could not atomically publish the Pi launcher"
pi_launcher_tmp=""

echo "pi-host-setup: $SAFEYOLO_AGENT_NAME command staged at $AGENT_HOME; client readiness is not yet observed"
