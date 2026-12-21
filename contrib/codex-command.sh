#!/usr/bin/env bash
set -e

export CODEX_HOME="$HOME/.codex"
# Do not rely on a login shell or BASH_ENV here. Linux launches this file
# through runsc exec, and /etc/environment may have reset PATH before this
# child shell starts. Keep mise's persistent per-agent layout explicit so a
# tool installed below is immediately executable in this same process.
export MISE_DATA_DIR="${MISE_DATA_DIR:-$HOME/.mise}"
export MISE_CONFIG_DIR="${MISE_CONFIG_DIR:-$HOME/.mise}"
export MISE_CACHE_DIR="${MISE_CACHE_DIR:-$HOME/.mise/cache}"
export MISE_OVERRIDE_CONFIG_FILENAMES="/etc/safeyolo/mise-project-config-disabled.toml"
export MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES="none"
export PATH="$HOME/.local/bin:$MISE_DATA_DIR/shims:${PATH}"

# shellcheck source=lib/harness-version.sh
. "$HOME/.safeyolo/harness-version.sh"
if [ -f /etc/alpine-release ] && [ -n "${SAFEYOLO_CODEX_NPM_PACKAGE:-}" ]; then
    SAFEYOLO_CODEX_NPM_SPEC="npm:$SAFEYOLO_CODEX_NPM_PACKAGE"
fi
sy_harness_initialize codex "$@"

sy_setup() {
    "$HOME/.safeyolo/safeyolo-coord" client-setup codex "$@"
}
sy_setup runtime

if [ "$SY_HARNESS_ROUTE" = native ]; then
    sy_spec="$SAFEYOLO_CODEX_NATIVE_SPEC"
    sy_expected="$SY_HARNESS_VERSION"
    sy_root=""
    if [ "$SY_HARNESS_SOURCE" != reviewed_default ] || [ -n "${MISE_INSTALLS_DIR:-}" ] ||
       [ -d "$MISE_DATA_DIR/installs/github-openai-codex" ] ||
       [ -d "$MISE_DATA_DIR/installs/aqua-openai-codex" ]; then
        sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
    fi
    sy_native_ready() {
        [ -n "$sy_root" ] &&
        [ -x "$sy_root/bin/codex-code-mode-host" ] &&
        [ -d "$sy_root/codex-resources" ] &&
        "$sy_root/codex-path/rg" --version >/dev/null 2>&1 &&
        sy_native_version="$("$sy_root/bin/codex" --version 2>/dev/null)" &&
        [ "${sy_native_version##* }" = "$sy_expected" ]
    }
    if ! sy_native_ready; then
        sy_import="$HOME/.safeyolo/codex-package"
        sy_arch="$(uname -m)"
        case "$sy_arch" in arm64) sy_arch=aarch64;; amd64) sy_arch=x86_64;; esac
        sy_platform=unknown-linux-musl
        if [ "$(uname -s)" = Darwin ]; then sy_platform=apple-darwin; fi
        sy_imported=0
        if [ "$SY_HARNESS_SOURCE" = reviewed_default ] &&
           [ "${SAFEYOLO_MIN_RELEASE_AGE:-24h}" = 24h ] &&
           [ -f "$sy_import/version" ] && [ -f "$sy_import/target" ] &&
           [ "$(cat "$sy_import/version")" = "$sy_expected" ] &&
           [ "$(cat "$sy_import/target")" = "${sy_arch}-${sy_platform}" ]; then
            sy_root="$sy_import/payload"
            if sy_native_ready; then
                sy_setup download-install -- mise link --force "$sy_spec" "$sy_root" >/dev/null
                sy_imported=1
            fi
        fi
        if [ "$sy_imported" = 0 ]; then
            echo "SafeYolo: downloading or repairing native Codex $sy_expected and its companion tools." >&2
            export MISE_MINIMUM_RELEASE_AGE="${SAFEYOLO_MIN_RELEASE_AGE:-24h}"
            if ! mise settings get minimum_release_age >/dev/null 2>&1; then
                echo "mise cannot apply minimum_release_age=$MISE_MINIMUM_RELEASE_AGE; no delayed-deployment protection on this build" >&2
            fi
            if [ "$SY_HARNESS_SOURCE" = reviewed_default ] && [ "$MISE_MINIMUM_RELEASE_AGE" != 24h ]; then
                # Exact installs can bypass mise's age resolver. Resolve this
                # pin as a prefix, then require the same reviewed version.
                sy_eligible="$(sy_setup lookup -- mise latest "${sy_spec%@*}@prefix:$sy_expected")" || sy_eligible=""
                [ "$sy_eligible" = "$sy_expected" ] || {
                    echo "codex-host-setup: reviewed Codex $sy_expected is unavailable under minimum_release_age=$MISE_MINIMUM_RELEASE_AGE; the selection is unchanged" >&2
                    exit 1
                }
            fi
            sy_setup download-install -- mise install --force "$sy_spec" >/dev/null
            sy_setup readiness
            sy_root="$(mise where "$sy_spec")"
            if ! sy_native_ready; then
                echo "codex-host-setup: native Codex package, version or companion tools are incomplete (expected $sy_expected); use --safeyolo-version verify or rollback VERSION" >&2
                exit 1
            fi
        fi
    fi
    export PATH="$sy_root/bin:$sy_root/codex-path:$PATH"
    echo "codex-host-setup: codex $sy_expected ($SY_HARNESS_SOURCE)" >&2
else
# Either legacy npm override supplies the default for the other platform.
: "${SAFEYOLO_CODEX_NODE_SPEC:=node@22}"
: "${SAFEYOLO_CODEX_NPM_SPEC:=npm:${SAFEYOLO_CODEX_NPM_PACKAGE:-@openai/codex@latest}}"
: "${SAFEYOLO_CODEX_NPM_PACKAGE:=${SAFEYOLO_CODEX_NPM_SPEC#npm:}}"
# --- version policy ---------------------------------------------------------
# Delayed deployment: do not pick up a release published minutes ago. Newer
# mise applies minimum_release_age to transitive npm dependencies too.
# Probe with the requested value: an unset supported setting also makes
# `settings get` fail.
: "${SAFEYOLO_MIN_RELEASE_AGE:=24h}"
sy_alpine=0
if [ -f /etc/alpine-release ]; then sy_alpine=1; fi
if [ "$sy_alpine" = 1 ]; then
    # Retained mise config may still select a downloadable Node. Use apk's
    # runtime for this launch and its npm backend without changing that config.
    export MISE_DISABLE_TOOLS="${MISE_DISABLE_TOOLS:+$MISE_DISABLE_TOOLS,}node" # DOC: contrib/HOST_SCRIPT_GUIDE.md
fi
if MISE_MINIMUM_RELEASE_AGE="$SAFEYOLO_MIN_RELEASE_AGE" \
     mise settings get minimum_release_age >/dev/null 2>&1; then
    export MISE_MINIMUM_RELEASE_AGE="$SAFEYOLO_MIN_RELEASE_AGE"
else
    echo "codex-host-setup: mise cannot apply minimum_release_age=$SAFEYOLO_MIN_RELEASE_AGE;" \
         "no delayed-deployment protection on this build" >&2
fi

sy_spec="$SAFEYOLO_CODEX_NPM_SPEC"
if [ "$sy_alpine" = 1 ]; then sy_spec="npm:$SAFEYOLO_CODEX_NPM_PACKAGE"; fi
sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
if [ -n "$sy_root" ]; then export PATH="$sy_root/node_modules/.bin:$sy_root/bin:$sy_root:$PATH"; fi

# Validate an existing command as well as its absence: the CLI is an npm
# wrapper plus a platform-native optional dependency, so the launcher can
# survive while the native binary does not (mise declining npm lifecycle
# scripts, or macOS Gatekeeper trashing the vendored Mach-O over a revoked
# signing cert). `command -v` alone still succeeds in that state and the
# install below is skipped, leaving the agent permanently unable to launch.
if ! command -v codex >/dev/null 2>&1 ||
   [ "$(codex --version 2>/dev/null | tail -1)" != "codex-cli $SY_HARNESS_VERSION" ]; then
    sy_target=""
    if [ "$sy_alpine" = 1 ]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
            sy_setup runtime -- sudo -n apk add nodejs npm >/dev/null
        fi
    else
        sy_setup runtime -- mise use -g "$SAFEYOLO_CODEX_NODE_SPEC" >/dev/null
    fi
    # Installing does not change the saved harness selection. Verification
    # must succeed before the explicit version command commits that choice.
    sy_target="$SY_HARNESS_VERSION"
    sy_setup download-install -- mise install --force "$sy_spec" >/dev/null
    sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
    if [ -n "$sy_root" ]; then export PATH="$sy_root/node_modules/.bin:$sy_root/bin:$sy_root:$PATH"; fi
    # Optional native dependencies can fail without failing npm installation.
    # Check the reached executable before either ordinary or supervised use.
    sy_repaired="$(codex --version 2>/dev/null)" || {
        echo "codex-host-setup: installation of $sy_spec left Codex unavailable;" \
             "check the package/native payload and installer diagnostics" >&2
        exit 1
    }
    if [ "${sy_repaired##* }" != "$sy_target" ]; then
        echo "codex-host-setup: expected Codex $sy_target after installing $sy_spec," \
             "but got $sy_repaired; check the selected package/native payload and PATH" >&2
        exit 1
    fi
fi

echo "codex-host-setup: codex $SY_HARNESS_VERSION ($SY_HARNESS_SOURCE)" >&2

fi

sy_harness_finish

# Codex has no dedicated append-system-prompt flag, but its generic config
# override supports developer_instructions. Encode the Markdown as a TOML basic
# string without depending on jq/python inside custom rootfs images.
toml_string_from_file() {
    local value
    value="$(cat "$1")"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\b'/\\b}"
    value="${value//$'\f'/\\f}"
    value="${value//$'\t'/\\t}"
    value="${value//$'\r'/\\r}"
    value="${value//$'\n'/\\n}"
    printf '"%s"' "$value"
}

args=(-s danger-full-access -a never)
supervised_args=(--dangerously-bypass-approvals-and-sandbox)
if [ -f "$HOME/.safeyolo/AGENTS.md" ]; then
    args+=(-c "developer_instructions=$(toml_string_from_file "$HOME/.safeyolo/AGENTS.md")")
    supervised_args+=(-c "developer_instructions=$(toml_string_from_file "$HOME/.safeyolo/AGENTS.md")")
fi

sy_setup gateway
exec "$HOME/.safeyolo/safeyolo-coord" client-exec codex -- codex "${args[@]}" "$@"
