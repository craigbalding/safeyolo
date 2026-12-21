#!/usr/bin/env bash
# SafeYolo host setup script for Claude Code.
#
# Runs on the host (macOS or Linux), as you, when native `agent create
# <name> --workspace <folder> --host-script contrib/claude-host-setup.sh` is
# invoked. Stages host auth + user extensions into the agent's
# persistent home, and writes the foreground command that installs claude-code
# on first boot and runs it nag-free thereafter.
#
# See contrib/HOST_SCRIPT_GUIDE.md for the contract.

set -euo pipefail
umask 077
umask 077

: "${SAFEYOLO_AGENT_NAME:?run via agent create/configure --host-script (see HOST_SCRIPT_GUIDE.md)}"
: "${SAFEYOLO_AGENT_HOME:?run via agent create/configure --host-script (see HOST_SCRIPT_GUIDE.md)}"

AGENT_HOME="$SAFEYOLO_AGENT_HOME"
mkdir -p "$AGENT_HOME"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=lib/stage-safeyolo-context.sh
. "$SCRIPT_DIR/lib/stage-safeyolo-context.sh"
# shellcheck source=lib/stage-coord-native.sh
. "$SCRIPT_DIR/lib/stage-coord-native.sh"
stage_coord_native "$AGENT_HOME"
if [ "${SAFEYOLO_CLAUDE_COPY_HOST_STATE:-1}" = 1 ]; then
    "$coord_host" claude-state "$AGENT_HOME" "$HOME"
else
    "$coord_host" claude-state "$AGENT_HOME"
fi

# --- 1. Stage host Claude state (best-effort) ---------------------------------
# Credentials + settings are the core "identity + prefs" bucket. User-authored
# extensions (plugins, commands, agents, skills) are copied so the user's
# curated setup is available inside the sandbox. Everything else in ~/.claude/
# (projects, sessions, history.jsonl, file-history, paste-cache, plans,
# backups, session-env, shell-snapshots, statsig, cache, debug) is deliberately
# NOT staged -- those are session-scope and would leak transcripts cross-agent.

# --- 2. Stage SafeYolo baseline + shared skills -----------------------------
# Keep SafeYolo's always-on baseline outside .claude/ so it cannot shadow the
# user's CLAUDE.md. Link the shared on-demand skills into Claude's native path.
stage_safeyolo_context "$AGENT_HOME" claude

if [ "${SAFEYOLO_CLAUDE_COORD_SUPERVISOR:-0}" = "1" ]; then
    "$coord_host" factory-stage \
        "$AGENT_HOME/.safeyolo/coord-supervisor.json" \
        "$AGENT_HOME/.safeyolo/AGENTS.md" \
        "$SAFEYOLO_AGENT_NAME" "$SAFEYOLO_FACTORY_SNAPSHOT" "$SAFEYOLO_FACTORY_ROLE" claude
fi

# --- 3. Write the foreground command -----------------------------------------
# Installs Claude's native release on first run and repairs an incomplete
# installation on subsequent runs. Explicit npm selections retain the legacy
# Node route. Appends the SafeYolo agent
# baseline as system context. Detailed operations remain in the on-demand
# safeyolo skill. Any args after `safeyolo agent start <name> -- ...`
# come through as "$@".

cat > "$AGENT_HOME/.safeyolo-command" <<'EOF'
#!/usr/bin/env bash
set -e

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
if [ -f /etc/alpine-release ] && [ -n "${SAFEYOLO_CLAUDE_NPM_PACKAGE:-}" ]; then
    SAFEYOLO_CLAUDE_NPM_SPEC="npm:$SAFEYOLO_CLAUDE_NPM_PACKAGE"
fi
sy_harness_initialize claude "$@"

sy_setup() {
    "$HOME/.safeyolo/safeyolo-coord" client-setup claude "$@"
}
sy_setup runtime

if [ "$SY_HARNESS_ROUTE" = native ]; then
    sy_spec="$SAFEYOLO_CLAUDE_NATIVE_SPEC"
    sy_expected="$SY_HARNESS_VERSION"
    sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
    sy_running=""
    if [ -n "$sy_root" ]; then sy_running="$("$sy_root/claude" --version 2>/dev/null)" || sy_running=""; fi
    if [ -z "$sy_root" ] || [ "${sy_running%% *}" != "$sy_expected" ]; then
        echo "SafeYolo: downloading or repairing native Claude Code $sy_expected." >&2
        export MISE_MINIMUM_RELEASE_AGE="${SAFEYOLO_MIN_RELEASE_AGE:-24h}"
        if ! mise settings get minimum_release_age >/dev/null 2>&1; then
            echo "mise cannot apply minimum_release_age=$MISE_MINIMUM_RELEASE_AGE; no delayed-deployment protection on this build" >&2
        fi
        sy_setup download-install -- mise install --force "$sy_spec" >/dev/null
        sy_setup readiness
        sy_root="$(mise where "$sy_spec")"
        sy_running="$("$sy_root/claude" --version)" || sy_running=""
        if [ "${sy_running%% *}" != "$sy_expected" ]; then
            echo "claude-host-setup: native Claude Code installation is incomplete (expected $sy_expected); use --safeyolo-version verify or rollback VERSION" >&2
            exit 1
        fi
    fi
    export PATH="$sy_root:$PATH"
    export DISABLE_AUTOUPDATER="${DISABLE_AUTOUPDATER:-1}"
    echo "claude-host-setup: claude $sy_expected ($SY_HARNESS_SOURCE)" >&2
else
# Explicit legacy npm selections keep their existing installation behavior.
: "${SAFEYOLO_CLAUDE_NODE_SPEC:=node@22}"
: "${SAFEYOLO_CLAUDE_NPM_SPEC:=npm:@anthropic-ai/claude-code@latest}"
: "${SAFEYOLO_CLAUDE_NPM_PACKAGE:=@anthropic-ai/claude-code@latest}"

# --- version policy ---------------------------------------------------------
# Delayed deployment: do not pick up a release published minutes ago. Newer
# mise applies min_release_age to transitive npm dependencies too, which is
# the protection we want. Older mise does not have the setting at all, so
# verify that it took rather than assuming the default is there.
: "${SAFEYOLO_MIN_RELEASE_AGE:=24h}"
if mise settings get min_release_age >/dev/null 2>&1; then
    export MISE_MIN_RELEASE_AGE="$SAFEYOLO_MIN_RELEASE_AGE"
else
    echo "claude-host-setup: mise has no min_release_age setting;" \
         "no delayed-deployment protection on this build" >&2
fi

# Reuse the exact selection during repair. Remote discovery belongs to check.
sy_target="$SY_HARNESS_VERSION"
sy_spec="$SAFEYOLO_CLAUDE_NPM_SPEC"
sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
if [ -n "$sy_root" ]; then export PATH="$sy_root/node_modules/.bin:$sy_root/bin:$sy_root:$PATH"; fi

# First-boot install. Tool installs live under persistent /home/agent. Validate
# an existing command as well: mise 2026.7.12+ downloads npm optional
# dependencies but denies lifecycle scripts by default, so Claude's placeholder
# launcher can exist even though its postinstall did not place the native
# binary.
if ! command -v claude >/dev/null 2>&1 ||
   [ "$(claude --version 2>/dev/null | cut -d ' ' -f 1)" != "$SY_HARNESS_VERSION" ]; then
    echo "SafeYolo: downloading or repairing Claude Code and its required tools (first use can take several minutes)." >&2
    if [ -f /etc/alpine-release ]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
            sy_setup runtime -- sudo -n apk add nodejs npm >/dev/null
        fi
        sy_setup download-install -- npm install --global --prefix /home/agent/.local "$SAFEYOLO_CLAUDE_NPM_PACKAGE" >/dev/null
    else
        # A fresh legacy npm install uses mise's embedded npm installer, which
        # can acquire Claude while Node downloads. Keep configured installs,
        # overrides and prepared tools in their existing order. A failed
        # capability lookup also uses that order.
        sy_node_pid=""
        if [ "$SAFEYOLO_CLAUDE_NODE_SPEC" = node@22 ] &&
           [ "$SY_HARNESS_REQUEST" = npm:@anthropic-ai/claude-code@latest ] &&
           sy_configs="$(mise config ls --no-header 2>/dev/null)" &&
           [ -z "$sy_configs" ] &&
           sy_installed_node="$(mise ls --installed --no-header node 2>/dev/null)" &&
           [ -z "$sy_installed_node" ] &&
           [ "$(mise settings get npm.package_manager 2>/dev/null)" = auto ] &&
           [ "$(mise settings get npm.shell_out 2>/dev/null)" = false ] &&
           [ "$(mise settings get raw 2>/dev/null)" = false ]; then
            sy_setup runtime -- mise install "$SAFEYOLO_CLAUDE_NODE_SPEC" >/dev/null &
            sy_node_pid=$!
            # Reap our acquisition on any early exit. Leave mise's verified
            # downloads and completed installs available to a later retry.
            trap 'wait "$sy_node_pid" || :' EXIT
        else
            sy_setup runtime -- mise use -g "$SAFEYOLO_CLAUDE_NODE_SPEC" >/dev/null
        fi
        sy_tool="${SAFEYOLO_CLAUDE_NPM_SPEC%@*}"
        sy_target="$SY_HARNESS_VERSION"
        sy_spec="${sy_tool}@${sy_target}"
        if [ -n "$sy_node_pid" ]; then
            sy_install_status=0
            sy_setup download-install -- mise install --force "$sy_spec" >/dev/null || sy_install_status=$?
            wait "$sy_node_pid" || sy_install_status=$?
            trap - EXIT
            [ "$sy_install_status" -eq 0 ] || exit "$sy_install_status"
            sy_setup runtime -- mise use -g "$SAFEYOLO_CLAUDE_NODE_SPEC" >/dev/null
        else
            sy_setup download-install -- mise install --force "$sy_spec" >/dev/null
        fi

        sy_root="$(mise where "$sy_spec" 2>/dev/null)" || sy_root=""
        if [ -n "$sy_root" ]; then export PATH="$sy_root/node_modules/.bin:$sy_root/bin:$sy_root:$PATH"; fi

        # Claude Code 2.1.235+ ships a small npm wrapper and a platform-native
        # optional dependency. New mise releases intentionally skip npm
        # lifecycle scripts unless approved. Run only Claude's reviewed
        # postinstall explicitly, and only when the installed launcher is still
        # the placeholder. This also repairs installs left broken by an earlier
        # SafeYolo run.
        if ! claude --version >/dev/null 2>&1; then
            claude_install_dir="$(mise where "$sy_spec")"
            claude_package="${SAFEYOLO_CLAUDE_NPM_PACKAGE%@*}"
            claude_postinstall=""
            for candidate in \
                "$claude_install_dir/node_modules/$claude_package/install.cjs" \
                "$claude_install_dir/lib/node_modules/$claude_package/install.cjs"
            do
                if [ -f "$candidate" ]; then
                    claude_postinstall="$candidate"
                    break
                fi
            done
            if [ -n "$claude_postinstall" ]; then
                sy_setup runtime -- mise exec "$SAFEYOLO_CLAUDE_NODE_SPEC" -- node "$claude_postinstall" >/dev/null
                sy_setup download-install -- mise reshim >/dev/null
            else
                echo "claude-host-setup: could not locate Claude Code postinstall under $claude_install_dir" >&2
            fi
        fi
    fi
fi

if ! command -v claude >/dev/null 2>&1 ||
   [ "$(claude --version 2>/dev/null | cut -d ' ' -f 1)" != "$SY_HARNESS_VERSION" ]; then
    echo "claude-host-setup: Claude Code installation is incomplete" >&2
    exit 1
fi

echo "claude-host-setup: claude $SY_HARNESS_VERSION ($SY_HARNESS_SOURCE)" >&2

fi

sy_harness_finish

# Authentication can still require Claude's supported interactive login.
echo "SafeYolo: Claude Code is installed; opening the session. Sign in if Claude asks." >&2

# Inject SafeYolo agent guide as system context (non-fatal if missing).
args=(--dangerously-skip-permissions)
if [ -n "${SAFEYOLO_LAB_STARTUP_FILE:-}" ]; then
    # The Lab runner combines the baseline, startup instructions and objective.
    args+=(--append-system-prompt-file "$SAFEYOLO_LAB_STARTUP_FILE")
elif [ -f "$HOME/.safeyolo/AGENTS.md" ]; then
    args+=(--append-system-prompt "$(cat "$HOME/.safeyolo/AGENTS.md")")
fi

sy_setup gateway
exec "$HOME/.safeyolo/safeyolo-coord" client-exec claude -- claude "${args[@]}" "$@"
EOF
chmod +x "$AGENT_HOME/.safeyolo-command"
install -m 0755 "$AGENT_HOME/.safeyolo-command" "$AGENT_HOME/.safeyolo-interactive-command"

if [ "${SAFEYOLO_CLAUDE_COORD_SUPERVISOR:-0}" = "1" ]; then
    "$coord_host" supervised-launcher "$AGENT_HOME/.safeyolo-command" claude
fi

# --- 6. Stage and register the coord MCP server ------------------------------
# Reuse the checked runtime staged before Claude state and shared context.
stage_coord_mcp "$AGENT_HOME" claude

echo "claude-host-setup: $SAFEYOLO_AGENT_NAME ready at $AGENT_HOME"
