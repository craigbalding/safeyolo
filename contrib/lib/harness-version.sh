#!/usr/bin/env bash
# Guest-side version selection for the three shipped setup adapters.
# Choices use the agent's existing global mise configuration. Installers and
# session state remain owned by the individual adapters.

sy_harness_fail() {
    echo "$SY_HARNESS: $*" >&2
    exit 1
}

sy_harness_exact_version() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[[:alnum:].-]+)?(\+[[:alnum:].-]+)?$ ]]
}

sy_harness_mise_version() {
    local version=""
    # mise supports both tools.NAME = "VERSION" and a table with version and
    # backend options. Keep that parsing with mise, including quoted names.
    version="$(mise config get --global "tools.\"$1\".version" 2>/dev/null)" || version=""
    if [ -z "$version" ]; then version="$(mise config get --global "tools.\"$1\"" 2>/dev/null)" || version=""; fi
    printf '%s' "$version"
}

sy_harness_json_string() {
    local text="$1"
    text="${text//\\/\\\\}"
    text="${text//\"/\\\"}"
    text="${text//$'\n'/\\n}"
    text="${text//$'\r'/\\r}"
    text="${text//$'\t'/\\t}"
    text="${text//$'\b'/\\b}"
    text="${text//$'\f'/\\f}"
    printf '"%s"' "$text"
}

sy_harness_status() {
    local installed="" root="" health=unavailable
    if [ "$SY_HARNESS" = pi ]; then
        root="${SAFEYOLO_PI_PREFIX:-$HOME/.local}"
        if command -v node >/dev/null 2>&1 && [ -f "$root/lib/node_modules/$SY_HARNESS_TOOL/package.json" ]; then
            installed="$(node -e 'const p=require(process.argv[1]); if(p.name!==process.argv[2])process.exit(1); process.stdout.write(p.version);' \
                "$root/lib/node_modules/$SY_HARNESS_TOOL/package.json" "$SY_HARNESS_TOOL" 2>/dev/null)" || installed=""
        fi
        if [ -n "$installed" ] && "$root/bin/pi" --version >/dev/null 2>&1; then health=observed; fi
    else
        local known_install=""
        known_install="$(mise latest --installed "$SY_HARNESS_SPEC" 2>/dev/null)" || known_install=""
        if [ -n "$known_install" ]; then root="$(mise where "$SY_HARNESS_SPEC" 2>/dev/null)" || root=""; fi
        if [ -n "$root" ]; then
            local binary="$root/$SY_HARNESS"
            if [ "$SY_HARNESS" = codex ] || [ "$SY_HARNESS_ROUTE" = npm ]; then binary="$root/bin/$SY_HARNESS"; fi
            if [ "$SY_HARNESS_ROUTE" = npm ] && [ ! -x "$binary" ]; then binary="$root/node_modules/.bin/$SY_HARNESS"; fi
            installed="$("$binary" --version 2>/dev/null)" || installed=""
            if [ "$SY_HARNESS" = codex ]; then installed="${installed##* }"; else installed="${installed%% *}"; fi
            if [ -n "$installed" ]; then health=observed; fi
            if [ "$SY_HARNESS" = codex ] && [ "$SY_HARNESS_ROUTE" = native ] &&
               { [ ! -x "$root/bin/codex-code-mode-host" ] || [ ! -d "$root/codex-resources" ] ||
                 ! "$root/codex-path/rg" --version >/dev/null 2>&1; }; then health=incomplete; fi
        elif [ "$SY_HARNESS_ROUTE" = npm ] && [ -x "$HOME/.local/bin/$SY_HARNESS" ]; then
            installed="$("$HOME/.local/bin/$SY_HARNESS" --version 2>/dev/null)" || installed=""
            if [ "$SY_HARNESS" = codex ]; then installed="${installed##* }"; else installed="${installed%% *}"; fi
            if [ -n "$installed" ]; then health=observed; fi
        fi
    fi
    if [ "$health" = observed ]; then
        if [ "$installed" = "$SY_HARNESS_VERSION" ]; then health=ready; else health=drift; fi
    fi
    SY_HARNESS_INSTALLED="$installed"
    SY_HARNESS_HEALTH="$health"
    if [ "$SY_HARNESS_JSON" = 1 ]; then
        printf '{"harness":'; sy_harness_json_string "$SY_HARNESS"
        printf ',"selected":'; sy_harness_json_string "$SY_HARNESS_VERSION"
        printf ',"selection_source":'; sy_harness_json_string "$SY_HARNESS_SOURCE"
        printf ',"spec":'; sy_harness_json_string "$SY_HARNESS_SPEC"
        printf ',"reviewed_default":'; sy_harness_json_string "$SY_HARNESS_DEFAULT"
        printf ',"installed":'; sy_harness_json_string "$installed"
        printf ',"health":'; sy_harness_json_string "$health"
        printf ',"available":'; sy_harness_json_string "${SY_HARNESS_AVAILABLE:-}"
        printf ',"availability":'; sy_harness_json_string "${SY_HARNESS_AVAILABILITY:-not_checked}"
        printf ',"available_checked_at":'; sy_harness_json_string "${SY_HARNESS_CHECKED_AT:-}"
        printf '}\n'
    else
        printf '%s: selected %s (%s); installed %s; %s\n' "$SY_HARNESS" "$SY_HARNESS_VERSION" \
            "$SY_HARNESS_SOURCE" "${installed:-unknown}" "$health"
        printf 'Reviewed default: %s. Available upstream: %s (%s).\n' "$SY_HARNESS_DEFAULT" \
            "${SY_HARNESS_AVAILABLE:-unknown}" "${SY_HARNESS_AVAILABILITY:-not_checked}"
        if [ -n "${SY_HARNESS_CHECKED_AT:-}" ]; then printf 'Availability checked at %s.\n' "$SY_HARNESS_CHECKED_AT"; fi
    fi
}

sy_harness_initialize() {
    SY_HARNESS="$1"
    SY_HARNESS_ACTION=launch
    SY_HARNESS_JSON=0
    SY_HARNESS_SOURCE=reviewed_default
    local explicit="" saved="" tool_selection="" request=""
    case "$SY_HARNESS" in
        codex)
            SY_HARNESS_DEFAULT=0.163.0
            SY_HARNESS_TOOL=aqua:openai/codex
            SY_HARNESS_KEY=SAFEYOLO_HARNESS_CODEX
            if [ -n "${SAFEYOLO_CODEX_NPM_SPEC:-}${SAFEYOLO_CODEX_NPM_PACKAGE:-}" ]; then
                explicit="${SAFEYOLO_CODEX_NPM_SPEC:-npm:$SAFEYOLO_CODEX_NPM_PACKAGE}"
            else explicit="${SAFEYOLO_CODEX_NATIVE_SPEC:-}"; fi ;;
        claude)
            SY_HARNESS_DEFAULT=2.1.306
            SY_HARNESS_TOOL=aqua:anthropics/claude-code
            SY_HARNESS_KEY=SAFEYOLO_HARNESS_CLAUDE
            if [ -n "${SAFEYOLO_CLAUDE_NPM_SPEC:-}${SAFEYOLO_CLAUDE_NPM_PACKAGE:-}" ]; then
                explicit="${SAFEYOLO_CLAUDE_NPM_SPEC:-npm:$SAFEYOLO_CLAUDE_NPM_PACKAGE}"
            else explicit="${SAFEYOLO_CLAUDE_NATIVE_SPEC:-}"; fi ;;
        pi)
            SY_HARNESS_DEFAULT=1.10.0
            SY_HARNESS_TOOL=@earendil-works/pi-coding-agent
            SY_HARNESS_KEY=SAFEYOLO_HARNESS_PI ;;
    esac
    SY_HARNESS_SPEC="$SY_HARNESS_TOOL@$SY_HARNESS_DEFAULT"
    local codex_default_tool=""
    if [ "$SY_HARNESS" = codex ]; then
        local arch platform=unknown-linux-musl
        arch="$(uname -m)"
        case "$arch" in arm64) arch=aarch64;; amd64) arch=x86_64;; esac
        if [ "$(uname -s)" = Darwin ]; then platform=apple-darwin; fi
        codex_default_tool="github:openai/codex[asset_pattern=codex-package-${arch}-${platform}.tar.zst,version_prefix=rust-v,bin_path=bin]"
        SY_HARNESS_SPEC="$codex_default_tool@$SY_HARNESS_DEFAULT"
    fi
    # Validate the existing file before treating an absent key as no choice.
    # No shell code or project mise configuration is evaluated here.
    local config="${MISE_GLOBAL_CONFIG_FILE:-${MISE_CONFIG_FILE:-$MISE_CONFIG_DIR/config.toml}}"
    if [ -e "$config" ] || [ -L "$config" ]; then
        mise config get --global >/dev/null || sy_harness_fail "cannot read the agent's mise configuration; repair it before changing versions"
        saved="$(mise config get --global "env.$SY_HARNESS_KEY" 2>/dev/null)" || saved=""
    fi
    if [ -n "$explicit" ]; then
        SY_HARNESS_SPEC="$explicit"; SY_HARNESS_SOURCE=environment
    elif [ -n "$saved" ]; then
        if [ "$saved" != default ]; then SY_HARNESS_SPEC="$saved"; SY_HARNESS_SOURCE=agent_configuration; fi
    elif [ "$SY_HARNESS" != pi ]; then
        tool_selection="$(sy_harness_mise_version "$SY_HARNESS_TOOL")"
        if [ -z "$tool_selection" ]; then
            tool_selection="$(sy_harness_mise_version "$SY_HARNESS")"
        fi
        if [ -z "$tool_selection" ] && [ "$SY_HARNESS" = codex ]; then
            tool_selection="$(sy_harness_mise_version github:openai/codex)"
            if [ -n "$tool_selection" ]; then SY_HARNESS_TOOL=github:openai/codex; fi
        fi
        if [ -n "$tool_selection" ]; then SY_HARNESS_SPEC="$SY_HARNESS_TOOL@$tool_selection"; SY_HARNESS_SOURCE=mise_selection; fi
    fi
    if [ "${2:-}" = --safeyolo-version ]; then
        [ "$#" -le 5 ] || sy_harness_fail "unexpected version arguments"
        SY_HARNESS_ACTION="${3:-show}"
        request="${4:-}"
        case "$SY_HARNESS_ACTION" in
            show|check|verify|default)
                [ -z "$request" ] || [ "$request" = --json ] || sy_harness_fail "unexpected version argument $request"
                [ "${5:-}" = '' ] || sy_harness_fail "unexpected version arguments" ;;
            select|upgrade|rollback)
                sy_harness_exact_version "$request" || sy_harness_fail "supply an exact release version, for example $SY_HARNESS_DEFAULT"
                [ "${5:-}" = '' ] || [ "${5:-}" = --json ] || sy_harness_fail "unexpected version arguments"
                SY_HARNESS_SPEC="${SY_HARNESS_SPEC%@*}@$request" ;;
            help|--help)
                echo 'Usage: .safeyolo-interactive-command --safeyolo-version show|check|verify|default|select VERSION|upgrade VERSION|rollback VERSION [--json]'
                echo 'show reads local state. check contacts upstream. Changes install and verify before saving for the next launch.'
                exit 0 ;;
            *) sy_harness_fail "unknown version action $SY_HARNESS_ACTION; use --safeyolo-version help" ;;
        esac
        if [ "$request" = --json ] || [ "${5:-}" = --json ]; then SY_HARNESS_JSON=1; fi
        if [ "$SY_HARNESS_ACTION" = default ]; then
            case "$SY_HARNESS" in codex) SY_HARNESS_SPEC="$codex_default_tool@$SY_HARNESS_DEFAULT";;
                claude) SY_HARNESS_SPEC=aqua:anthropics/claude-code@$SY_HARNESS_DEFAULT;;
                pi) SY_HARNESS_SPEC="$SY_HARNESS_TOOL@$SY_HARNESS_DEFAULT";; esac
        fi
    fi
    SY_HARNESS_REQUEST="$SY_HARNESS_SPEC"
    case "$SY_HARNESS_SPEC" in
        npm:@*)
            if [[ "${SY_HARNESS_SPEC#npm:@}" != *@* ]]; then SY_HARNESS_SPEC="$SY_HARNESS_SPEC@latest"; fi ;;
        *@*) ;;
        *) SY_HARNESS_SPEC="$SY_HARNESS_SPEC@latest" ;;
    esac
    SY_HARNESS_TOOL="${SY_HARNESS_SPEC%@*}"
    SY_HARNESS_VERSION="${SY_HARNESS_SPEC##*@}"
    if ! sy_harness_exact_version "$SY_HARNESS_VERSION"; then
        # A retained dynamic spec can reuse an installed release, but cannot
        # discover a different release during launch or repair.
        local requested="$SY_HARNESS_VERSION"
        SY_HARNESS_VERSION="$(mise latest --installed "$SY_HARNESS_SPEC" 2>/dev/null | tail -1)"
        if [ -z "$SY_HARNESS_VERSION" ] && [ "$requested" = latest ]; then
            case "$SY_HARNESS_TOOL" in
                aqua:openai/codex|github:openai/codex*|npm:@openai/codex|aqua:anthropics/claude-code|npm:@anthropic-ai/claude-code)
                    SY_HARNESS_VERSION="$SY_HARNESS_DEFAULT" ;;
            esac
        fi
        sy_harness_exact_version "$SY_HARNESS_VERSION" || sy_harness_fail "cannot resolve the selected installed version; select an exact version"
        SY_HARNESS_SPEC="$SY_HARNESS_TOOL@$SY_HARNESS_VERSION"
    fi
    SY_HARNESS_ROUTE=native
    case "$SY_HARNESS_TOOL" in npm:*) SY_HARNESS_ROUTE=npm;; esac
    if [ "$SY_HARNESS_ACTION" = check ]; then
        SY_HARNESS_CHECKED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        SY_HARNESS_AVAILABILITY=unavailable
        if [ "$SY_HARNESS" = pi ]; then
            SY_HARNESS_AVAILABLE="$(npm view "$SY_HARNESS_TOOL" version 2>/dev/null)" || SY_HARNESS_AVAILABLE=""
        else SY_HARNESS_AVAILABLE="$(mise latest "$SY_HARNESS_TOOL" 2>/dev/null | tail -1)" || SY_HARNESS_AVAILABLE=""; fi
        if sy_harness_exact_version "$SY_HARNESS_AVAILABLE"; then SY_HARNESS_AVAILABILITY=observed; else SY_HARNESS_AVAILABLE=""; fi
    fi
    case "$SY_HARNESS_ACTION" in show|check) sy_harness_status; exit 0;; esac
    case "$SY_HARNESS_ACTION" in select|upgrade|rollback|default)
        echo "$SY_HARNESS: install and verify $SY_HARNESS_SPEC, then save for this agent's next launch. Sessions and settings are retained." >&2
        echo "Package integrity checks identify publisher bytes. This does not qualify a new release for interactive or Coord use. A failed or interrupted change keeps the saved choice; inspect show, then verify or rollback an exact version." >&2 ;;
    esac
    case "$SY_HARNESS_ACTION" in select|upgrade|rollback|default)
        if [ "$SY_HARNESS" = pi ]; then
            echo "Pi needs Node >=22.19.0. The selected package's engine requirement is enforced during installation. A newer release can need a newer runtime." >&2
            echo "Pi replaces code in its existing install prefix. Change versions before starting Pi or after stopping it; a running Pi can still read that code." >&2
        elif [ "$SY_HARNESS_ROUTE" = npm ]; then
            echo "The legacy npm route needs Node/npm. Native package qualification does not qualify this route." >&2
        else echo "The native package requires no Node/npm runtime. Codex requires its complete package and companion tools." >&2; fi
        if [ "$SY_HARNESS" = claude ] && [ "$SY_HARNESS_ROUTE" = native ]; then
            echo "Older Claude Aqua releases can lack a GitHub asset digest. Executable verification does not add a missing publisher digest." >&2
        fi
        if [ -n "$explicit" ]; then
            echo "The caller's environment override takes precedence on future launches. Remove it to use the saved choice." >&2
        fi ;;
    esac
    case "$SY_HARNESS" in
        codex)
            if [ "$SY_HARNESS_ROUTE" = npm ]; then
                SAFEYOLO_CODEX_NPM_SPEC="$SY_HARNESS_SPEC"; SAFEYOLO_CODEX_NPM_PACKAGE="${SY_HARNESS_SPEC#npm:}"
            else SAFEYOLO_CODEX_NATIVE_SPEC="$SY_HARNESS_SPEC"; unset SAFEYOLO_CODEX_NPM_SPEC SAFEYOLO_CODEX_NPM_PACKAGE; fi ;;
        claude)
            if [ "$SY_HARNESS_ROUTE" = npm ]; then
                SAFEYOLO_CLAUDE_NPM_SPEC="$SY_HARNESS_SPEC"; SAFEYOLO_CLAUDE_NPM_PACKAGE="${SY_HARNESS_SPEC#npm:}"
            else SAFEYOLO_CLAUDE_NATIVE_SPEC="$SY_HARNESS_SPEC"; unset SAFEYOLO_CLAUDE_NPM_SPEC SAFEYOLO_CLAUDE_NPM_PACKAGE; fi ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    if [ ! -x "$HOME/.safeyolo-interactive-command" ]; then
        echo "harness-version: the bundled interactive command is missing; reapply the selected host setup script" >&2
        exit 1
    fi
    exec "$HOME/.safeyolo-interactive-command" --safeyolo-version "$@"
fi

sy_harness_finish() {
    case "$SY_HARNESS_ACTION" in
        select|upgrade|rollback|default)
            local selection="$SY_HARNESS_SPEC"
            if [ "$SY_HARNESS_ACTION" = default ]; then selection=default; fi
            mise set --global "$SY_HARNESS_KEY=$selection" >&2 ||
                sy_harness_fail "verified package is installed, but the choice was not saved; inspect show before retrying"
            SY_HARNESS_SOURCE=agent_configuration
            if [ "$selection" = default ]; then SY_HARNESS_SOURCE=reviewed_default; fi
            sy_harness_status
            exit 0 ;;
        verify) sy_harness_status; [ "$SY_HARNESS_HEALTH" = ready ]; exit $? ;;
    esac
}
