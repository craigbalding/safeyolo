#!/usr/bin/env bash
# Shared staging for first-party host setup scripts. Source this file, then
# call: stage_safeyolo_context "$SAFEYOLO_AGENT_HOME" codex|claude|pi|none

_stage_safeyolo_lab_entrypoint() {
    local agent_home="$1"
    local command_dir="$agent_home/.local/bin"
    local command_path="$command_dir/safeyolo-lab"
    local command_target="/safeyolo/skills/safeyolo-lab-controller/scripts/safeyolo-lab"
    local bashrc="$agent_home/.bashrc"
    local current_target _safeyolo_lab_bashrc
    local lab_scripts="$2/skills/safeyolo-lab-controller/scripts"

    if [ ! -d "$lab_scripts" ]; then
        lab_scripts="$2/cli/src/safeyolo/agent_context/skills/safeyolo-lab-controller/scripts"
    fi
    # shellcheck source=../../cli/src/safeyolo/agent_context/skills/safeyolo-lab-controller/scripts/lab-bashrc.sh
    . "$lab_scripts/lab-bashrc.sh"
    _prepare_safeyolo_lab_bashrc "$bashrc" "$3" || return 1

    if [ -L "$command_path" ]; then
        current_target="$(readlink "$command_path")"
        if [ "$current_target" != "$command_target" ]; then
            echo "Refusing to replace existing $command_path -> $current_target" >&2
            return 1
        fi
    elif [ -e "$command_path" ]; then
        echo "Refusing to replace existing command at $command_path" >&2
        return 1
    fi

    mkdir -p "$command_dir"
    if [ ! -L "$command_path" ]; then
        ln -s "$command_target" "$command_path"
    fi
    # Write in place to retain the existing file's ownership and permissions.
    printf '%s' "$_safeyolo_lab_bashrc" > "$bashrc"
}

_stage_safeyolo_repo_map() {
    local agent_home="$1"
    local helper_dir repo_root
    local managed_path="$agent_home/.safeyolo/repo-map"
    local command_dir="$agent_home/.local/bin"
    local command_path="$command_dir/repo-map"
    local command_target="/home/agent/.safeyolo/repo-map"
    local current_target

    helper_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    repo_root="$(cd "$helper_dir/../.." && pwd)"
    if [ ! -f "$repo_root/repo-map.toml" ]; then
        echo "SafeYolo repo-map guidance is missing from $repo_root" >&2
        return 1
    fi

    if [ -L "$command_path" ]; then
        current_target="$(readlink "$command_path")"
        if [ "$current_target" != "$command_target" ]; then
            echo "Refusing to replace existing $command_path -> $current_target" >&2
            return 1
        fi
    elif [ -e "$command_path" ]; then
        echo "Refusing to replace existing command at $command_path" >&2
        return 1
    fi

    local managed_file
    for managed_file in "$managed_path" "$agent_home/.safeyolo/repo-map.toml"; do
        if [ -L "$managed_file" ] || { [ -e "$managed_file" ] && [ ! -f "$managed_file" ]; }; then
            echo "Refusing unsafe managed repo-map path $managed_file" >&2
            return 1
        fi
    done

    # Use the same checked host/guest artifact route for ordinary and Factory
    # setup, including operator hosts that cannot execute the Linux artifact.
    . "$helper_dir/stage-coord-native.sh"
    stage_coord_native "$agent_home"
    mkdir -p "$(dirname -- "$managed_path")" "$command_dir"
    local staged_command
    staged_command=$(mktemp "$agent_home/.safeyolo/.repo-map.XXXXXX")
    if ! { cat > "$staged_command" <<'NATIVE_REPO_MAP'
#!/usr/bin/env bash
exec "$HOME/.safeyolo/safeyolo-coord" repo-map "$@"
NATIVE_REPO_MAP
        chmod 0755 "$staged_command" && mv -f "$staged_command" "$managed_path"
    }; then
        rm -f "$staged_command"
        echo "Could not atomically publish managed repo-map command $managed_path" >&2
        return 1
    fi
    install -m 0644 "$repo_root/repo-map.toml" "$agent_home/.safeyolo/repo-map.toml"
    if [ ! -L "$command_path" ]; then
        ln -s "$command_target" "$command_path"
    fi
}

stage_safeyolo_context() {
    local agent_home="$1"
    local consumer="${2:-none}"
    local helper_dir repo_root guide_src managed_root
    local link_dir skill_names skill_name link_path link_target
    local legacy_link_target current_target

    # Do not let a guest-created symlink redirect a managed directory outside
    # the agent home. The helper never needs to read user-owned state here.
    _stage_refuse_unsafe_parent() {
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
            if [ -L "$current" ]; then
                echo "Refusing managed path through symlink $current" >&2
                return 1
            fi
            if [ -e "$current" ] && [ ! -d "$current" ]; then
                echo "Refusing non-directory managed path $current" >&2
                return 1
            fi
            current="$current/"
        done
    }

    _stage_validate_dir_metadata() {
        local path="$1"
        local owner mode mode_value
        [ -d "$path" ] && [ ! -L "$path" ] || {
            echo "Refusing unsafe managed directory $path" >&2
            return 1
        }
        owner="$(stat -c '%u' "$path" 2>/dev/null || stat -f '%u' "$path" 2>/dev/null)" || {
            echo "Refusing managed directory with unreadable metadata $path" >&2
            return 1
        }
        [ "$owner" = "$(id -u)" ] || {
            echo "Refusing managed directory with unexpected owner $path" >&2
            return 1
        }
        mode="$(stat -c '%a' "$path" 2>/dev/null || stat -f '%Lp' "$path" 2>/dev/null)" || {
            echo "Refusing managed directory with unreadable mode $path" >&2
            return 1
        }
        mode_value=$((0$mode))
        [ $((mode_value & 022)) -eq 0 ] || {
            echo "Refusing group/world-writable managed directory $path" >&2
            return 1
        }
    }

    _stage_validate_existing_dirs() {
        local path
        for path in "$@"; do
            if [ -e "$path" ]; then
                _stage_validate_dir_metadata "$path"
            fi
        done
    }

    helper_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    repo_root="$(cd "$helper_dir/../.." && pwd)"
    guide_src="$repo_root/docs/AGENTS.md"
    managed_root="$agent_home/.safeyolo"
    if [ ! -f "$guide_src" ]; then
        echo "SafeYolo agent context sources are missing from $repo_root" >&2
        return 1
    fi

    case "$consumer" in
        codex)
            link_dir="$agent_home/.agents/skills"
            skill_names="safeyolo safeyolo-lab-controller safeyolo-factory readme-usability operator-ux human-acceptance job-authoring safeyolo-commission harness-authoring"
            if [ -n "${SAFEYOLO_FACTORY_SNAPSHOT:-}" ] && [ -d "$repo_root/skills" ]; then
                skill_names="safeyolo safeyolo-factory readme-usability operator-ux human-acceptance job-authoring safeyolo-commission harness-authoring"
            fi
            ;;
        claude)
            link_dir="$agent_home/.claude/skills"
            skill_names="safeyolo safeyolo-lab-controller safeyolo-factory readme-usability operator-ux human-acceptance job-authoring safeyolo-commission harness-authoring"
            ;;
        pi)
            link_dir="$agent_home/.pi/agent/skills"
            skill_names="safeyolo human-acceptance safeyolo-commission harness-authoring"
            ;;
        none)
            link_dir=""
            skill_names=""
            ;;
        *)
            echo "Unknown SafeYolo context consumer: $consumer" >&2
            return 1
            ;;
    esac

    _stage_refuse_unsafe_parent "$managed_root"
    if [ "$consumer" = "codex" ] || [ "$consumer" = "claude" ] || [ "$consumer" = "pi" ]; then
        _stage_refuse_unsafe_parent "$agent_home/.local/bin"
    fi
    if [ -n "$link_dir" ]; then
        _stage_refuse_unsafe_parent "$link_dir"
    fi
    if [ "$consumer" = "pi" ]; then
        _stage_validate_existing_dirs "$agent_home/.pi" "$agent_home/.pi/agent" "$link_dir"
        if [ "${SAFEYOLO_PI_COORD_SUPERVISOR:-0}" = "1" ]; then
            _stage_refuse_unsafe_parent "$agent_home/.pi/agent/extensions"
            _stage_validate_existing_dirs "$agent_home/.pi/agent/extensions"
        fi
    fi

    # Preflight every managed name before changing any skill link.
    if [ -n "$link_dir" ]; then
        for skill_name in $skill_names; do
            link_path="$link_dir/$skill_name"
            link_target="/safeyolo/skills/$skill_name"
            legacy_link_target="../../.safeyolo/skills/$skill_name"
            if [ -L "$link_path" ]; then
                current_target="$(readlink "$link_path")"
                if [ "$current_target" != "$link_target" ] && \
                   [ "$current_target" != "$legacy_link_target" ]; then
                    echo "Refusing to replace existing $link_path -> $current_target" >&2
                    return 1
                fi
            elif [ -e "$link_path" ]; then
                echo "Refusing to replace existing user skill at $link_path" >&2
                return 1
            fi
        done
    fi

    mkdir -p -m 0700 "$managed_root"
    if [ "$consumer" = "pi" ]; then
        _stage_validate_dir_metadata "$managed_root"
    fi
    if [ -L "$managed_root/AGENTS.md" ] || \
       { [ -e "$managed_root/AGENTS.md" ] &&
         [ ! -f "$managed_root/AGENTS.md" ]; }; then
        echo "Refusing unsafe managed baseline path $managed_root/AGENTS.md" >&2
        return 1
    fi
    cp "$guide_src" "$managed_root/AGENTS.md"

    if [ "$consumer" != none ]; then
        local version_helper="$managed_root/harness-version.sh"
        if [ -L "$version_helper" ] || { [ -e "$version_helper" ] && [ ! -f "$version_helper" ]; }; then
            echo "Refusing unsafe managed harness version helper $version_helper" >&2
            return 1
        fi
        local version_tmp
        version_tmp="$(mktemp "$managed_root/.harness-version.XXXXXX")" || return 1
        if ! { cp "$helper_dir/harness-version.sh" "$version_tmp" &&
               chmod 0755 "$version_tmp" && mv -f "$version_tmp" "$version_helper"; }; then
            rm -f "$version_tmp"
            echo "Could not atomically publish the managed harness version helper" >&2
            return 1
        fi
        local version_command="$agent_home/.local/bin/harness-version"
        local version_target="../../.safeyolo/harness-version.sh"
        _stage_refuse_unsafe_parent "$agent_home/.local/bin"
        if [ -L "$version_command" ]; then
            if [ "$(readlink "$version_command")" != "$version_target" ]; then
                echo "Refusing to replace existing command $version_command" >&2
                return 1
            fi
        elif [ -e "$version_command" ]; then
            echo "Refusing to replace existing command $version_command" >&2
            return 1
        else
            mkdir -p "$agent_home/.local/bin"
            ln -s "$version_target" "$version_command"
        fi
    fi

    if [ -n "$link_dir" ]; then
        mkdir -p "$link_dir"
        if [ "$consumer" = "pi" ]; then
            _stage_validate_existing_dirs "$agent_home/.pi" "$agent_home/.pi/agent" "$link_dir"
        fi
        for skill_name in $skill_names; do
            link_path="$link_dir/$skill_name"
            link_target="/safeyolo/skills/$skill_name"
            legacy_link_target="../../.safeyolo/skills/$skill_name"
            if [ -L "$link_path" ] && \
               [ "$(readlink "$link_path")" = "$legacy_link_target" ]; then
                rm -- "$link_path"
            fi
            if [ ! -e "$link_path" ] && [ ! -L "$link_path" ]; then
                ln -s "$link_target" "$link_path"
            fi
        done
    fi

    if [ "$consumer" = "claude" ] || { [ "$consumer" = "codex" ] && { [ -z "${SAFEYOLO_FACTORY_SNAPSHOT:-}" ] || [ ! -d "$repo_root/skills" ]; }; }; then
        _stage_safeyolo_lab_entrypoint "$agent_home" "$repo_root" "$consumer"
    fi
    if [ "$consumer" = "codex" ] || [ "$consumer" = "pi" ]; then
        _stage_safeyolo_repo_map "$agent_home"
    fi

    # Install slash commands shipped by the safeyolo skill. Skills live under
    # $link_dir/safeyolo but Claude Code auto-discovers slash commands at
    # $agent_home/.claude/commands/. Skip cleanly on codex/none.
    if [ "$consumer" = "claude" ]; then
        local commands_src="/safeyolo/skills/safeyolo/commands"
        local commands_dst="$agent_home/.claude/commands"
        if [ -d "$commands_src" ]; then
            mkdir -p "$commands_dst"
            local cmd_file cmd_name
            for cmd_file in "$commands_src"/*.md; do
                [ -f "$cmd_file" ] || continue
                cmd_name="$(basename "$cmd_file")"
                # Do not clobber a user-authored command with the same name;
                # safeyolo-shipped commands are prefixed `safeyolo-` to keep
                # the namespace collision surface small.
                if [ ! -e "$commands_dst/$cmd_name" ]; then
                    cp "$cmd_file" "$commands_dst/$cmd_name"
                fi
            done
        fi
    fi
}
