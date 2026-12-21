#!/bin/sh
# Controlled guest replies after the product verifies the real owned namespace.
expected=$(/bin/cat "$SAFEYOLO_CONFIG_DIR/run-id")
case "$3" in
    state)
        [ ! -e "$SAFEYOLO_CONFIG_DIR/stopped" ] || exit 1
        [ "$4" = "$expected" ] || exit 2
        printf '{"id":"%s","status":"running"}\n' "$expected"
        ;;
    kill)
        : > "$SAFEYOLO_CONFIG_DIR/stopped"
        /bin/rm -f "$SAFEYOLO_CONFIG_DIR/coding-agent-running"
        ;;
    exec)
        [ "$8" = "$expected" ] || exit 2
        case "$*" in
            *"safeyolo-guest supervise check"*)
                [ ! -e "$SAFEYOLO_CONFIG_DIR/refuse-supervisor-check" ] || exit 2
                /bin/cat "$SAFEYOLO_CONFIG_DIR/agents/alice/home/.safeyolo-command-supervisor.json"
                ;;
            *"safeyolo-guest observe check"*)
                if [ -e "$SAFEYOLO_CONFIG_DIR/coding-agent-running" ]; then
                    printf 'running\n'
                else
                    printf 'stopped\n'
                fi
                ;;
            *)
                : > "$SAFEYOLO_CONFIG_DIR/coding-agent-running"
                while [ ! -e "$SAFEYOLO_CONFIG_DIR/stopped" ]; do /bin/sleep 0.1; done
                ;;
        esac
        ;;
    delete) ;;
    *) exit 2 ;;
esac
