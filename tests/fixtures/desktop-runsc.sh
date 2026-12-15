#!/bin/sh
if [ -n "$SAFEYOLO_DESKTOP_GUEST" ]; then
    printf 'runsc=%s uid=%s gid=%s userns=%s netns=%s\n' "$0" "$(/usr/bin/id -u)" "$(/usr/bin/id -g)" "$(/usr/bin/readlink /proc/self/ns/user)" "$(/usr/bin/readlink /proc/self/ns/net)" >> "$SAFEYOLO_CONFIG_DIR/desktop-child.trace"
fi
printf 'argv <%s>\n' "$@" >> "$SAFEYOLO_CONFIG_DIR/desktop-child.trace"
trap 'printf "runsc exit=%s\n" "$?" >> "$SAFEYOLO_CONFIG_DIR/desktop-child.trace"' EXIT
guest_socket=$SAFEYOLO_CONFIG_DIR/guest.sock
if [ -d "$SAFEYOLO_CONFIG_DIR/desktop-targets" ]; then
    case "$3" in
      state) FAKE_RUN_ID=$4;;
      exec) FAKE_RUN_ID=$8;;
      port-forward) FAKE_RUN_ID=$6;;
    esac
    name=$(/bin/cat "$SAFEYOLO_CONFIG_DIR/desktop-targets/$FAKE_RUN_ID") || exit 2
    [ ! -e "$SAFEYOLO_CONFIG_DIR/$name-stopped" ] || exit 1
    guest_socket=$SAFEYOLO_CONFIG_DIR/guest-$name.sock
fi
case "$3" in
  state)
    if [ -e "$SAFEYOLO_CONFIG_DIR/agent-stopped" ]; then exit 1; fi
    [ "$4" = "$FAKE_RUN_ID" ] || exit 2
    if [ -f "$SAFEYOLO_CONFIG_DIR/state-id" ]; then FAKE_STATE_ID=$(/bin/cat "$SAFEYOLO_CONFIG_DIR/state-id"); fi
    if [ -f "$SAFEYOLO_CONFIG_DIR/state-status" ]; then FAKE_STATE_STATUS=$(/bin/cat "$SAFEYOLO_CONFIG_DIR/state-status"); fi
    printf '{"id":"%s","status":"%s"}\n' "${FAKE_STATE_ID:-$FAKE_RUN_ID}" "${FAKE_STATE_STATUS:-running}"
    ;;
  exec)
    [ "$8" = "$FAKE_RUN_ID" ] || exit 2
    case "$*" in
      *"desktop-probe"*)
        if [ -n "$SAFEYOLO_DESKTOP_GUEST" ]; then exec "$SAFEYOLO_DESKTOP_GUEST" desktop-probe; fi
        printf '%s\n' '{"schema_version":1,"tcp":"refused","greeting":"not_checked","duration_ms":0}'
        ;;
      *"guest-desktop status --display"*) [ -e "$SAFEYOLO_CONFIG_DIR/display-ready" ] || [ -e "$SAFEYOLO_CONFIG_DIR/desktop-ready" ];;
      *"guest-desktop status"*) [ -e "$SAFEYOLO_CONFIG_DIR/desktop-ready" ];;
      *"guest-desktop check"*) [ ! -e "$SAFEYOLO_CONFIG_DIR/desktop-missing" ];;
      *"guest-desktop browser"*)
        printf '%s\n' "$*" >> "$SAFEYOLO_CONFIG_DIR/browser-command"
        ;;
      *"guest-desktop start"*)
        if [ -e "$SAFEYOLO_CONFIG_DIR/start-fails" ]; then exit 1; fi
        printf '%s\n' "$*" > "$SAFEYOLO_CONFIG_DIR/desktop-start-command"
        : > "$SAFEYOLO_CONFIG_DIR/desktop-ready"
        ;;
      *"guest-desktop stop"*)
        /bin/rm -f "$SAFEYOLO_CONFIG_DIR/desktop-ready"
        : > "$SAFEYOLO_CONFIG_DIR/desktop-stopped"
        ;;
      *) exit 2;;
    esac
    ;;
  port-forward)
    [ "$6" = "$FAKE_RUN_ID" ] && [ "$7" = "${SAFEYOLO_TEST_GUEST_PORT:-6080}" ] || exit 2
    if [ -e "$SAFEYOLO_CONFIG_DIR/guest-port-closed" ]; then
      echo "connection was refused" >&2
      exit 1
    fi
    /usr/bin/socat "UNIX-CONNECT:$5" "UNIX-CONNECT:$guest_socket" </dev/null >/dev/null 2>/dev/null &
    ;;
  *) exit 2;;
esac
