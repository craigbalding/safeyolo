#!/bin/bash
# SafeYolo-managed optional guest desktop.
#
# The rootfs supplies graphical packages; SafeYolo supplies lifecycle and the
# operator-facing preview.  This script is staged at /safeyolo/guest-desktop
# for every agent run, so custom rootfs builders do not need their own copy.
set -euo pipefail

DISPLAY_NUM=99
VNC_PORT=5900
NOVNC_PORT=6080
GEOMETRY_FILE=/tmp/safeyolo-vnc-geometry
DBUS_ENV=/tmp/safeyolo-dbus-env
DBUS_PID_FILE=/tmp/safeyolo-dbus.pid
FLUXBOX_CONFIG_DIR=/tmp/safeyolo-fluxbox
OPENBOX_CONFIG_DIR=/tmp/safeyolo-openbox
WINDOW_MANAGER_FILE=/tmp/safeyolo-window-manager
APPEARANCE_PID_FILE=/tmp/safeyolo-desktop-appearance.pid

export DISPLAY=":${DISPLAY_NUM}"
export PATH="/home/agent/.local/bin:${PATH}"

_port_open() {
    timeout 2 /bin/bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' -- "$1" >/dev/null 2>&1
}

_vnc_ready() {
    # Match the guest greeting probe: a listening socket alone does not prove
    # that the server accepts clients. Do not authenticate or request pixels.
    timeout 4 /bin/bash -c '
        exec 3<>"/dev/tcp/127.0.0.1/$1"
        IFS= read -r -t 3 -n 12 greeting <&3 || exit 1
        [[ "$greeting" =~ ^RFB\ [0-9]{3}\.[0-9]{3}$ ]]
    ' -- "$VNC_PORT" >/dev/null 2>&1
}

_display_ready() {
    [ -S "/tmp/.X11-unix/X${DISPLAY_NUM}" ] \
        && pgrep -f "(^|/)(Xvfb|Xtigervnc|Xvnc) :${DISPLAY_NUM}( |$)" >/dev/null
}

_is_ready() {
    _display_ready \
        && _vnc_ready \
        && _port_open "$NOVNC_PORT"
}

_wait_for() {
    local description="$1" log_path="$2" probe="$3"
    local _ deadline=$((SECONDS + 10))
    for _ in $(seq 1 40); do
        if eval "$probe"; then
            return 0
        fi
        [ "$SECONDS" -lt "$deadline" ] || break
        sleep 0.25
    done
    echo "error: ${description} did not become ready (log: ${log_path})" >&2
    return 1
}

_find_web_root() {
    local candidate
    for candidate in /usr/share/novnc /usr/share/webapps/novnc; do
        if [ -f "$candidate/vnc.html" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_find_window_manager() {
    local candidate
    for candidate in fluxbox openbox; do
        if command -v "$candidate" >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_find_vnc_server() {
    local candidate
    for candidate in Xtigervnc Xvnc; do
        if command -v "$candidate" >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_find_terminal() {
    local candidate
    for candidate in xterm xfce4-terminal lxterminal; do
        if command -v "$candidate" >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_find_browser() {
    local candidate
    for candidate in chromium chromium-browser google-chrome; do
        if command -v "$candidate" >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_check_capability() {
    local missing=() command_name
    for command_name in setsid pgrep pkill seq timeout; do
        command -v "$command_name" >/dev/null 2>&1 || missing+=("$command_name")
    done
    if ! _find_vnc_server >/dev/null; then
        for command_name in Xvfb x11vnc; do
            command -v "$command_name" >/dev/null 2>&1 || missing+=("$command_name (or TigerVNC)")
        done
    fi
    _find_window_manager >/dev/null || missing+=("window manager (fluxbox or openbox)")
    _find_web_root >/dev/null || missing+=("noVNC web assets (vnc.html)")
    if ! /safeyolo/safeyolo-guest desktop-bridge check >/dev/null 2>&1; then
        missing+=("desktop bridge (/safeyolo/safeyolo-guest); restage the installed guest assets")
    fi

    if [ "${#missing[@]}" -gt 0 ]; then
        echo "desktop capability unavailable; the agent rootfs is missing:" >&2
        for command_name in "${missing[@]}"; do
            echo "  - ${command_name}" >&2
        done
        echo "Install a desktop-capable rootfs; SafeYolo will not install guest packages automatically." >&2
        return 127
    fi
}

_configure_fluxbox() {
    local default_keys
    mkdir -p "$FLUXBOX_CONFIG_DIR"
    : >"$FLUXBOX_CONFIG_DIR/keys"
    for default_keys in "$HOME/.fluxbox/keys" /etc/X11/fluxbox/keys /usr/share/fluxbox/keys; do
        if [ -r "$default_keys" ]; then
            # Keep the existing shortcuts while defining both resize grips.
            awk 'tolower($0) !~ /^[[:space:]]*on(left|right)grip[[:space:]]+move1[[:space:]]*:/' \
                "$default_keys" >"$FLUXBOX_CONFIG_DIR/keys"
            break
        fi
    done
    if [ ! -s "$FLUXBOX_CONFIG_DIR/keys" ]; then
        cat >"$FLUXBOX_CONFIG_DIR/keys" <<'EOF'
OnDesktop Mouse3 :RootMenu
OnTitlebar Move1 :StartMoving
OnTitlebar Mouse3 :WindowMenu
Mod1 Tab :NextWindow
EOF
    fi
    cat >>"$FLUXBOX_CONFIG_DIR/keys" <<'EOF'

OnLeftGrip Move1 :StartResizing BottomLeft
OnRightGrip Move1 :StartResizing BottomRight
EOF
    cat >"$FLUXBOX_CONFIG_DIR/style" <<'EOF'
background: unset
window.title.focus: Flat Solid
window.title.focus.color: #293747
window.title.unfocus: Flat Solid
window.title.unfocus.color: #202c38
window.label.focus: Flat Solid
window.label.focus.color: #293747
window.label.focus.textColor: #e6edf3
window.label.unfocus: Flat Solid
window.label.unfocus.color: #202c38
window.label.unfocus.textColor: #bfccd8
window.button.focus: Flat Solid
window.button.focus.color: #293747
window.button.focus.picColor: #e6edf3
window.button.unfocus: Flat Solid
window.button.unfocus.color: #202c38
window.button.unfocus.picColor: #bfccd8
window.borderColor: #547184
window.borderWidth: 1
window.handleWidth: 8
window.handle.focus: Flat Solid
window.handle.focus.color: #293747
window.handle.unfocus: Flat Solid
window.handle.unfocus.color: #202c38
window.grip.focus: Flat Solid
window.grip.focus.color: #547184
window.grip.unfocus: Flat Solid
window.grip.unfocus.color: #394e60
toolbar: Flat Solid
toolbar.color: #15232f
toolbar.clock: Flat Solid
toolbar.clock.color: #15232f
toolbar.clock.textColor: #e6edf3
toolbar.workspace: Flat Solid
toolbar.workspace.color: #15232f
toolbar.workspace.textColor: #bfccd8
toolbar.iconbar.focused: Flat Solid
toolbar.iconbar.focused.color: #293747
toolbar.iconbar.focused.textColor: #e6edf3
toolbar.iconbar.unfocused: Flat Solid
toolbar.iconbar.unfocused.color: #15232f
toolbar.iconbar.unfocused.textColor: #bfccd8
menu.title: Flat Solid
menu.title.color: #293747
menu.title.textColor: #e6edf3
menu.frame: Flat Solid
menu.frame.color: #15232f
menu.frame.textColor: #e6edf3
menu.hilite: Flat Solid
menu.hilite.color: #293747
menu.hilite.textColor: #e6edf3
EOF
    cat >"$FLUXBOX_CONFIG_DIR/init" <<EOF
session.menuFile: $FLUXBOX_CONFIG_DIR/menu
session.styleFile: $FLUXBOX_CONFIG_DIR/style
session.keyFile: $FLUXBOX_CONFIG_DIR/keys
session.screen0.rootCommand: /bin/true
session.screen0.workspaceNames: Workspace 1,
session.screen0.toolbar.visible: true
session.screen0.toolbar.tools: workspacename, iconbar, systemtray, clock
EOF
    cat >"$FLUXBOX_CONFIG_DIR/menu" <<'EOF'
[begin] (SafeYolo Desktop)
EOF
    if _find_terminal >/dev/null; then
        cat >>"$FLUXBOX_CONFIG_DIR/menu" <<'EOF'
  [exec] (Terminal) {/safeyolo/guest-desktop terminal}
EOF
    fi
    if _find_browser >/dev/null; then
        cat >>"$FLUXBOX_CONFIG_DIR/menu" <<'EOF'
  [exec] (Browser) {/safeyolo/guest-desktop browser about:blank}
EOF
    fi
    cat >>"$FLUXBOX_CONFIG_DIR/menu" <<'EOF'
[end]
EOF
}

_configure_openbox() {
    local system_rc="" theme_dir="$OPENBOX_CONFIG_DIR/themes/SafeYolo/openbox-3"
    mkdir -p "$theme_dir"
    # Openbox substitutes a generic icon when an app omits its icon hint.
    cat >"$OPENBOX_CONFIG_DIR/terminal-icon.xpm" <<'EOF'
/* XPM */
static char *terminal_icon[] = {
"1 1 1 1",
". c None",
"."
};
EOF
    cat >"$theme_dir/themerc" <<'EOF'
border.width: 5
window.client.padding.width: 0
window.active.border.color: #547184
window.inactive.border.color: #394e60
window.active.title.bg: flat solid
window.active.title.bg.color: #293747
window.inactive.title.bg: flat solid
window.inactive.title.bg.color: #202c38
window.active.label.bg: parentrelative
window.active.label.text.color: #e6edf3
window.inactive.label.bg: parentrelative
window.inactive.label.text.color: #bfccd8
window.active.button.unpressed.bg: parentrelative
window.active.button.unpressed.image.color: #e6edf3
window.inactive.button.unpressed.bg: parentrelative
window.inactive.button.unpressed.image.color: #bfccd8
menu.border.color: #547184
menu.items.bg: flat solid
menu.items.bg.color: #15232f
menu.items.text.color: #e6edf3
menu.items.active.bg: flat solid
menu.items.active.bg.color: #293747
menu.items.active.text.color: #e6edf3
EOF
    cat >"$OPENBOX_CONFIG_DIR/menu.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="SafeYolo Desktop">
EOF
    if _find_terminal >/dev/null; then
        cat >>"$OPENBOX_CONFIG_DIR/menu.xml" <<'EOF'
    <item label="Terminal"><action name="Execute"><command>/safeyolo/guest-desktop terminal</command></action></item>
EOF
    fi
    if _find_browser >/dev/null; then
        cat >>"$OPENBOX_CONFIG_DIR/menu.xml" <<'EOF'
    <item label="Browser"><action name="Execute"><command>/safeyolo/guest-desktop browser about:blank</command></action></item>
EOF
    fi
    cat >>"$OPENBOX_CONFIG_DIR/menu.xml" <<'EOF'
  </menu>
</openbox_menu>
EOF

    for system_rc in /etc/xdg/openbox/rc.xml /usr/share/openbox/rc.xml; do
        [ -r "$system_rc" ] && break
        system_rc=""
    done
    if [ -n "$system_rc" ]; then
        cp "$system_rc" "$OPENBOX_CONFIG_DIR/rc.xml"
        sed -E -i \
            -e "s|<file>[^<]*menu.xml</file>|<file>$OPENBOX_CONFIG_DIR/menu.xml</file>|g" \
            -e '/<theme>/,/<\/theme>/s|<name>[^<]*</name>|<name>SafeYolo</name>|' \
            "$OPENBOX_CONFIG_DIR/rc.xml"
    else
        cat >"$OPENBOX_CONFIG_DIR/rc.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <theme><name>SafeYolo</name></theme>
  <menu><file>$OPENBOX_CONFIG_DIR/menu.xml</file></menu>
  <mouse>
    <context name="Root"><mousebind button="Right" action="Press"><action name="ShowMenu"><menu>root-menu</menu></action></mousebind></context>
    <context name="TRCorner BRCorner TLCorner BLCorner"><mousebind button="Left" action="Drag"><action name="Resize"/></mousebind></context>
  </mouse>
</openbox_config>
EOF
    fi
}

_start_appearance() {
    local pid=""
    [ ! -r "$APPEARANCE_PID_FILE" ] || read -r pid <"$APPEARANCE_PID_FILE" || true
    if [[ "$pid" =~ ^[0-9]+$ ]] \
        && [[ "$(tr '\0' ' ' 2>/dev/null <"/proc/$pid/cmdline")" == "/safeyolo/safeyolo-guest desktop-appearance $0 " ]]; then
        return 0
    fi
    setsid /safeyolo/safeyolo-guest desktop-appearance "$0" \
        </dev/null >/tmp/desktop-appearance.log 2>&1 &
    printf '%s\n' "$!" >"$APPEARANCE_PID_FILE"
}

_stop_window_manager() {
    pkill -f "(^|/)fluxbox -rc ${FLUXBOX_CONFIG_DIR}/init( |$)" 2>/dev/null || true
    pkill -f "(^|/)openbox --config-file ${OPENBOX_CONFIG_DIR}/rc.xml( |$)" 2>/dev/null || true
}

_stop() {
    local _
    if pkill -f "^/safeyolo/safeyolo-guest desktop-bridge --web .* 127.0.0.1:${NOVNC_PORT} 127.0.0.1:${VNC_PORT}$" 2>/dev/null; then
        # Signaling returns before the old listener closes. Let an owned bridge
        # release its endpoint before a start immediately follows this stop.
        for _ in $(seq 1 40); do
            _port_open "$NOVNC_PORT" || break
            sleep 0.25
        done
    fi
    pkill -f "(^|/)x11vnc -display :${DISPLAY_NUM}( |$)" 2>/dev/null || true
    pkill -f "(^|/)(Xtigervnc|Xvnc) :${DISPLAY_NUM}( |$)" 2>/dev/null || true
    pkill -f "(^|/)Xvfb :${DISPLAY_NUM}( |$)" 2>/dev/null || true
    _stop_window_manager
    if [ -r "$DBUS_PID_FILE" ]; then
        kill "$(cat "$DBUS_PID_FILE")" 2>/dev/null || true
    fi
    rm -f \
        "/tmp/.X${DISPLAY_NUM}-lock" \
        "/tmp/.X11-unix/X${DISPLAY_NUM}" \
        "$DBUS_ENV" "$DBUS_PID_FILE" "$GEOMETRY_FILE" \
        "$WINDOW_MANAGER_FILE" "$APPEARANCE_PID_FILE"
}

_start_dbus() {
    local output address pid
    command -v dbus-daemon >/dev/null 2>&1 || return 0

    if command -v sudo >/dev/null 2>&1; then
        sudo mkdir -p /run/dbus /var/lib/dbus 2>/tmp/dbus-system.log || true
        if command -v dbus-uuidgen >/dev/null 2>&1; then
            sudo dbus-uuidgen --ensure=/var/lib/dbus/machine-id \
                >>/tmp/dbus-system.log 2>&1 || true
        fi
        if [ ! -S /run/dbus/system_bus_socket ]; then
            sudo dbus-daemon --system --fork --nopidfile \
                >>/tmp/dbus-system.log 2>&1 || true
        fi
    fi

    output="$(dbus-daemon --session --fork --print-address=1 --print-pid=1 \
        2>/tmp/dbus.log || true)"
    address="$(printf '%s\n' "$output" | sed -n '1p')"
    pid="$(printf '%s\n' "$output" | sed -n '2p')"
    if [ -n "$address" ]; then
        printf 'export DBUS_SESSION_BUS_ADDRESS=%q\n' "$address" >"$DBUS_ENV"
        export DBUS_SESSION_BUS_ADDRESS="$address"
    fi
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$pid" >"$DBUS_PID_FILE"
    fi
}

_start_window_manager() {
    local window_manager="$1"
    if [ "$window_manager" = fluxbox ]; then
        _configure_fluxbox
        if ! pgrep -f "(^|/)fluxbox -rc ${FLUXBOX_CONFIG_DIR}/init( |$)" >/dev/null; then
            _stop_window_manager
            setsid fluxbox -rc "$FLUXBOX_CONFIG_DIR/init" \
                </dev/null >/tmp/window-manager.log 2>&1 &
        fi
    else
        _configure_openbox
        if pgrep -f "(^|/)openbox --config-file ${OPENBOX_CONFIG_DIR}/rc.xml( |$)" >/dev/null; then
            openbox --reconfigure >/tmp/window-manager-reconfigure.log 2>&1 || true
        else
            _stop_window_manager
            XDG_DATA_HOME="$OPENBOX_CONFIG_DIR" setsid openbox --config-file "$OPENBOX_CONFIG_DIR/rc.xml" \
                </dev/null >/tmp/window-manager.log 2>&1 &
        fi
    fi
    printf '%s\n' "$window_manager" >"$WINDOW_MANAGER_FILE"
    _start_appearance
}

_start_x11vnc() {
    if ! command -v x11vnc >/dev/null 2>&1; then
        echo "error: the X display is still running, but its VNC listener is unavailable; application state was not checked" >&2
        echo "Run guest-desktop stop, then start to replace the integrated display; this closes its graphical applications." >&2
        return 1
    fi
    if pkill -f "(^|/)x11vnc -display :${DISPLAY_NUM}( |$)" 2>/dev/null; then
        _wait_for "previous x11vnc to exit" /tmp/x11vnc.log \
            "! pgrep -f '(^|/)x11vnc -display :${DISPLAY_NUM}( |\$)' >/dev/null"
    fi
    # Keep x11vnc's default event loop. Forced threaded mode retained client
    # threads and descriptors during short health checks and viewer resets.
    setsid x11vnc -display ":${DISPLAY_NUM}" -nopw -listen 127.0.0.1 \
        -rfbport "$VNC_PORT" -forever -shared \
        -noxdamage -noxfixes -noscr -nowf \
        </dev/null >/tmp/x11vnc.log 2>&1 &
    _wait_for "x11vnc on 127.0.0.1:${VNC_PORT}" /tmp/x11vnc.log \
        "_vnc_ready"
}

_start_bridge() {
    local web_root="$1" bridge_pid
    setsid /safeyolo/safeyolo-guest desktop-bridge --web "$web_root" \
        "127.0.0.1:${NOVNC_PORT}" "127.0.0.1:${VNC_PORT}" \
        </dev/null >/tmp/desktop-bridge.log 2>&1 &
    bridge_pid=$!
    _wait_for "noVNC on 127.0.0.1:${NOVNC_PORT}" /tmp/desktop-bridge.log \
        "kill -0 ${bridge_pid} 2>/dev/null && _port_open ${NOVNC_PORT}"
}

_start() {
    local configured_geometry=""
    if [ -r /safeyolo/desktop-size ]; then
        configured_geometry="$(head -n 1 /safeyolo/desktop-size)"
    fi
    local geometry="${1:-${VNC_GEOMETRY:-${configured_geometry:-1280x800}}}"
    local depth="${VNC_DEPTH:-24}" width height current=""
    local web_root window_manager agent_name vnc_server vnc_log

    if [[ "$geometry" =~ ^([0-9]+)x([0-9]+)(x([0-9]+))?$ ]]; then
        width="${BASH_REMATCH[1]}"
        height="${BASH_REMATCH[2]}"
        depth="${BASH_REMATCH[4]:-${depth}}"
    else
        echo "usage: guest-desktop start [WIDTHxHEIGHT]" >&2
        return 2
    fi

    _check_capability
    if [ -r "$GEOMETRY_FILE" ]; then
        current="$(tr ' ' x <"$GEOMETRY_FILE")"
    fi
    # A host preview remembers its preference for the next display. Repair
    # the current display at its existing size, as for an already-ready stack.
    if [ "${SAFEYOLO_PREVIEW_MANAGED:-0}" = 1 ] && _display_ready \
        && [[ "$current" =~ ^([0-9]+)x([0-9]+)$ ]]; then
        width="${BASH_REMATCH[1]}"
        height="${BASH_REMATCH[2]}"
    fi
    window_manager="$(_find_window_manager)"
    web_root="$(_find_web_root)"
    if _display_ready && [ "$current" = "${width}x${height}" ]; then # DOC: docs/operator-guide.md, cli/src/safeyolo/agent_context/skills/safeyolo/references/desktop.md
        # A transport failure does not invalidate the X display or its clients.
        # Refresh application discovery and repair only the missing layers.
        _start_window_manager "$window_manager"
        if ! _vnc_ready; then
            _start_x11vnc
        fi
        if ! _port_open "$NOVNC_PORT"; then
            _start_bridge "$web_root"
        fi
        echo "desktop transport ready on 127.0.0.1:${NOVNC_PORT}; existing X display reused (${width}x${height})"
        return 0
    fi

    if [ -e "$GEOMETRY_FILE" ] || [ -S "/tmp/.X11-unix/X${DISPLAY_NUM}" ]; then
        echo "Replacing X display :${DISPLAY_NUM}: the display is unavailable or its requested size changed. Applications on the previous display must be reopened." >&2
    fi
    _stop
    if _port_open "$NOVNC_PORT"; then
        echo "error: desktop bridge endpoint 127.0.0.1:${NOVNC_PORT} is occupied" >&2
        return 1
    fi
    printf '%s %s\n' "$width" "$height" >"$GEOMETRY_FILE"
    _start_dbus

    if vnc_server="$(_find_vnc_server)"; then
        # The same server owns the X screen and RFB framebuffer, so noVNC can
        # negotiate a different desktop size without replacing the X session.
        vnc_log=/tmp/tigervnc.log
        setsid "$vnc_server" ":${DISPLAY_NUM}" -geometry "${width}x${height}" -depth "$depth" \
            -nolisten tcp -noreset -localhost -interface 127.0.0.1 -SecurityTypes None \
            -rfbport "$VNC_PORT" -AlwaysShared -AcceptSetDesktopSize \
            </dev/null >"$vnc_log" 2>&1 &
        _wait_for "TigerVNC display :${DISPLAY_NUM}" "$vnc_log" \
            "[ -S /tmp/.X11-unix/X${DISPLAY_NUM} ] && _vnc_ready"
    else
        vnc_log=/tmp/x11vnc.log
        setsid Xvfb ":${DISPLAY_NUM}" -screen 0 "${width}x${height}x${depth}" \
            </dev/null >/tmp/xvfb.log 2>&1 &
        _wait_for "Xvfb display :${DISPLAY_NUM}" /tmp/xvfb.log \
            "[ -S /tmp/.X11-unix/X${DISPLAY_NUM} ]"
    fi

    _start_window_manager "$window_manager"

    if [ -z "$vnc_server" ]; then
        _start_x11vnc
    fi

    _start_bridge "$web_root"

    agent_name="$(cat /safeyolo/agent-name 2>/dev/null || echo '<name>')"
    echo "desktop ready in agent '${agent_name}' on 127.0.0.1:${NOVNC_PORT} (${width}x${height})"
    if [ "${SAFEYOLO_PREVIEW_MANAGED:-0}" != "1" ]; then
        echo "From the host: safeyolo agent present ${agent_name}"
    fi
}

_status() {
    local geometry="unknown" display=down vnc=down bridge=down
    if [ -r "$GEOMETRY_FILE" ]; then
        geometry="$(tr ' ' x <"$GEOMETRY_FILE")"
    fi
    _display_ready && display=ready
    _vnc_ready && vnc=ready
    _port_open "$NOVNC_PORT" && bridge=ready
    if [ "$display/$vnc/$bridge" = ready/ready/ready ]; then
        echo "desktop: ready (display :${DISPLAY_NUM}, ${geometry}, noVNC 127.0.0.1:${NOVNC_PORT})"
        return 0
    fi
    echo "desktop: stopped or incomplete" >&2
    echo "  X display: ${display}" >&2
    echo "  VNC: ${vnc}" >&2
    echo "  noVNC: ${bridge}" >&2
    return 1
}

_browser() {
    local url="${1:-}" browser="" proxy="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
    local profile="${HOME}/.cache/safeyolo-browser/profile"
    local nssdb="${HOME}/.pki/nssdb"
    local ca="${SSL_CERT_FILE:-/usr/local/share/ca-certificates/safeyolo.crt}"
    local window_size="1280,800" width height
    local -a args
    [ -n "$url" ] || { echo "usage: guest-desktop browser URL" >&2; return 2; }
    _is_ready || { echo "error: start the desktop before launching a browser" >&2; return 1; }
    [ -r "$DBUS_ENV" ] && source "$DBUS_ENV"

    browser="$(_find_browser || true)"
    if [ -z "$browser" ]; then
        echo "browser capability unavailable; install Chromium in the agent rootfs" >&2
        return 127
    fi

    if [ -r "$GEOMETRY_FILE" ]; then
        read -r width height <"$GEOMETRY_FILE" || true
        window_size="${width:-1280},${height:-800}"
    fi

    # Chromium uses an NSS database on Linux. Import SafeYolo's current CA so
    # HTTPS browsing works through the enforced proxy without weakening TLS.
    if [ -r "$ca" ] && command -v certutil >/dev/null 2>&1; then
        mkdir -p "$nssdb"
        if [ ! -f "$nssdb/cert9.db" ]; then
            certutil -d "sql:${nssdb}" -N --empty-password \
                >/tmp/chrome-certutil.log 2>&1 || true
        fi
        certutil -d "sql:${nssdb}" -D -n "SafeYolo MITM Proxy" \
            >/dev/null 2>&1 || true
        certutil -d "sql:${nssdb}" -A -t "C,," \
            -n "SafeYolo MITM Proxy" -i "$ca" \
            >/tmp/chrome-certutil.log 2>&1 \
            || echo "warning: failed to import SafeYolo CA into ${nssdb}" >&2
    fi

    mkdir -p "$profile"
    args=(
        --no-sandbox
        --disable-dev-shm-usage
        --disable-gpu
        --disable-gpu-compositing
        --disable-gpu-rasterization
        --disable-accelerated-2d-canvas
        --disable-vulkan
        --use-gl=disabled
        --ozone-platform=x11
        --no-first-run
        --no-default-browser-check
        "--user-data-dir=${profile}"
        --remote-debugging-address=127.0.0.1
        --remote-debugging-port=9222
        --start-maximized
        --window-position=0,0
        "--window-size=${window_size}"
        --password-store=basic
    )
    [ -n "$proxy" ] && args+=("--proxy-server=${proxy}")
    [ -n "${NO_PROXY:-}" ] && args+=("--proxy-bypass-list=${NO_PROXY//,/;}")
    setsid "$browser" "${args[@]}" "$url" </dev/null >/tmp/chrome.log 2>&1 &
    _wait_for "${browser} debugging endpoint on 127.0.0.1:9222" \
        /tmp/chrome.log "_port_open 9222"
    echo "browser ready with ${browser} (log: /tmp/chrome.log)"
}

_terminal() {
    local terminal="" icon_hint=none
    _is_ready || { echo "error: start the desktop before launching a terminal" >&2; return 1; }
    [ -r "$DBUS_ENV" ] && source "$DBUS_ENV"
    terminal="$(_find_terminal || true)"
    if [ -z "$terminal" ]; then
        echo "terminal capability unavailable; install xterm in the agent rootfs" >&2
        return 127
    fi
    case "$terminal" in
        xterm)
            if [ -r "$WINDOW_MANAGER_FILE" ] && [ "$(cat "$WINDOW_MANAGER_FILE")" = openbox ]; then
                icon_hint="$OPENBOX_CONFIG_DIR/terminal-icon.xpm"
            fi
            # Arrow keys keep these shortcuts distinct from browser zoom.
            setsid xterm -ls -u8 -bg "#171c23" -fg "#c3dfec" -cr "#8ac2b1" \
                -fa monospace -fs 12 -xrm "XTerm*iconHint: $icon_hint" \
                -xrm 'XTerm*selectToClipboard: true' \
                -xrm 'XTerm*VT100.translations: #override\nCtrl Shift <Key>Up: larger-vt-font()\nCtrl Shift <Key>Down: smaller-vt-font()' \
                -title "Terminal | Font Ctrl+Shift+Up/Down" \
                </dev/null >/tmp/terminal.log 2>&1 &
            ;;
        *)
            setsid "$terminal" </dev/null >/tmp/terminal.log 2>&1 &
            ;;
    esac
    echo "terminal ready with ${terminal} (log: /tmp/terminal.log)"
}

action="${1:-start}"
shift || true
case "$action" in
    check) _check_capability ;;
    start) _start "$@" ;;
    status)
        if [ "${1:-}" = --display ]; then _display_ready; else _status; fi
        ;;
    stop)
        _stop
        echo "desktop stopped"
        ;;
    browser) _browser "$@" ;;
    applications)
        if _find_terminal >/dev/null; then printf '%s\n' terminal; fi
        if _find_browser >/dev/null; then printf '%s\n' browser; fi
        ;;
    terminal) _terminal ;;
    *)
        echo "usage: guest-desktop {check|start [WIDTHxHEIGHT]|status|stop|browser URL|terminal}" >&2
        exit 2
        ;;
esac
