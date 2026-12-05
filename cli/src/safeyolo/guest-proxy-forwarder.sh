#!/bin/sh
# Guest-side proxy forwarder.
#
# Bridges the agent's HTTP_PROXY target (127.0.0.1:8080 TCP inside the
# sandbox) to the host-side SafeYolo proxy via one of:
#
#   UDS (Linux / gVisor): /safeyolo/proxy/proxy.sock — resolved through
#     a stable, private per-agent directory mount.
#   vsock (macOS / VZ):   port 1080 on the host CID — safeyolo-vm's
#     VSockProxyRelay accepts and forwards to the agent's Rust proxy socket.
#
# Linux owns its listener in per-run init. VZ also starts the vsock relay
# during static init for the snapshot path.
#
# Runs as a daemon started by guest-init-per-run; exits on SIGTERM / VM
# shutdown.
set -eu

LISTEN_PORT="${1:-8080}"
UDS_PATH="${2:-/safeyolo/proxy/proxy.sock}"
VSOCK_HOST_CID=2
VSOCK_HOST_PORT=1080
# Linux mounts the private directory before the proxy socket is available.
# Keep the Unix route during a rebind. Init prepares the process-name symlink
# while privileged, then runs the listener and every upstream connect as agent.
ln -sf "$(command -v socat)" /run/sy-proxy-relay
if [ -n "${SAFEYOLO_RELAY_RUN_ID:-}" ] || [ -S "$UDS_PATH" ]; then
    helper="$(dirname "$0")/safeyolo-guest"
    if [ "$(id -u)" = 0 ]; then
        exec setpriv --reuid=agent --regid=agent --init-groups \
            "$helper" proxy-forwarder "$LISTEN_PORT" "$UDS_PATH" /run/sy-proxy-relay
    fi
    exec "$helper" proxy-forwarder "$LISTEN_PORT" "$UDS_PATH" /run/sy-proxy-relay
fi

# VZ reserves six shell and two terminal connections in the host helper.
# DOC: docs/DEVELOPERS.md
upstream="VSOCK-CONNECT:$VSOCK_HOST_CID:$VSOCK_HOST_PORT,retry=20,interval=0.25"
echo "[guest-proxy-forwarder] 127.0.0.1:${LISTEN_PORT} -> ${upstream} (running as agent)" >&2
# Keep one directional summary per exiting pump in the existing guest console.
# Older images can still forward without statistics. No payload logging.
set --
if /run/sy-proxy-relay -h 2>/dev/null | grep -q -- '--statistics'; then
    set -- --statistics -lp sy-proxy-relay
fi
exec /run/sy-proxy-relay "$@" -t 600 \
    "TCP-LISTEN:${LISTEN_PORT},bind=127.0.0.1,reuseaddr,fork,su=agent,max-children=232,backlog=128" \
    "$upstream"
