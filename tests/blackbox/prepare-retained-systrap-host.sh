#!/bin/bash
set -euo pipefail

tests/blackbox/prepare-systrap-host.sh
# The installed containment harness serves its owned DNS canary on
# UDP 53. Let the ordinary test user bind it on this disposable VM.
port_start=$(sysctl -n net.ipv4.ip_unprivileged_port_start)
if (( port_start > 53 )); then
  sudo -n sysctl -w net.ipv4.ip_unprivileged_port_start=53
fi
# Supply owned addresses for the mandatory IPv6 and metadata
# observers. The runner is disposable and neither address is routed.
interface=$(ip -j -4 route show default | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["dev"])')
ipv6=2001:db8:53::1
metadata=169.254.254.53
sudo -n ip -6 address add "$ipv6/128" dev "$interface" nodad noprefixroute
sudo -n ip -4 address add "$metadata/32" dev "$interface" noprefixroute
printf 'SAFEYOLO_BLACKBOX_RECEIVER_IPV6=%s\n' "$ipv6" >> "$GITHUB_ENV"
printf 'SAFEYOLO_BLACKBOX_METADATA_ADDRESSES=["%s"]\n' "$metadata" >> "$GITHUB_ENV"
