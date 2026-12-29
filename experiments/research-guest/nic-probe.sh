#!/bin/bash
set -eu
echo 'Controlled NIC timebox: 120 seconds; the host drops every frame.'
ip -j address
nic=$(ls /sys/class/net | sed '/^lo$/d')
test -n "$nic"
ip link set "$nic" down
ip link set "$nic" address 02:00:00:21:49:01
ip address add 198.18.0.2/24 dev "$nic"
ip link set "$nic" up
ip route add default via 198.18.0.1 dev "$nic"
ip -j address
ip route
python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(b'research-only', ('198.18.0.1', 4053))
try:
    s.recv(64)
except TimeoutError:
    print('isolated_peer_reply=timeout')
else:
    raise RuntimeError('Unexpected response from the drop-only peer')
PY
sleep 2
ip route delete default
ip address flush dev "$nic"
ip link set "$nic" down
echo 'NIC_PROBE_COMPLETE: guest root changed MAC, address and route; no forwarding was supplied'
