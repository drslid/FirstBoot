#!/bin/sh
# Runs INSIDE the sandbox container: a "phone" in a network namespace connects to the server's WireGuard with the
# configuration FirstBoot generated (/etc/firstboot/devices/<name>.conf), so the installer sees a real handshake.
# Usage: phone.sh [device-name]   (needs wireguard-tools and iproute2, installed by step 09)
set -eu
NAME="${1:-phone}"
CONF="/etc/firstboot/devices/$NAME.conf"
[ -f "$CONF" ] || { echo "no $CONF yet" >&2; exit 1; }

ADDR=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "$CONF" | head -1)
SERVER=$(sed -n 's#^AllowedIPs *= *\([0-9.]*\)/.*#\1#p' "$CONF" | head -1)
ip netns del phone 2>/dev/null || true
ip link del wgphone 2>/dev/null || true
ip netns add phone
ip link add wgphone type wireguard
wg setconf wgphone /dev/stdin <<EOF
$(wg-quick strip "$CONF")
EOF
# the real endpoint is the machine's public address, which a container cannot reach from itself: use loopback
SERVER_KEY=$(sed -n 's/^PublicKey *= *//p' "$CONF" | head -1)
wg set wgphone peer "$SERVER_KEY" endpoint 127.0.0.1:51820
ip link set wgphone netns phone
ip -n phone addr add "$ADDR/24" dev wgphone
ip -n phone link set lo up
ip -n phone link set wgphone up
ip -n phone route add 10.44.0.0/24 dev wgphone 2>/dev/null || true
# one packet is enough to start the handshake
ip netns exec phone ping -c 2 -W 2 "${SERVER:-10.44.0.1}" >/dev/null 2>&1 || true
ip netns exec phone wg show wgphone latest-handshakes
