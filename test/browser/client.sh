#!/bin/sh
# Connects a "phone" with the issued config, so that the panel has an online peer.
# It keeps running: run.cjs also opens the panel through it, from inside the VPN.
set -eu
cd "$(dirname "$0")/out"
podman run -d --name wgpanel-e2e-phone --security-opt label=disable --network wgpanel-e2e --cap-add=NET_ADMIN \
	localhost/wgpanel-e2e sleep 300 >/dev/null
IP=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' wgpanel-e2e)
ADDR=$(sed -n 's/^Address = \([0-9.]*\).*/\1/p' phone.conf)
grep -vE '^(Address|DNS|MTU)' phone.conf | sed "s/^Endpoint.*/Endpoint = $IP:51820/" |
	podman exec -i wgpanel-e2e-phone sh -c "cat >/tmp/c && ip link add c0 type wireguard && wg setconf c0 /tmp/c &&
		ip addr add $ADDR/24 dev c0 && ip link set c0 up"
rm -f phone.conf
