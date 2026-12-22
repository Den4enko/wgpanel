#!/bin/sh
# Connects a "phone" with the issued config, so that the panel has an online peer.
cd "$(dirname "$0")/out"
grep -vE '^(Address|DNS|MTU)' phone.conf | sed 's/^Endpoint.*/Endpoint = 127.0.0.1:51820/' |
	podman run --rm -i --security-opt label=disable --network container:wgpanel-e2e --cap-add=NET_ADMIN localhost/wgpanel-e2e \
		sh -c 'cat >/tmp/c && ip link add c0 type wireguard && wg setconf c0 /tmp/c && ip link set c0 up && sleep 1'
rm -f phone.conf
