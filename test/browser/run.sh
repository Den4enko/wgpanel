#!/bin/sh
# Drives the panel in headless Chrome with a real wg0 in a rootless container.
# Needs node and google-chrome. Screenshots are left in test/browser/out.
set -eu
cd "$(dirname "$0")/../.."
trap 'podman rm -f -t 0 wgpanel-e2e >/dev/null 2>&1' EXIT
podman rm -f -t 0 wgpanel-e2e >/dev/null 2>&1 || true
mkdir -p test/browser/out
[ -d test/browser/node_modules ] || (cd test/browser && npm ci --ignore-scripts --silent)
printf 'FROM docker.io/library/alpine\nRUN apk add --no-cache wireguard-tools-wg iproute2\n' | podman build -q -t localhost/wgpanel-e2e - >/dev/null
podman run -d --name wgpanel-e2e --security-opt label=disable --cap-drop=all --cap-add=NET_ADMIN --read-only --tmpfs /data \
	-p 127.0.0.1:51831:51821 -e LISTEN=0.0.0.0:51821 -v "$PWD/bin/wgpanel:/wgpanel:ro" localhost/wgpanel-e2e /wgpanel serve >/dev/null
sleep 1
echo 'correct horse' | podman exec -i wgpanel-e2e /wgpanel passwd
cd test/browser && node run.cjs | tee out/log && ! grep -q FAIL out/log
