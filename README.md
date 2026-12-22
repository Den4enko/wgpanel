# wgpanel

[![Build](https://github.com/Den4enko/wgpanel/actions/workflows/build.yml/badge.svg)](https://github.com/Den4enko/wgpanel/actions/workflows/build.yml)

A small web panel for WireGuard: one static Go binary, about 10 MB of RAM.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dark.png">
  <img src="docs/light.png" alt="The wgpanel device list">
</picture>

- **The VPN does not depend on the panel.** WireGuard runs in the kernel; restarting or updating the panel does not drop connections.
- **Client private keys are never stored.** The config and QR code are shown once.
- **Networks behind a device**, for example your home LAN through a gateway. Routes are managed for you.
- **Split tunnel or all traffic** per device, with optional IPv6 inside the VPN.
- **Minimal privileges:** only `NET_ADMIN`, a read-only container, no shell in the image.

## Install

You need a Linux host with rootful Podman and the `wireguard` kernel module. Run as root:

```sh
echo wireguard > /etc/modules-load.d/wireguard.conf && modprobe wireguard
install -d -m 0700 /var/lib/wgpanel
curl -fsSL -o /etc/containers/systemd/wgpanel.container \
  https://raw.githubusercontent.com/Den4enko/wgpanel/main/deploy/wgpanel.container
systemctl daemon-reload && systemctl start wgpanel
podman exec -it systemd-wgpanel /wgpanel passwd
```

Open UDP port 51820 in your firewall. The panel listens on `127.0.0.1:51821`: put it behind an
HTTPS reverse proxy that sets `X-Forwarded-For`, or use an SSH tunnel:

```sh
ssh -N -L 51821:127.0.0.1:51821 user@server   # then open http://localhost:51821
```

### Forwarding

To reach other devices, networks behind them or the internet through the VPN, the host has to
forward packets:

```sh
printf 'net.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n' > /etc/sysctl.d/90-wgpanel.conf
sysctl --system
```

Internet access also needs NAT. [`deploy/host.nft`](deploy/host.nft) is an example ruleset with NAT
and a firewall. Its `input` chain only allows the listed ports, so check your SSH port before
loading it.

## Configuration

| Variable | Default | |
|---|---|---|
| `DATA_DIR` | `/data` | State and password hash |
| `LISTEN` | `127.0.0.1:51821` | Address of the panel |
| `WG_ADDRESS` | `10.8.0.1/24` | Server address and VPN subnet, first run only |
| `WG_PORT` | `51820` | UDP port, first run only |
| `WG_MTU` | `1420` | Interface MTU, first run only |
| `WG_ENDPOINT` | | Public address of the server, first run only |

`wgpanel teardown` removes the interface and keeps the state file.

To install updates automatically, run `systemctl enable --now podman-auto-update.timer`. If a new
version does not become healthy, Podman goes back to the previous one.

## Development

Only Podman is needed; the last three also need the `wireguard` module, and `browser` needs Node.js
and Chrome.

```sh
./dev.sh build         # bin/wgpanel
./dev.sh test          # gofmt, vet, unit tests
./dev.sh lint          # golangci-lint
./dev.sh integration   # a real wg0 in an isolated network
./dev.sh lab           # phone → server → gateway → home network
./dev.sh browser       # the UI in headless Chrome
```

## License

[Apache 2.0](LICENSE)
