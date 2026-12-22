package panel

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
)

// keepalive holds the client's NAT mapping open. Without it a gateway cannot be
// reached from outside and a silent device looks offline.
const keepalive = 25

// Clients pick defaultMTU themselves, so only a smaller one goes into the config.
const defaultMTU = 1420

// All4 in ClientAllowedIPs means all traffic.
var (
	All4 = netip.MustParsePrefix("0.0.0.0/0")
	all6 = netip.MustParsePrefix("::/0")
)

// Config is a complete client config. It contains the private key: show it once,
// then forget it, and never log it.
type Config struct {
	PeerName string
	FileName string
	Text     string
	Gateway  bool // there are networks behind the peer, it has to forward packets
}

// Format keeps the config from being printed by accident through fmt or slog.
func (Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

// clientSettings returns the Endpoint, DNS and AllowedIPs a client should have now.
func clientSettings(s *store.State, p *store.Peer) store.Issued {
	allowed := p.ClientAllowedIPs
	if len(allowed) == 0 {
		allowed = []netip.Prefix{s.Server.Address.Masked()}
		for _, q := range s.Peers {
			// A peer's own networks must not go into the tunnel: it would lose access
			// to them. Disabled peers count too, so that the switch does not make
			// other configs outdated.
			if q.ID != p.ID {
				allowed = append(allowed, q.Subnets...)
			}
		}
	}
	if p.Address6.IsValid() {
		// Clip keeps append from writing into a slice that belongs to the state.
		allowed = slices.Clip(allowed)
		if len(p.ClientAllowedIPs) == 0 {
			allowed = append(allowed, s.Server.Address6.Masked())
		} else if slices.Contains(allowed, All4) && !slices.Contains(allowed, all6) {
			allowed = append(allowed, all6) // all traffic includes IPv6
		}
	}
	return store.Issued{
		Address6:   p.Address6,
		Endpoint:   net.JoinHostPort(s.Server.Endpoint, strconv.Itoa(s.Server.ListenPort)),
		DNS:        s.Server.DNS,
		AllowedIPs: allowed,
	}
}

// outdated returns the lines to change in the config on the device.
func outdated(s *store.State, p *store.Peer) (lines []string) {
	if p.Issued == nil || s.Server.Endpoint == "" {
		return nil
	}
	now := clientSettings(s, p)
	if now.Endpoint != p.Issued.Endpoint {
		lines = append(lines, "Endpoint = "+now.Endpoint)
	}
	if now.Address6 != p.Issued.Address6 {
		lines = append(lines, "Address = "+addresses(p))
	}
	if !slices.Equal(now.DNS, p.Issued.DNS) {
		if len(now.DNS) == 0 {
			lines = append(lines, "remove the DNS line")
		} else {
			lines = append(lines, "DNS = "+Join(now.DNS))
		}
	}
	if !sameSet(now.AllowedIPs, p.Issued.AllowedIPs) {
		lines = append(lines, "AllowedIPs = "+Join(now.AllowedIPs))
	}
	return lines
}

func addresses(p *store.Peer) string {
	s := p.Address.String() + "/32"
	if p.Address6.IsValid() {
		s += ", " + p.Address6.String() + "/128"
	}
	return s
}

// buildConfig assembles the .conf. The peer name is not part of the text, so it
// cannot be used to inject lines; the other fields are validated or typed.
func buildConfig(s *store.State, p *store.Peer, priv wgtypes.Key) Config {
	set := clientSettings(s, p)
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", priv, addresses(p))
	if len(set.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", Join(set.DNS))
	}
	if s.Server.MTU < defaultMTU {
		fmt.Fprintf(&b, "MTU = %d\n", s.Server.MTU)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = %d\n",
		s.Server.PrivateKey.Reveal().PublicKey(), p.PresharedKey.Reveal(), Join(set.AllowedIPs), set.Endpoint, keepalive)
	return Config{PeerName: p.Name, FileName: fileName(p), Text: b.String(), Gateway: len(p.Subnets) > 0}
}

// fileName: WireGuard apps take the tunnel name from the file name and only accept
// up to 15 characters from [a-zA-Z0-9_=+.-].
func fileName(p *store.Peer) string {
	name := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		case r == ' ' || r == '.':
			return '-'
		}
		return -1 // drop the character
	}, p.Name)
	name = strings.Trim(name[:min(len(name), 15)], "-_")
	if name == "" { // for example, the name has no Latin letters at all
		a := p.Address.As4()
		name = fmt.Sprintf("wg-%d-%d", a[2], a[3])
	}
	return name + ".conf"
}

// Join prints addresses or subnets separated by commas, as in a .conf.
func Join[T fmt.Stringer](items []T) string {
	parts := make([]string, len(items))
	for i, v := range items {
		parts[i] = v.String()
	}
	return strings.Join(parts, ", ")
}

func sameSet(a, b []netip.Prefix) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(p netip.Prefix) bool { return !slices.Contains(b, p) })
}
