package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
)

// routeProtocol marks the panel's routes, which is how reconcile tells them from
// foreign ones. The number is not used in /etc/iproute2/rt_protos.
const routeProtocol netlink.RouteProtocol = 87

// Linux is the real Kernel. Sockets are opened for each operation and closed right
// away, so nothing is held in memory in between.
type Linux struct{ Name string }

func (l Linux) Snapshot() (Snapshot, error) {
	s, err := l.link()
	if err != nil {
		return Snapshot{}, err
	}
	// Without nftables on the host the VPN still works. If there are rules to set,
	// applying them reports the reason.
	s.Forwards, _ = readForwards()
	return s, nil
}

func (l Linux) link() (Snapshot, error) {
	link, err := netlink.LinkByName(l.Name)
	// errors.As looks for an error of the given type in the chain.
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return Snapshot{}, nil
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("reading interface %s: %w", l.Name, err)
	}

	s := Snapshot{
		Exists:      true,
		IsWireGuard: link.Type() == "wireguard",
		Up:          link.Attrs().Flags&net.FlagUp != 0,
		MTU:         link.Attrs().MTU,
	}
	if !s.IsWireGuard {
		return s, nil
	}

	dev, err := l.device()
	if err != nil {
		return Snapshot{}, fmt.Errorf("reading WireGuard settings: %w", err)
	}
	s.PrivateKey = store.NewSecret(dev.PrivateKey)
	s.ListenPort = dev.ListenPort
	for _, p := range dev.Peers {
		peer := Peer{PublicKey: p.PublicKey, PresharedKey: store.NewSecret(p.PresharedKey)}
		for _, n := range p.AllowedIPs {
			peer.AllowedIPs = append(peer.AllowedIPs, toPrefix(&n))
		}
		s.Peers = append(s.Peers, peer)
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return Snapshot{}, fmt.Errorf("reading addresses: %w", err)
	}
	for _, a := range addrs {
		if !a.IP.IsLinkLocalUnicast() { // fe80:: is assigned by the kernel
			s.Addresses = append(s.Addresses, toPrefix(a.IPNet))
		}
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{LinkIndex: link.Attrs().Index, Protocol: routeProtocol},
		netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return Snapshot{}, fmt.Errorf("reading routes: %w", err)
	}
	for _, r := range routes {
		if r.Dst != nil {
			s.Routes = append(s.Routes, toPrefix(r.Dst))
		}
	}
	return s, nil
}

func (l Linux) Apply(a Action) error {
	if c, ok := a.(CreateLink); ok {
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.MTU = l.Name, c.MTU
		err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
		if errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("the wireguard module is not loaded on the host (modprobe wireguard): %w", err)
		}
		return err
	}

	if f, ok := a.(SetForwards); ok {
		return setForwards(l.Name, f)
	}

	link, err := netlink.LinkByName(l.Name)
	if err != nil {
		return err
	}
	switch a := a.(type) { // in each case a already has the right type
	case SetMTU:
		return netlink.LinkSetMTU(link, a.MTU)
	case SetDevice:
		key := a.PrivateKey.Reveal()
		return l.configure(wgtypes.Config{PrivateKey: &key, ListenPort: &a.ListenPort})
	case RemoveAddress:
		return netlink.AddrDel(link, &netlink.Addr{IPNet: toIPNet(a.Address)})
	case AddAddress:
		err := netlink.AddrAdd(link, &netlink.Addr{IPNet: toIPNet(a.Address)})
		if a.Address.Addr().Is6() && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP)) {
			return fmt.Errorf("IPv6 is disabled on the host: %w", err)
		}
		return err
	case SetUp:
		return netlink.LinkSetUp(link)
	case RemovePeer:
		return l.configurePeer(wgtypes.PeerConfig{PublicKey: a.PublicKey, Remove: true})
	case SetPeer:
		psk := a.Peer.PresharedKey.Reveal()
		pc := wgtypes.PeerConfig{
			PublicKey:         a.Peer.PublicKey,
			PresharedKey:      &psk,
			UpdateOnly:        a.Exists,
			ReplaceAllowedIPs: true,
		}
		for _, p := range a.Peer.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, *toIPNet(p))
		}
		return l.configurePeer(pc)
	case AddRoute:
		return addRoute(link, a.Subnet)
	case RemoveRoute:
		err := netlink.RouteDel(route(link, a.Subnet))
		if errors.Is(err, unix.ESRCH) { // already removed by the kernel along with the address
			return nil
		}
		return err
	default:
		return fmt.Errorf("unknown action %T", a)
	}
}

func (l Linux) Stats() (map[wgtypes.Key]Stats, error) {
	dev, err := l.device()
	if err != nil {
		return nil, fmt.Errorf("reading statistics of %s: %w", l.Name, err)
	}
	out := make(map[wgtypes.Key]Stats, len(dev.Peers))
	for _, p := range dev.Peers {
		out[p.PublicKey] = Stats{LastHandshake: p.LastHandshakeTime, Rx: p.ReceiveBytes, Tx: p.TransmitBytes}
	}
	return out, nil
}

func (l Linux) DeleteLink() error {
	link, err := netlink.LinkByName(l.Name)
	if err != nil {
		return err
	}
	return netlink.LinkDel(link)
}

func (l Linux) device() (*wgtypes.Device, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.Device(l.Name)
}

func (l Linux) configure(cfg wgtypes.Config) error {
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	return c.ConfigureDevice(l.Name, cfg)
}

// configurePeer changes a single peer. ReplacePeers stays false: with true the
// kernel would drop all the others together with their sessions.
func (l Linux) configurePeer(p wgtypes.PeerConfig) error {
	return l.configure(wgtypes.Config{ReplacePeers: false, Peers: []wgtypes.PeerConfig{p}})
}

func route(link netlink.Link, dst netip.Prefix) *netlink.Route {
	return &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       toIPNet(dst),
		Scope:     netlink.SCOPE_LINK,
		Protocol:  routeProtocol,
	}
}

// addRoute avoids RouteReplace on purpose: it would silently replace a foreign
// route to the same network.
func addRoute(link netlink.Link, dst netip.Prefix) error {
	r := route(link, dst)
	err := netlink.RouteAdd(r)
	if !errors.Is(err, unix.EEXIST) {
		return err
	}
	existing, listErr := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{Dst: r.Dst}, netlink.RT_FILTER_DST)
	if listErr != nil {
		return listErr
	}
	for _, e := range existing {
		if e.LinkIndex == r.LinkIndex && e.Protocol == routeProtocol {
			return nil // our route is already there
		}
	}
	return fmt.Errorf("the host already has a foreign route to %s: %w", dst, err)
}

// wgctrl and netlink use the older net.IPNet, the rest of the code netip.Prefix,
// which can be compared with == and used as a map key.

func toPrefix(n *net.IPNet) netip.Prefix {
	addr, _ := netip.AddrFromSlice(n.IP)
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones)
}

func toIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}
