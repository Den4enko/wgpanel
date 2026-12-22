// Package wg brings WireGuard in the kernel to the desired state.
//
// The work is split into three steps: a snapshot of the kernel (Snapshot), the
// difference (Diff) and the changes (Apply). Diff is a pure function, so all of
// the logic can be tested without root and without the kernel.
package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
)

var (
	ErrForeignKey   = errors.New("the interface already exists and its key does not match the state file")
	ErrNotWireGuard = errors.New("an interface with this name exists but is not WireGuard")
)

// Config is what the interface should look like.
type Config struct {
	PrivateKey store.Secret
	ListenPort int
	MTU        int
	Addresses  []netip.Prefix
	Peers      []Peer
	Routes     []netip.Prefix // networks behind peers
	Forwards   []Forward
}

// Snapshot is what the interface looks like in the kernel.
type Snapshot struct {
	Exists      bool
	IsWireGuard bool
	Up          bool
	PrivateKey  store.Secret
	ListenPort  int
	MTU         int
	Addresses   []netip.Prefix
	Peers       []Peer
	Routes      []netip.Prefix // only those created by the panel
	Forwards    []Forward
}

type Peer struct {
	PublicKey    wgtypes.Key
	PresharedKey store.Secret
	AllowedIPs   []netip.Prefix
}

func (p Peer) equal(q Peer) bool {
	return p.PublicKey == q.PublicKey && p.PresharedKey == q.PresharedKey &&
		slices.Equal(sorted(p.AllowedIPs), sorted(q.AllowedIPs))
}

// FromState builds the desired configuration. Disabled peers are left out, which
// removes them from the kernel.
func FromState(s *store.State) Config {
	c := Config{
		PrivateKey: s.Server.PrivateKey,
		ListenPort: s.Server.ListenPort,
		MTU:        s.Server.MTU,
		Addresses:  []netip.Prefix{s.Server.Address},
		Forwards:   forwards(s),
	}
	// The interface only needs IPv6 if at least one peer has it enabled.
	if slices.ContainsFunc(s.Peers, func(p store.Peer) bool { return p.Address6.IsValid() }) {
		c.Addresses = append(c.Addresses, s.Server.Address6)
	}
	for _, p := range s.Peers {
		if !p.Enabled {
			continue
		}
		allowed := []netip.Prefix{netip.PrefixFrom(p.Address, 32)}
		if p.Address6.IsValid() {
			allowed = append(allowed, netip.PrefixFrom(p.Address6, 128))
		}
		c.Peers = append(c.Peers, Peer{
			PublicKey:    p.PublicKey.Key,
			PresharedKey: p.PresharedKey,
			AllowedIPs:   append(allowed, p.Subnets...),
		})
		c.Routes = append(c.Routes, p.Subnets...)
	}
	return c
}

// Action is a single change in the kernel. The set is closed: isAction is not
// exported, so other packages cannot add actions of their own. Kernel.Apply
// handles them in a type switch.
type Action interface {
	isAction()
	String() string // for the log, without secrets
}

type (
	CreateLink struct{ MTU int }
	SetMTU     struct{ MTU int }
	SetDevice  struct {
		PrivateKey store.Secret
		ListenPort int
	}
	RemoveAddress struct{ Address netip.Prefix }
	AddAddress    struct{ Address netip.Prefix }
	SetUp         struct{}
	RemovePeer    struct{ PublicKey wgtypes.Key }
	SetPeer       struct {
		Peer   Peer
		Exists bool // the peer is already in the kernel, only its settings change
	}
	RemoveRoute struct{ Subnet netip.Prefix }
	AddRoute    struct{ Subnet netip.Prefix }
)

func (CreateLink) isAction()    {}
func (SetMTU) isAction()        {}
func (SetDevice) isAction()     {}
func (RemoveAddress) isAction() {}
func (AddAddress) isAction()    {}
func (SetUp) isAction()         {}
func (RemovePeer) isAction()    {}
func (SetPeer) isAction()       {}
func (RemoveRoute) isAction()   {}
func (AddRoute) isAction()      {}

func (a CreateLink) String() string {
	return fmt.Sprintf("create interface, MTU %d", a.MTU)
}
func (a SetMTU) String() string { return fmt.Sprintf("change MTU to %d", a.MTU) }
func (a SetDevice) String() string {
	return fmt.Sprintf("set key and port %d", a.ListenPort)
}
func (a RemoveAddress) String() string { return fmt.Sprintf("remove address %s", a.Address) }
func (a AddAddress) String() string {
	return fmt.Sprintf("assign address %s", a.Address)
}
func (a SetUp) String() string       { return "bring interface up" }
func (a RemovePeer) String() string  { return fmt.Sprintf("remove peer %s", a.PublicKey) }
func (a RemoveRoute) String() string { return fmt.Sprintf("remove route %s", a.Subnet) }
func (a AddRoute) String() string    { return fmt.Sprintf("add route %s", a.Subnet) }
func (a SetPeer) String() string {
	verb := "add"
	if a.Exists {
		verb = "update"
	}
	return fmt.Sprintf("%s peer %s, addresses %v", verb, a.Peer.PublicKey, a.Peer.AllowedIPs)
}

// checkOwner decides whether the interface is ours. Others must not be touched.
func checkOwner(key store.Secret, have Snapshot) error {
	if !have.Exists {
		return nil
	}
	if !have.IsWireGuard {
		return ErrNotWireGuard
	}
	// An interface without a key or peers is left behind when the panel is killed
	// between creating and configuring it. Without this it could not start again.
	unfinished := have.PrivateKey.IsZero() && len(have.Peers) == 0
	if have.PrivateKey != key && !unfinished {
		return ErrForeignKey
	}
	return nil
}

// Diff returns the actions that turn have into want, in execution order. The
// list is empty when everything already matches.
func Diff(want Config, have Snapshot) ([]Action, error) {
	if err := checkOwner(want.PrivateKey, have); err != nil {
		return nil, err
	}
	var acts []Action

	if !have.Exists {
		acts = append(acts, CreateLink{want.MTU})
	} else if have.MTU != want.MTU {
		acts = append(acts, SetMTU{want.MTU})
	}
	if have.PrivateKey != want.PrivateKey || have.ListenPort != want.ListenPort {
		acts = append(acts, SetDevice{want.PrivateKey, want.ListenPort})
	}

	// Remove the old address before assigning the new one. The other way around
	// a new address in the same subnet would become secondary, and the kernel
	// removes secondary addresses together with the primary.
	liveRoutes := have.Routes
	for _, a := range have.Addresses {
		if !slices.Contains(want.Addresses, a) {
			acts = append(acts, RemoveAddress{a})
			if a.Addr().Is4() {
				// Along with the last IPv4 address the kernel drops the interface's
				// routes, so all of them are added again below.
				liveRoutes = nil
			}
		}
	}
	for _, a := range want.Addresses {
		if !slices.Contains(have.Addresses, a) {
			acts = append(acts, AddAddress{a})
		}
	}
	if !have.Up {
		acts = append(acts, SetUp{})
	}

	wanted := make(map[wgtypes.Key]bool, len(want.Peers))
	for _, p := range want.Peers {
		wanted[p.PublicKey] = true
	}
	current := make(map[wgtypes.Key]Peer, len(have.Peers))
	for _, p := range have.Peers {
		current[p.PublicKey] = p
		if !wanted[p.PublicKey] {
			acts = append(acts, RemovePeer{p.PublicKey})
		}
	}
	for _, p := range want.Peers {
		if old, ok := current[p.PublicKey]; !ok || !p.equal(old) {
			acts = append(acts, SetPeer{Peer: p, Exists: ok})
		}
	}

	for _, r := range have.Routes {
		if !slices.Contains(want.Routes, r) {
			acts = append(acts, RemoveRoute{r})
		}
	}
	for _, r := range want.Routes {
		if !slices.Contains(liveRoutes, r) {
			acts = append(acts, AddRoute{r})
		}
	}
	return append(acts, diffForwards(want.Forwards, have.Forwards)...), nil
}

func sorted(ps []netip.Prefix) []netip.Prefix {
	return slices.SortedFunc(slices.Values(ps), func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
}
