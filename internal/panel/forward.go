package panel

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

var ErrNoForward = errors.New("this port forwarding rule no longer exists")

// ForwardInput is what the user fills in.
type ForwardInput struct {
	Name          string
	Proto         store.Proto
	Port, PortEnd uint16 // PortEnd is zero for a single port
	Target        netip.Addr
	TargetPort    uint16 // zero: the same as Port
}

func (in ForwardInput) apply(f *store.Forward) {
	f.Name, f.Proto, f.Port, f.PortEnd = strings.TrimSpace(in.Name), in.Proto, in.Port, in.PortEnd
	f.Target, f.TargetPort = in.Target, in.TargetPort
}

func (p *Panel) AddForward(in ForwardInput) error {
	return p.updateForwards(func(s *store.State) (*store.Forward, error) {
		f := store.Forward{ID: rand.Text(), Enabled: true}
		in.apply(&f)
		s.Forwards = append(s.Forwards, f)
		return &f, nil
	})
}

func (p *Panel) EditForward(id string, in ForwardInput) error {
	return p.updateForwards(func(s *store.State) (*store.Forward, error) {
		f, err := findForward(s, id)
		if err == nil {
			in.apply(f)
		}
		return f, err
	})
}

func (p *Panel) SetForwardEnabled(id string, on bool) error {
	return p.updateForwards(func(s *store.State) (*store.Forward, error) {
		f, err := findForward(s, id)
		if err == nil {
			f.Enabled = on
		}
		return f, err
	})
}

func (p *Panel) DeleteForward(id string) error {
	return p.updateForwards(func(s *store.State) (*store.Forward, error) {
		n := len(s.Forwards)
		s.Forwards = slices.DeleteFunc(s.Forwards, func(f store.Forward) bool { return f.ID == id })
		if len(s.Forwards) == n {
			return nil, ErrNoForward
		}
		return nil, nil
	})
}

// updateForwards runs change, which returns the rule it has set, if any. Unlike
// other changes, this one is undone if the kernel does not accept the rules.
func (p *Panel) updateForwards(change func(*store.State) (*store.Forward, error)) error {
	return p.updateStrict(func(s *store.State) error {
		f, err := change(s)
		if err != nil || f == nil || !f.Enabled {
			return err
		}
		return p.checkPorts(f)
	}, wg.ErrForwards)
}

// checkPorts keeps a rule from taking over a port of the server itself: forwarding
// port 22 would lock the user out.
func (p *Panel) checkPorts(f *store.Forward) error {
	for _, proto := range f.Proto.Protocols() {
		used, err := p.kernel.Listening(proto)
		if err != nil {
			return fmt.Errorf("reading the ports in use: %w", err)
		}
		slices.Sort(used)
		for _, port := range used {
			if f.Port <= port && port <= f.LastPort() {
				return fmt.Errorf("port %d/%s is already used by a program on the server itself", port, proto)
			}
		}
	}
	return nil
}

func findForward(s *store.State, id string) (*store.Forward, error) {
	for i := range s.Forwards {
		if s.Forwards[i].ID == id {
			return &s.Forwards[i], nil
		}
	}
	return nil, ErrNoForward
}

type ForwardView struct {
	store.Forward
	Device       string // name of the peer the traffic goes through
	Behind       bool   // the target is in a network behind that peer
	DeviceActive bool
}

// Ports is the public port or range as the user types it.
func (f ForwardView) Ports() string {
	if f.PortEnd == 0 {
		return strconv.Itoa(int(f.Port))
	}
	return fmt.Sprintf("%d-%d", f.Port, f.PortEnd)
}

// To is the address of the device, with the port if it differs.
func (f ForwardView) To() string {
	if f.TargetPort == 0 {
		return f.Target.String()
	}
	return netip.AddrPortFrom(f.Target, f.TargetPort).String()
}

func (f ForwardView) ProtoLabel() string {
	if f.Proto == store.Both {
		return "TCP + UDP"
	}
	return strings.ToUpper(string(f.Proto))
}

func forwardViews(s *store.State) (out []ForwardView) {
	for _, f := range s.Forwards {
		v := ForwardView{Forward: f}
		if p := s.Owner(f.Target); p != nil {
			v.Device, v.Behind, v.DeviceActive = p.Name, p.Address != f.Target, p.Enabled
		}
		out = append(out, v)
	}
	return out
}

func (v View) Forward(id string) (ForwardView, error) {
	for _, f := range v.Forwards {
		if f.ID == id {
			return f, nil
		}
	}
	return ForwardView{}, ErrNoForward
}

// HasNetworks reports whether there is a network behind any device.
func (v View) HasNetworks() bool {
	return slices.ContainsFunc(v.Peers, func(p PeerView) bool { return len(p.Subnets) > 0 })
}

// ForwardsTo returns the names of the rules that lead to a device or behind it.
func (v View) ForwardsTo(peer PeerView) (names []string) {
	for _, f := range v.Forwards {
		if f.Target == peer.Address || slices.ContainsFunc(peer.Subnets, func(n netip.Prefix) bool { return n.Contains(f.Target) }) {
			names = append(names, f.Name)
		}
	}
	return names
}
