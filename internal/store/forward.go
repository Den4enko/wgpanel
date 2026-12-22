package store

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Forward sends a public port of the server to a device in the VPN or to an
// address in a network behind one. IPv4 only.
type Forward struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Proto Proto  `json:"proto"`
	Port  uint16 `json:"port"`
	// PortEnd is the last port of a range, or zero for a single port.
	PortEnd uint16     `json:"port_end,omitempty"`
	Target  netip.Addr `json:"target"`
	// TargetPort is zero when the port stays the same, as it always does in a range.
	TargetPort uint16 `json:"target_port,omitempty"`
	Enabled    bool   `json:"enabled"`
}

type Proto string

const (
	TCP  Proto = "tcp"
	UDP  Proto = "udp"
	Both Proto = "both"
)

// Protocols expands Both.
func (p Proto) Protocols() []Proto {
	if p == Both {
		return []Proto{TCP, UDP}
	}
	return []Proto{p}
}

// LastPort is the end of the range, or Port itself for a single port.
func (f Forward) LastPort() uint16 { return max(f.Port, f.PortEnd) }

func (f Forward) has(p Proto) bool { return f.Proto == Both || f.Proto == p }

func (f Forward) overlaps(g Forward) bool {
	return (f.has(TCP) && g.has(TCP) || f.has(UDP) && g.has(UDP)) &&
		f.Port <= g.LastPort() && g.Port <= f.LastPort()
}

// Owner returns the peer that traffic to the address goes through: the one with
// this address, or the one with a network that contains it.
func (s *State) Owner(a netip.Addr) *Peer {
	for i, p := range s.Peers {
		if p.Address == a || slices.ContainsFunc(p.Subnets, func(n netip.Prefix) bool { return n.Contains(a) }) {
			return &s.Peers[i]
		}
	}
	return nil
}

func (s *State) validateForwards() error {
	ids := map[string]bool{}
	for i, f := range s.Forwards {
		var err error
		switch {
		case f.ID == "" || ids[f.ID]:
			err = errors.New("empty or duplicate id")
		case !validName(f.Name):
			err = errors.New("the name must be non-empty, up to 64 characters and on a single line")
		case f.Proto != TCP && f.Proto != UDP && f.Proto != Both:
			err = errors.New("the protocol must be tcp, udp or both")
		case f.Port == 0:
			err = errors.New("the public port must be between 1 and 65535")
		case f.PortEnd != 0 && f.PortEnd <= f.Port:
			err = errors.New("the last port of a range must be greater than the first")
		case f.PortEnd != 0 && f.TargetPort != 0:
			err = errors.New("a range keeps its port numbers, leave the device port empty")
		case f.has(UDP) && int(f.Port) <= s.Server.ListenPort && s.Server.ListenPort <= int(f.LastPort()):
			err = fmt.Errorf("UDP port %d is used by WireGuard itself", s.Server.ListenPort)
		case !f.Target.Is4() || s.Owner(f.Target) == nil:
			err = fmt.Errorf("%s is neither a device nor an address in a network behind one", f.Target)
		}
		for _, g := range s.Forwards[:i] {
			if err == nil && f.overlaps(g) {
				err = fmt.Errorf("the port is already forwarded by %q", g.Name)
			}
		}
		if err != nil {
			return fmt.Errorf("port forwarding %q: %w", f.Name, err)
		}
		ids[f.ID] = true
	}
	return nil
}
