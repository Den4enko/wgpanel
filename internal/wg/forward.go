package wg

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Den4enko/wgpanel/internal/store"
)

// Forward is one port forwarding rule in the kernel: a single protocol, with the
// optional values filled in, so that rules can be compared with ==.
type Forward struct {
	Proto      store.Proto
	Port, Last uint16
	Target     netip.Addr
	TargetPort uint16 // the first one for a range
}

// String is also stored in the kernel as the comment of the rule, which is how a
// snapshot reads the rules back.
func (f Forward) String() string {
	return fmt.Sprintf("%s %d-%d to %s", f.Proto, f.Port, f.Last, netip.AddrPortFrom(f.Target, f.TargetPort))
}

func parseForward(s string) (Forward, error) {
	var f Forward
	var target string
	if _, err := fmt.Sscanf(s, "%s %d-%d to %s", &f.Proto, &f.Port, &f.Last, &target); err != nil {
		return Forward{}, err
	}
	ap, err := netip.ParseAddrPort(target)
	f.Target, f.TargetPort = ap.Addr(), ap.Port()
	return f, err
}

// forwards leaves out rules that lead to a disabled peer.
func forwards(s *store.State) (out []Forward) {
	for _, f := range s.Forwards {
		if p := s.Owner(f.Target); !f.Enabled || p == nil || !p.Enabled {
			continue
		}
		port := f.TargetPort
		if port == 0 {
			port = f.Port
		}
		for _, proto := range f.Proto.Protocols() {
			out = append(out, Forward{proto, f.Port, f.LastPort(), f.Target, port})
		}
	}
	return out
}

// SetForwards replaces all port forwarding rules at once. Gone lists the rules
// that no longer apply: their open connections have to be cut as well.
type SetForwards struct{ Want, Gone []Forward }

func (SetForwards) isAction() {}
func (a SetForwards) String() string {
	if len(a.Want) == 0 {
		return "remove port forwarding"
	}
	rules := make([]string, len(a.Want))
	for i, f := range a.Want {
		rules[i] = f.String()
	}
	return "forward ports: " + strings.Join(rules, ", ")
}

func diffForwards(want, have []Forward) []Action {
	gone := without(have, want)
	if len(gone) == 0 && len(without(want, have)) == 0 {
		return nil
	}
	return []Action{SetForwards{want, gone}}
}

// without returns the items of a that are not in b.
func without(a, b []Forward) []Forward {
	return slices.DeleteFunc(slices.Clone(a), func(f Forward) bool { return slices.Contains(b, f) })
}
