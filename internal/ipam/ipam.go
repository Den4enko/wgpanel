// Package ipam hands out peer addresses and checks that subnets do not overlap.
//
// Pure computation only: no disk, no network.
package ipam

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrExhausted means the subnet has no free addresses left.
var ErrExhausted = errors.New("no free addresses left in the subnet")

// Next returns the lowest free address of the subnet. used must contain every
// taken address: the server's and those of all peers, including disabled ones.
func Next(subnet netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	taken := make(map[netip.Addr]bool, len(used))
	for _, a := range used {
		taken[a] = true
	}
	for a := subnet.Masked().Addr(); subnet.Contains(a); a = a.Next() {
		if !taken[a] && IsHost(subnet, a) {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s: %w", subnet.Masked(), ErrExhausted)
}

// IsHost reports whether the address can be given to a device: it is inside the
// subnet and is neither the network address (first) nor broadcast (last).
func IsHost(subnet netip.Prefix, a netip.Addr) bool {
	first := subnet.Masked().Addr()
	// The address after the last one is outside the subnet. For 255.255.255.255
	// Next() returns the zero Addr, and Contains is false for it as well.
	return subnet.Contains(a) && a != first && subnet.Contains(a.Next())
}

// CheckSubnets checks the subnets behind peers: each one is valid and overlaps
// neither the VPN subnet nor any other.
func CheckSubnets(vpn netip.Prefix, subnets []netip.Prefix) error {
	for i, s := range subnets {
		if err := checkSubnet(s); err != nil {
			return err
		}
		if s.Overlaps(vpn) {
			return fmt.Errorf("subnet %s overlaps the VPN subnet %s", s, vpn.Masked())
		}
		for _, other := range subnets[:i] {
			if s.Overlaps(other) {
				return fmt.Errorf("subnets %s and %s overlap", other, s)
			}
		}
	}
	return nil
}

func checkSubnet(s netip.Prefix) error {
	switch {
	case !s.IsValid():
		return errors.New("invalid subnet")
	case !s.Addr().Is4():
		return fmt.Errorf("subnet %s: only IPv4 is supported", s)
	case s.Bits() == 0:
		// Such a subnet would pull all of the host's traffic into the tunnel.
		return fmt.Errorf("subnet %s: a default route through a peer is not allowed", s)
	case s != s.Masked():
		return fmt.Errorf("subnet %s has host bits set, did you mean %s?", s, s.Masked())
	case s.Addr().IsLoopback() || s.Addr().IsMulticast() || s.Addr().IsUnspecified():
		return fmt.Errorf("subnet %s is a reserved range", s)
	}
	return nil
}
