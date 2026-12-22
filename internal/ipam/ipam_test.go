package ipam

import (
	"errors"
	"net/netip"
	"testing"
)

func addrs(ss ...string) (out []netip.Addr) {
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestNext(t *testing.T) {
	tests := []struct {
		name, subnet string
		used         []netip.Addr
		want         string // empty: no addresses left
	}{
		{"server took the first", "10.8.0.1/24", addrs("10.8.0.1"), "10.8.0.2"},
		{"fills the gap", "10.8.0.1/24", addrs("10.8.0.1", "10.8.0.2", "10.8.0.4"), "10.8.0.3"},
		{"server is not on the first address", "10.8.0.5/24", addrs("10.8.0.5"), "10.8.0.1"},
		{"crosses an octet", "10.8.0.0/23", rangeOf("10.8.0.1", 255), "10.8.1.0"},
		{"last free one", "10.8.0.0/30", addrs("10.8.0.1"), "10.8.0.2"},
		{"broadcast is not handed out", "10.8.0.0/30", addrs("10.8.0.1", "10.8.0.2"), ""},
		{"end of the address space", "255.255.255.252/30", addrs("255.255.255.253", "255.255.255.254"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Next(netip.MustParsePrefix(tt.subnet), tt.used)
			if tt.want == "" {
				if !errors.Is(err, ErrExhausted) {
					t.Fatalf("want ErrExhausted, got %v, %v", got, err)
				}
				return
			}
			if err != nil || got.String() != tt.want {
				t.Fatalf("got %v, %v; want %s", got, err, tt.want)
			}
		})
	}
}

func rangeOf(from string, n int) (out []netip.Addr) {
	a := netip.MustParseAddr(from)
	for range n {
		out = append(out, a)
		a = a.Next()
	}
	return out
}

func TestCheckSubnets(t *testing.T) {
	tests := []struct {
		name    string
		subnets []string
		ok      bool
	}{
		{"no subnets", nil, true},
		{"adjacent", []string{"192.168.2.0/24", "192.168.3.0/24"}, true},
		{"identical", []string{"192.168.2.0/24", "192.168.2.0/24"}, false},
		{"nested", []string{"192.168.0.0/16", "192.168.2.0/24"}, false},
		{"inside the VPN", []string{"10.8.0.128/25"}, false},
		{"covers the VPN", []string{"10.0.0.0/8"}, false},
		{"default route", []string{"0.0.0.0/0"}, false},
		{"host bits", []string{"192.168.2.5/24"}, false},
		{"loopback", []string{"127.0.0.0/8"}, false},
		{"IPv6", []string{"fd00::/64"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ps []netip.Prefix
			for _, s := range tt.subnets {
				ps = append(ps, netip.MustParsePrefix(s))
			}
			err := CheckSubnets(netip.MustParsePrefix("10.8.0.1/24"), ps)
			if (err == nil) != tt.ok {
				t.Fatalf("error = %v, want ok = %v", err, tt.ok)
			}
		})
	}
}
