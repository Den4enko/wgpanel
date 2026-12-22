package wg

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Den4enko/wgpanel/internal/store"
)

// The panel owns this nftables table and touches no other.
var table = &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "wgpanel_forward"}

const ctStatusDNAT = 1 << 5 // IPS_DST_NAT

func readForwards() ([]Forward, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, err
	}
	if t, err := findTable(c); t == nil {
		return nil, err
	}
	rules, err := c.GetRules(table, &nftables.Chain{Name: "prerouting", Table: table})
	if err != nil {
		return nil, err
	}
	var out []Forward
	for _, r := range rules {
		comment, _ := userdata.GetString(r.UserData, userdata.TypeComment)
		f, err := parseForward(comment)
		if err != nil {
			f = Forward{} // unknown rule: matches nothing wanted, so the table is replaced
		}
		out = append(out, f)
	}
	return out, nil
}

func findTable(c *nftables.Conn) (*nftables.Table, error) {
	tables, err := c.ListTablesOfFamily(table.Family)
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if t.Name == table.Name {
			return t, nil
		}
	}
	return nil, nil
}

// setForwards replaces the whole table in a single transaction: the kernel applies
// either all of it or nothing.
func setForwards(iface string, a SetForwards) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	// Adding before deleting avoids an error when there is no table yet.
	c.AddTable(table)
	c.DelTable(table)
	if len(a.Want) > 0 {
		c.AddTable(table)
		pre := c.AddChain(&nftables.Chain{
			Name: "prerouting", Table: table, Type: nftables.ChainTypeNAT,
			Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest,
		})
		for _, f := range a.Want {
			c.AddRule(&nftables.Rule{Table: table, Chain: pre, Exprs: dnat(f),
				UserData: userdata.AppendString(nil, userdata.TypeComment, f.String())})
		}
		post := c.AddChain(&nftables.Chain{
			Name: "postrouting", Table: table, Type: nftables.ChainTypeNAT,
			Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource,
		})
		c.AddRule(&nftables.Rule{Table: table, Chain: post, Exprs: masquerade(iface)})
	}
	if err := c.Flush(); err != nil {
		return err
	}
	return cutConnections(a.Gone)
}

// dnat is: fib daddr type local meta l4proto tcp th dport 80 dnat to 10.8.0.2:8080
//
// Only packets addressed to the server itself match, not those passing through.
func dnat(f Forward) []expr.Any {
	proto := byte(unix.IPPROTO_TCP)
	if f.Proto == store.UDP {
		proto = unix.IPPROTO_UDP
	}
	port := binaryutil.BigEndian.PutUint16
	rule := []expr.Any{
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: port(f.Port)},
		&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: port(f.Last)},
		&expr.Immediate{Register: 1, Data: f.Target.AsSlice()},
	}
	nat := &expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1}
	if f.TargetPort != f.Port {
		rule = append(rule, &expr.Immediate{Register: 2, Data: port(f.TargetPort)})
		nat.RegProtoMin = 2
	}
	return append(rule, nat)
}

// masquerade is: oifname "wg0" ct status dnat masquerade
//
// Devices only accept packets from the VPN subnet and would drop those with the
// visitor's own address, so forwarded connections come from the server's.
func masquerade(iface string) []expr.Any {
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, iface)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(ctStatusDNAT), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
		&expr.Masq{},
	}
}

// cutConnections forgets connections opened through removed rules. Without this
// they would go on for as long as there is traffic.
func cutConnections(gone []Forward) error {
	if len(gone) == 0 {
		return nil
	}
	_, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, through(gone))
	if err != nil {
		return fmt.Errorf("closing open connections: %w", err)
	}
	return nil
}

type through []Forward

func (t through) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return slices.ContainsFunc(t, func(f Forward) bool {
		proto := uint8(unix.IPPROTO_TCP)
		if f.Proto == store.UDP {
			proto = unix.IPPROTO_UDP
		}
		port := flow.Forward.DstPort
		return flow.Forward.Protocol == proto && f.Port <= port && port <= f.Last &&
			flow.Reverse.SrcIP.Equal(net.IP(f.Target.AsSlice())) && !flow.Forward.DstIP.Equal(flow.Reverse.SrcIP)
	})
}

// Forwarding reports whether the host passes IPv4 packets on.
func (l Linux) Forwarding() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return err == nil && strings.TrimSpace(string(b)) != "0"
}

// Listening returns the ports that programs on the server itself accept
// connections on, except those only reachable from the server.
func (l Linux) Listening(proto store.Proto) ([]uint16, error) {
	var out []uint16
	for _, name := range []string{string(proto), string(proto) + "6"} {
		b, err := os.ReadFile("/proc/net/" + name)
		if errors.Is(err, fs.ErrNotExist) { // no IPv6
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, parseListening(string(b))...)
	}
	return out, nil
}

// parseListening reads the format of /proc/net/tcp and /proc/net/udp:
//
//	sl  local_address rem_address   st ...
//	 0: 0100007F:CA6D 00000000:0000 0A ...
func parseListening(s string) (out []uint16) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		// 0A is a listening TCP socket, 07 a UDP socket that is not connected.
		if len(f) < 4 || (f[3] != "0A" && f[3] != "07") {
			continue
		}
		host, portHex, _ := strings.Cut(f[1], ":")
		raw, err := hex.DecodeString(host)
		port, portErr := strconv.ParseUint(portHex, 16, 16)
		if err != nil || portErr != nil || len(raw)%4 != 0 {
			continue
		}
		// The address is printed as 32-bit numbers in the byte order of the CPU.
		for i := 0; i < len(raw); i += 4 {
			binary.BigEndian.PutUint32(raw[i:], binary.NativeEndian.Uint32(raw[i:]))
		}
		if a, ok := netip.AddrFromSlice(raw); ok && !a.Unmap().IsLoopback() {
			out = append(out, uint16(port))
		}
	}
	return out
}
