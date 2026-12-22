package wg

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
)

var (
	serverKey = store.NewSecret(wgtypes.Key{1})
	addr      = netip.MustParsePrefix("10.8.0.1/24")
	addr6     = netip.MustParsePrefix("fd00::1/64")
	phone6    = peer(2, "10.8.0.2/32", "fd00::2/128")
	home      = netip.MustParsePrefix("192.168.2.0/24")
	phone     = peer(2, "10.8.0.2/32")
	lxc       = peer(3, "10.8.0.3/32", "192.168.2.0/24")
)

func peer(id byte, ips ...string) Peer {
	p := Peer{PublicKey: wgtypes.Key{id}, PresharedKey: store.NewSecret(wgtypes.Key{id, id})}
	for _, s := range ips {
		p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix(s))
	}
	return p
}

func wantConfig() Config {
	return Config{
		PrivateKey: serverKey, ListenPort: 51820, MTU: 1420, Addresses: []netip.Prefix{addr},
		Peers: []Peer{phone, lxc}, Routes: []netip.Prefix{home},
	}
}

func inSync() Snapshot {
	return Snapshot{
		Exists: true, IsWireGuard: true, Up: true,
		PrivateKey: serverKey, ListenPort: 51820, MTU: 1420,
		Addresses: []netip.Prefix{addr},
		// Peers and addresses are in another order: the kernel does not guarantee it.
		Peers:  []Peer{peer(3, "192.168.2.0/24", "10.8.0.3/32"), phone},
		Routes: []netip.Prefix{home},
	}
}

func TestDiff(t *testing.T) {
	oldAddr := netip.MustParsePrefix("10.8.0.9/24")
	oldNet := netip.MustParsePrefix("192.168.9.0/24")
	otherPSK := phone
	otherPSK.PresharedKey = store.NewSecret(wgtypes.Key{99})

	tests := []struct {
		name string
		edit func(*Config, *Snapshot)
		want []Action
	}{
		{"everything matches", func(*Config, *Snapshot) {}, nil},
		{"no interface", func(_ *Config, s *Snapshot) { *s = Snapshot{} }, []Action{
			CreateLink{1420}, SetDevice{serverKey, 51820}, AddAddress{addr}, SetUp{},
			SetPeer{phone, false}, SetPeer{lxc, false}, AddRoute{home},
		}},
		{"interrupted creation", func(_ *Config, s *Snapshot) {
			*s = Snapshot{Exists: true, IsWireGuard: true, MTU: 1420}
		}, []Action{
			SetDevice{serverKey, 51820}, AddAddress{addr}, SetUp{},
			SetPeer{phone, false}, SetPeer{lxc, false}, AddRoute{home},
		}},
		{"port, MTU, down", func(_ *Config, s *Snapshot) {
			s.ListenPort, s.MTU, s.Up = 1, 1500, false
		}, []Action{SetMTU{1420}, SetDevice{serverKey, 51820}, SetUp{}}},
		{"extra peer", func(_ *Config, s *Snapshot) {
			s.Peers = append(s.Peers, peer(7, "10.8.0.7/32"))
		}, []Action{RemovePeer{wgtypes.Key{7}}}},
		{"PSK changed, the other peer is untouched", func(_ *Config, s *Snapshot) {
			s.Peers[1] = otherPSK
		}, []Action{SetPeer{phone, true}}},
		{"peer disabled", func(c *Config, _ *Snapshot) {
			c.Peers, c.Routes = []Peer{phone}, nil
		}, []Action{RemovePeer{lxc.PublicKey}, RemoveRoute{home}}},
		{"subnet changed", func(_ *Config, s *Snapshot) {
			s.Routes = []netip.Prefix{oldNet}
		}, []Action{RemoveRoute{oldNet}, AddRoute{home}}},
		{"address changed: routes are added again", func(_ *Config, s *Snapshot) {
			s.Addresses = []netip.Prefix{oldAddr}
		}, []Action{RemoveAddress{oldAddr}, AddAddress{addr}, AddRoute{home}}},
		{"IPv6 enabled", func(c *Config, _ *Snapshot) {
			c.Addresses = append(c.Addresses, addr6)
			c.Peers[0] = phone6
		}, []Action{AddAddress{addr6}, SetPeer{phone6, true}}},
		{"IPv6 no longer needed, IPv4 routes untouched", func(_ *Config, s *Snapshot) {
			s.Addresses = append(s.Addresses, addr6)
			s.Peers[1] = phone6
		}, []Action{RemoveAddress{addr6}, SetPeer{phone, true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := wantConfig(), inSync()
			tt.edit(&c, &s)
			got, err := Diff(c, s)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("\ngot  %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestDiffRefusesForeign(t *testing.T) {
	foreign := inSync()
	foreign.PrivateKey = store.NewSecret(wgtypes.Key{66})
	noKeyButPeers := inSync()
	noKeyButPeers.PrivateKey = store.Secret{}

	for _, tt := range []struct {
		name string
		have Snapshot
		want error
	}{
		{"foreign key", foreign, ErrForeignKey},
		{"no key but peers", noKeyButPeers, ErrForeignKey},
		{"not WireGuard", Snapshot{Exists: true}, ErrNotWireGuard},
	} {
		t.Run(tt.name, func(t *testing.T) {
			acts, err := Diff(wantConfig(), tt.have)
			if !errors.Is(err, tt.want) || len(acts) != 0 {
				t.Fatalf("got %v, %v", acts, err)
			}
		})
	}
}

func TestFromStateSkipsDisabled(t *testing.T) {
	s := &store.State{Server: store.Server{PrivateKey: serverKey, Address: addr}, Peers: []store.Peer{
		{Enabled: true, PublicKey: store.PublicKey{Key: lxc.PublicKey}, PresharedKey: lxc.PresharedKey,
			Address: netip.MustParseAddr("10.8.0.3"), Subnets: []netip.Prefix{home}},
		{Enabled: false, Address: netip.MustParseAddr("10.8.0.4"),
			Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.4.0/24")}},
	}}
	c := FromState(s)
	if len(c.Peers) != 1 || !c.Peers[0].equal(lxc) || !slices.Equal(c.Routes, []netip.Prefix{home}) {
		t.Fatalf("got %+v", c)
	}
}

// fakeKernel fails on the actions for which fail returns an error.
type fakeKernel struct {
	snap    Snapshot
	fail    func(Action) error
	deleted bool
}

func (f *fakeKernel) Snapshot() (Snapshot, error) { return f.snap, nil }
func (f *fakeKernel) Apply(a Action) error        { return f.fail(a) }
func (f *fakeKernel) DeleteLink() error           { f.deleted = true; return nil }

func (f *fakeKernel) Forwarding() bool                        { return true }
func (f *fakeKernel) Listening(store.Proto) ([]uint16, error) { return nil, nil }
func (f *fakeKernel) Stats() (map[wgtypes.Key]Stats, error)   { return nil, nil }

func TestReconcileErrors(t *testing.T) {
	boom := errors.New("boom")

	k := &fakeKernel{fail: func(a Action) error {
		if _, ok := a.(AddRoute); ok {
			return boom
		}
		return nil
	}}
	res, err := Reconcile(k, wantConfig())
	if err != nil || len(res.Warnings) != 1 || len(res.Applied) != 6 {
		t.Fatalf("a route error must not be fatal: %+v, %v", res, err)
	}

	// Without IPv6 on the host the IPv4 tunnel still has to come up.
	k.fail = func(a Action) error {
		if a, ok := a.(AddAddress); ok && a.Address.Addr().Is6() {
			return boom
		}
		return nil
	}
	with6 := wantConfig()
	with6.Addresses = append(with6.Addresses, addr6)
	if res, err := Reconcile(k, with6); err != nil || len(res.Warnings) != 1 || len(res.Applied) != 7 {
		t.Fatalf("an IPv6 error must not be fatal: %+v, %v", res, err)
	}

	k.fail = func(Action) error { return boom }
	if res, err = Reconcile(k, wantConfig()); !errors.Is(err, boom) || len(res.Applied) != 0 {
		t.Fatalf("want a stop at the first error: %+v, %v", res, err)
	}
}

func TestTeardown(t *testing.T) {
	k := &fakeKernel{}
	if done, err := Teardown(k, serverKey); done || err != nil || k.deleted {
		t.Fatalf("no interface: %v, %v", done, err)
	}
	k.snap = inSync()
	if _, err := Teardown(k, store.NewSecret(wgtypes.Key{66})); !errors.Is(err, ErrForeignKey) || k.deleted {
		t.Fatalf("foreign interface: %v", err)
	}
	if done, err := Teardown(k, serverKey); !done || err != nil || !k.deleted {
		t.Fatalf("own interface: %v, %v", done, err)
	}
}
