package panel

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

// fakeKernel only remembers peers and can be told to fail.
type fakeKernel struct {
	peers map[wgtypes.Key]wg.Stats
	fail  func(wg.Action) error
}

func (f *fakeKernel) Snapshot() (wg.Snapshot, error)           { return wg.Snapshot{}, nil }
func (f *fakeKernel) Forwarding() bool                         { return true }
func (f *fakeKernel) Listening(store.Proto) ([]uint16, error)  { return []uint16{5355, 22}, nil }
func (f *fakeKernel) DeleteLink() error                        { return nil }
func (f *fakeKernel) Stats() (map[wgtypes.Key]wg.Stats, error) { return f.peers, nil }
func (f *fakeKernel) Apply(a wg.Action) error {
	if f.fail != nil {
		return f.fail(a)
	}
	return nil
}

func open(t *testing.T) (*Panel, *fakeKernel) {
	t.Helper()
	s, err := store.New(netip.MustParsePrefix("10.8.0.1/24"), 51820, 1420)
	if err != nil {
		t.Fatal(err)
	}
	s.Server.Endpoint = "vpn.example.com"
	path := filepath.Join(t.TempDir(), "state.json")
	if err := store.Save(path, s); err != nil {
		t.Fatal(err)
	}
	k := &fakeKernel{}
	p, _, err := Open(path, k, s)
	if err != nil {
		t.Fatal(err)
	}
	return p, k
}

func create(t *testing.T, p *Panel, in PeerInput) Config {
	t.Helper()
	c, err := p.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func line(cfg, key string) string {
	for _, l := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(l, key+" = "); ok {
			return v
		}
	}
	return ""
}

func TestCreateConfig(t *testing.T) {
	p, _ := open(t)
	home := []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}
	lxc := create(t, p, PeerInput{Name: "lxc", Subnets: home})
	phone := create(t, p, PeerInput{Name: " Phone "})
	full := create(t, p, PeerInput{Name: "full", ClientAllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})

	for _, tt := range []struct{ got, want string }{
		{line(lxc.Text, "Address"), "10.8.0.2/32"},
		{line(lxc.Text, "AllowedIPs"), "10.8.0.0/24"}, // its own network is not in the tunnel
		{line(phone.Text, "Address"), "10.8.0.3/32"},
		{line(phone.Text, "AllowedIPs"), "10.8.0.0/24, 192.168.2.0/24"},
		{line(phone.Text, "Endpoint"), "vpn.example.com:51820"},
		{line(phone.Text, "DNS"), ""},
		{line(full.Text, "AllowedIPs"), "0.0.0.0/0"},
		{phone.PeerName, "Phone"},
		{phone.FileName, "Phone.conf"},
		{lxc.FileName, "lxc.conf"},
	} {
		if tt.got != tt.want {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}

	// The public key on disk matches the private one from the config, and the
	// private key itself is not on disk.
	priv := line(phone.Text, "PrivateKey")
	key, err := wgtypes.ParseKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	disk, _ := os.ReadFile(p.path)
	if !strings.Contains(string(disk), key.PublicKey().String()) || strings.Contains(string(disk), priv) {
		t.Error("only the public key should be on disk")
	}
	if s := fmt.Sprintf("%v %+v %s", phone, phone, phone); strings.Contains(s, priv) {
		t.Error("the config can be printed through fmt")
	}
}

func TestReissue(t *testing.T) {
	p, _ := open(t)
	old := create(t, p, PeerInput{Name: "phone"})
	before := p.state.Peers[0]
	fresh, err := p.Reissue(before.ID)
	if err != nil {
		t.Fatal(err)
	}
	after := p.state.Peers[0]
	if after.PublicKey == before.PublicKey || after.PresharedKey == before.PresharedKey ||
		line(old.Text, "PrivateKey") == line(fresh.Text, "PrivateKey") {
		t.Error("the keys did not change")
	}
	if after.ID != before.ID || after.Name != before.Name || after.Address != before.Address {
		t.Error("something that should be preserved has changed")
	}
	if _, err := p.Reissue("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v", err)
	}
}

func TestOutdated(t *testing.T) {
	p, _ := open(t)
	create(t, p, PeerInput{Name: "phone"})
	id := p.state.Peers[0].ID
	get := func() string {
		v, _ := p.View(time.Now()).Peer(id)
		return strings.Join(v.Outdated, "; ")
	}
	if get() != "" {
		t.Fatalf("a fresh config is outdated: %s", get())
	}
	create(t, p, PeerInput{Name: "lxc", Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}})
	if err := p.SetServer("new.example.com", 4242, []netip.Addr{netip.MustParseAddr("10.8.0.1")}); err != nil {
		t.Fatal(err)
	}
	want := "Endpoint = new.example.com:4242; DNS = 10.8.0.1; AllowedIPs = 10.8.0.0/24, 192.168.2.0/24"
	if get() != want {
		t.Fatalf("got  %s\nwant %s", get(), want)
	}
	if err := p.MarkUpdated(id); err != nil || get() != "" {
		t.Fatalf("after marking as updated: %v, %s", err, get())
	}
}

func TestIPv6(t *testing.T) {
	p, _ := open(t)
	plain := create(t, p, PeerInput{Name: "plain"})
	if p.state.Server.Address6.IsValid() || strings.Contains(plain.Text, "fd") && strings.Contains(plain.Text, "::") {
		t.Fatal("IPv6 was enabled without being asked for")
	}
	six := create(t, p, PeerInput{Name: "six", IPv6: true})
	full := create(t, p, PeerInput{Name: "full", IPv6: true, ClientAllowedIPs: []netip.Prefix{All4}})
	net6 := p.state.Server.Address6.Masked()
	if !net6.Addr().IsPrivate() || net6.Bits() != 64 {
		t.Errorf("subnet %s is not a ULA /64", net6)
	}
	base := strings.TrimSuffix(net6.Addr().String(), "::")
	for _, tt := range []struct{ got, want string }{
		{line(six.Text, "Address"), "10.8.0.3/32, " + base + "::2/128"},
		{line(six.Text, "AllowedIPs"), "10.8.0.0/24, " + net6.String()},
		{line(full.Text, "Address"), "10.8.0.4/32, " + base + "::3/128"},
		{line(full.Text, "AllowedIPs"), "0.0.0.0/0, ::/0"},
	} {
		if tt.got != tt.want {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}

	// Enabling it for an existing peer does not make other configs outdated.
	peers := p.View(time.Now()).Peers
	if err := p.Edit(peers[0].ID, PeerInput{Name: "plain", IPv6: true}); err != nil {
		t.Fatal(err)
	}
	v := p.View(time.Now())
	want := []string{"Address = 10.8.0.2/32, " + base + "::4/128", "AllowedIPs = 10.8.0.0/24, " + net6.String()}
	if !slices.Equal(v.Peers[0].Outdated, want) || v.Peers[1].Outdated != nil || v.Peers[2].Outdated != nil {
		t.Errorf("outdated: %v, %v, %v", v.Peers[0].Outdated, v.Peers[1].Outdated, v.Peers[2].Outdated)
	}
	// Saving again keeps the address, disabling restores the previous config.
	if p.Edit(peers[1].ID, PeerInput{Name: "six", IPv6: true}); p.state.Peers[1].Address6 != peers[1].Address6 {
		t.Error("the IPv6 address changed")
	}
	if p.Edit(peers[0].ID, PeerInput{Name: "plain"}); p.View(time.Now()).Peers[0].Outdated != nil {
		t.Error("the config counts as outdated after disabling IPv6")
	}
	if _, err := store.Load(p.path); err != nil {
		t.Error(err)
	}
}

func TestFailedChangeIsRolledBack(t *testing.T) {
	p, k := open(t)
	create(t, p, PeerInput{Name: "phone"})
	before, _ := os.ReadFile(p.path)

	k.fail = func(a wg.Action) error {
		if d, ok := a.(wg.SetDevice); ok && d.ListenPort == 53 {
			return errors.New("port in use")
		}
		return nil
	}
	if err := p.SetServer("vpn.example.com", 53, nil); err == nil || !strings.Contains(err.Error(), "port in use") {
		t.Fatalf("got %v", err)
	}
	if _, err := p.Create(PeerInput{Name: "x", Address: netip.MustParseAddr("10.8.0.2")}); err == nil {
		t.Fatal("a taken address was accepted")
	}
	after, _ := os.ReadFile(p.path)
	if string(before) != string(after) || p.state.Server.ListenPort != 51820 || len(p.state.Peers) != 1 {
		t.Error("a failed change stayed in the state")
	}
}

func TestNoEndpoint(t *testing.T) {
	p, _ := open(t)
	p.state.Server.Endpoint = ""
	if _, err := p.Create(PeerInput{Name: "x"}); !errors.Is(err, ErrNoEndpoint) || len(p.state.Peers) != 0 {
		t.Fatalf("got %v", err)
	}
}

func TestViewOnline(t *testing.T) {
	p, k := open(t)
	for _, n := range []string{"fresh", "old", "never", "disabled"} {
		create(t, p, PeerInput{Name: n})
	}
	if err := p.SetEnabled(p.state.Peers[3].ID, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	k.peers = map[wgtypes.Key]wg.Stats{
		p.state.Peers[0].PublicKey.Key: {LastHandshake: now.Add(-time.Minute), Rx: 10, Tx: 1},
		p.state.Peers[1].PublicKey.Key: {LastHandshake: now.Add(-4 * time.Minute), Rx: 20, Tx: 2},
		p.state.Peers[2].PublicKey.Key: {},
	}
	v := p.View(now)
	if v.Online != 1 || !v.Peers[0].Online || v.Rx != 30 || v.Tx != 3 {
		t.Fatalf("got %+v", v)
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"phone": "phone.conf", "My Phone": "My-Phone.conf", "../../etc/passwd": "etcpasswd.conf",
		"手机": "wg-0-7.conf", "abcdefghijklmnopqrst": "abcdefghijklmno.conf", `a"; b`: "a-b.conf",
	} {
		if got := fileName(&store.Peer{Name: in, Address: netip.MustParseAddr("10.8.0.7")}); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}
