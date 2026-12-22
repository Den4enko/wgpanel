package panel

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

func TestForwards(t *testing.T) {
	p, k := open(t)
	create(t, p, PeerInput{Name: "home", Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}})
	create(t, p, PeerInput{Name: "phone"})
	home, phone := netip.MustParseAddr("192.168.2.10"), netip.MustParseAddr("10.8.0.3")
	view := func() View { return p.View(time.Now()) }
	want := func(err error, text string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Fatalf("got %v, want %q", err, text)
		}
	}

	if err := p.AddForward(ForwardInput{Name: "web", Proto: store.TCP, Port: 80, Target: home, TargetPort: 8080}); err != nil {
		t.Fatal(err)
	}
	if err := p.AddForward(ForwardInput{Name: "game", Proto: store.Both, Port: 27000, PortEnd: 27010, Target: phone}); err != nil {
		t.Fatal(err)
	}
	v := view().Forwards
	if v[0].Device != "home" || !v[0].Behind || v[0].To() != "192.168.2.10:8080" || v[0].Ports() != "80" ||
		v[1].Device != "phone" || v[1].Behind || v[1].To() != "10.8.0.3" || v[1].Ports() != "27000-27010" {
		t.Fatalf("got %+v", v)
	}

	// The server's own ports are protected, also when a rule is edited or enabled.
	want(p.AddForward(ForwardInput{Name: "x", Proto: store.TCP, Port: 22, Target: phone}), "port 22/tcp is already used")
	want(p.EditForward(v[1].ID, ForwardInput{Name: "x", Proto: store.TCP, Port: 5000, PortEnd: 6000, Target: phone}), "5355/tcp")
	want(p.SetServer("vpn.example.com", 27005, nil), "used by WireGuard")
	want(p.Edit(view().Peers[0].ID, PeerInput{Name: "home"}), "neither a device")

	// Unlike with routes, rules the kernel refuses are not kept.
	k.fail = func(a wg.Action) error {
		if _, ok := a.(wg.SetForwards); ok {
			return errors.New("no nftables")
		}
		return nil
	}
	want(p.AddForward(ForwardInput{Name: "x", Proto: store.TCP, Port: 81, Target: phone}), "no nftables")
	k.fail = nil
	if n := len(view().Forwards); n != 2 {
		t.Fatalf("%d rules after failures, want 2", n)
	}

	if err := p.SetForwardEnabled(v[0].ID, false); err != nil || view().Forwards[0].Enabled {
		t.Fatalf("not disabled: %v", err)
	}
	if names := view().ForwardsTo(view().Peers[0]); len(names) != 1 || names[0] != "web" {
		t.Errorf("got %v", names)
	}
	if err := p.Delete(view().Peers[0].ID); err != nil {
		t.Fatal(err)
	}
	if v := view().Forwards; len(v) != 1 || v[0].Name != "game" {
		t.Fatalf("rules should go away with their device: %+v", v)
	}
	if err := p.DeleteForward(view().Forwards[0].ID); err != nil || len(view().Forwards) != 0 {
		t.Fatal(err)
	}
	if err := p.DeleteForward("missing"); !errors.Is(err, ErrNoForward) {
		t.Errorf("got %v", err)
	}
}
