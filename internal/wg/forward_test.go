package wg

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/Den4enko/wgpanel/internal/store"
)

func TestForwards(t *testing.T) {
	phone, server := netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("192.168.2.10")
	s := &store.State{
		Peers: []store.Peer{
			{Address: phone},
			{Address: netip.MustParseAddr("10.8.0.3"), Subnets: []netip.Prefix{home}, Enabled: true},
		},
		Forwards: []store.Forward{
			{Proto: store.Both, Port: 80, Target: server, TargetPort: 8080, Enabled: true},
			{Proto: store.UDP, Port: 1000, PortEnd: 1010, Target: server, Enabled: true},
			{Proto: store.TCP, Port: 81, Target: server},               // disabled
			{Proto: store.TCP, Port: 82, Target: phone, Enabled: true}, // to a disabled peer
		},
	}
	got := forwards(s)
	want := []Forward{
		{store.TCP, 80, 80, server, 8080},
		{store.UDP, 80, 80, server, 8080},
		{store.UDP, 1000, 1010, server, 1000},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("\ngot  %v\nwant %v", got, want)
	}
	for _, f := range want { // the comment in the kernel is enough to restore a rule
		if back, err := parseForward(f.String()); err != nil || back != f {
			t.Errorf("%s: got %+v, %v", f, back, err)
		}
	}

	if acts := diffForwards(want, []Forward{want[2], want[0], want[1]}); acts != nil {
		t.Errorf("the order does not matter, got %v", acts)
	}
	changed := []Forward{want[0], {store.UDP, 1000, 1010, phone, 1000}}
	if acts := diffForwards(changed, want); !reflect.DeepEqual(acts, []Action{SetForwards{changed, want[1:]}}) {
		t.Errorf("got %+v", acts)
	}
	if acts := diffForwards(nil, want); !reflect.DeepEqual(acts, []Action{SetForwards{nil, want}}) {
		t.Errorf("got %+v", acts)
	}
}

func TestParseListening(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:0016 00000000:0000 0A 00000000:00000000
   1: 0100007F:CA6D 00000000:0000 0A 00000000:00000000
   2: 0202A8C0:0050 0302A8C0:C350 01 00000000:00000000
   3: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A
   4: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A
   5: 00000000:CA6C 00000000:0000 07 00000000:00000000
`
	if got, want := parseListening(table), []uint16{22, 443, 51820}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
