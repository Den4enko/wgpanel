package panel

import (
	"net/netip"
	"time"
)

// onlineWindow: WireGuard renews its keys about every 2 minutes while there is
// traffic. The protocol has no real connection status.
const onlineWindow = 3 * time.Minute

// View is a snapshot for the UI. It contains no secrets.
type View struct {
	Server      ServerView
	Peers       []PeerView
	Forwards    []ForwardView
	NotRouting  bool // there are forwards, but the host does not pass packets on
	Online      int
	Rx, Tx      int64
	Warnings    []error
	KernelError error // the statistics could not be read
}

type ServerView struct {
	Endpoint  string
	Port      int
	DNS       []netip.Addr
	Subnet    netip.Prefix
	PublicKey string
}

type PeerView struct {
	ID               string
	Name             string
	Address          netip.Addr
	Address6         netip.Addr // set if IPv6 is enabled
	Subnets          []netip.Prefix
	ClientAllowedIPs []netip.Prefix // empty: the default
	PublicKey        string
	Enabled          bool
	Online           bool
	LastHandshake    time.Time
	Rx, Tx           int64
	Outdated         []string // what to change in the config on the device
}

func (p *Panel) View(now time.Time) View {
	p.mu.Lock()
	defer p.mu.Unlock()
	srv := p.state.Server
	stats, err := p.kernel.Stats()
	v := View{
		Server: ServerView{Endpoint: srv.Endpoint, Port: srv.ListenPort, DNS: srv.DNS,
			Subnet: srv.Address.Masked(), PublicKey: srv.PrivateKey.Reveal().PublicKey().String()},
		Warnings:    p.warnings,
		KernelError: err,
		Forwards:    forwardViews(p.state),
	}
	v.NotRouting = len(v.Forwards) > 0 && !p.kernel.Forwarding()
	for i := range p.state.Peers {
		q := &p.state.Peers[i]
		st := stats[q.PublicKey.Key] // zero values for a disabled peer
		pv := PeerView{
			ID: q.ID, Name: q.Name, Address: q.Address, Address6: q.Address6, Subnets: q.Subnets,
			ClientAllowedIPs: q.ClientAllowedIPs, PublicKey: q.PublicKey.String(), Enabled: q.Enabled,
			LastHandshake: st.LastHandshake, Rx: st.Rx, Tx: st.Tx,
			Online:   q.Enabled && !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < onlineWindow,
			Outdated: outdated(p.state, q),
		}
		if pv.Online {
			v.Online++
		}
		v.Rx, v.Tx = v.Rx+st.Rx, v.Tx+st.Tx
		v.Peers = append(v.Peers, pv)
	}
	return v
}

// Healthy reports whether the interface is there and can be read.
func (p *Panel) Healthy() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.kernel.Stats()
	return err
}

// Peer returns a single peer for a form.
func (v View) Peer(id string) (PeerView, error) {
	for _, p := range v.Peers {
		if p.ID == id {
			return p, nil
		}
	}
	return PeerView{}, ErrNotFound
}
