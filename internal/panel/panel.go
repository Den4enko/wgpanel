// Package panel performs operations on the server and peers: it changes the state,
// saves it to disk and applies it to the kernel. It knows nothing about HTTP.
package panel

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/ipam"
	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

var (
	ErrNotFound   = errors.New("this device no longer exists")
	ErrNoEndpoint = errors.New("set the server's public address in the settings first")
)

// Panel is safe for concurrent use: every HTTP request runs in its own goroutine,
// and access to the state is guarded by a mutex.
type Panel struct {
	path   string
	kernel wg.Kernel

	mu       sync.Mutex
	state    *store.State
	warnings []error
}

// Open brings the kernel to the state and returns a ready panel.
func Open(path string, kernel wg.Kernel, state *store.State) (*Panel, wg.Result, error) {
	res, err := wg.Reconcile(kernel, wg.FromState(state))
	return &Panel{path: path, kernel: kernel, state: state, warnings: res.Warnings}, res, err
}

// PeerInput is what the user fills in.
type PeerInput struct {
	Name             string
	Address          netip.Addr // zero value: pick a free one
	Subnets          []netip.Prefix
	ClientAllowedIPs []netip.Prefix
	IPv6             bool
}

// Create adds a peer and returns its config. The private key exists only in that
// config: neither Panel nor the disk remembers it.
func (p *Panel) Create(in PeerInput) (Config, error) {
	return p.issue(func(s *store.State) (*store.Peer, error) {
		if !in.Address.IsValid() {
			used := []netip.Addr{s.Server.Address.Addr()}
			for _, q := range s.Peers {
				used = append(used, q.Address)
			}
			var err error
			if in.Address, err = ipam.Next(s.Server.Address, used); err != nil {
				return nil, err
			}
		}
		s.Peers = append(s.Peers, store.Peer{
			ID: rand.Text(), Name: strings.TrimSpace(in.Name), Address: in.Address,
			Subnets: in.Subnets, ClientAllowedIPs: in.ClientAllowedIPs,
			Enabled: true, CreatedAt: time.Now().UTC().Truncate(time.Second),
		})
		q := &s.Peers[len(s.Peers)-1]
		return q, setIPv6(s, q, in.IPv6)
	})
}

// Reissue gives the peer a new key pair and a new PSK. The name, address and
// subnets stay the same, and the old config stops working immediately.
func (p *Panel) Reissue(id string) (Config, error) {
	return p.issue(func(s *store.State) (*store.Peer, error) { return find(s, id) })
}

// issue is shared by Create and Reissue: keys and a config for the picked peer.
func (p *Panel) issue(pick func(*store.State) (*store.Peer, error)) (Config, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return Config{}, err
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	err = p.update(func(s *store.State) error {
		if s.Server.Endpoint == "" {
			return ErrNoEndpoint
		}
		peer, err := pick(s)
		if err != nil {
			return err
		}
		peer.PublicKey, peer.PresharedKey = store.PublicKey{Key: priv.PublicKey()}, store.NewSecret(psk)
		issued := clientSettings(s, peer)
		peer.Issued = &issued
		cfg = buildConfig(s, peer, priv)
		return nil
	})
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Edit changes the name, subnets, client AllowedIPs and IPv6. The IPv4 address
// stays, because it is part of the config on the device.
func (p *Panel) Edit(id string, in PeerInput) error {
	return p.update(func(s *store.State) error {
		q, err := find(s, id)
		if err != nil {
			return err
		}
		q.Name, q.Subnets, q.ClientAllowedIPs = strings.TrimSpace(in.Name), in.Subnets, in.ClientAllowedIPs
		return setIPv6(s, q, in.IPv6)
	})
}

// setIPv6 gives the peer an IPv6 address or takes it away. The server subnet is
// created on first use and never changes afterwards.
func setIPv6(s *store.State, q *store.Peer, on bool) (err error) {
	if !on {
		q.Address6 = netip.Addr{}
		return nil
	}
	if q.Address6.IsValid() {
		return nil
	}
	if !s.Server.Address6.IsValid() {
		s.Server.Address6 = store.NewULA()
	}
	used := []netip.Addr{s.Server.Address6.Addr()}
	for _, o := range s.Peers {
		used = append(used, o.Address6)
	}
	q.Address6, err = ipam.Next(s.Server.Address6, used)
	return err
}

func (p *Panel) SetEnabled(id string, on bool) error {
	return p.updatePeer(id, func(_ *store.State, q *store.Peer) { q.Enabled = on })
}

// MarkUpdated records that the user has edited the config on the device by hand.
func (p *Panel) MarkUpdated(id string) error {
	return p.updatePeer(id, func(s *store.State, q *store.Peer) {
		now := clientSettings(s, q)
		q.Issued = &now
	})
}

func (p *Panel) Delete(id string) error {
	return p.update(func(s *store.State) error {
		// Rules leading to the device or to a network behind it go away with it.
		s.Forwards = slices.DeleteFunc(s.Forwards, func(f store.Forward) bool {
			owner := s.Owner(f.Target)
			return owner != nil && owner.ID == id
		})
		n := len(s.Peers)
		s.Peers = slices.DeleteFunc(s.Peers, func(q store.Peer) bool { return q.ID == id })
		if len(s.Peers) == n {
			return ErrNotFound
		}
		return nil
	})
}

// SetServer changes the settings visible to clients.
func (p *Panel) SetServer(endpoint string, port int, dns []netip.Addr) error {
	return p.update(func(s *store.State) error {
		if endpoint == "" {
			return errors.New("enter the server's public address")
		}
		s.Server.Endpoint, s.Server.ListenPort, s.Server.DNS = endpoint, port, dns
		return nil
	})
}

func (p *Panel) updatePeer(id string, f func(*store.State, *store.Peer)) error {
	return p.update(func(s *store.State) error {
		q, err := find(s, id)
		if err != nil {
			return err
		}
		f(s, q)
		return nil
	})
}

// update is the only way to change the state. f edits a copy, which becomes
// current only after it is written to disk and accepted by the kernel. Otherwise,
// for example if the port is in use, the previous state is restored: with a bad
// file the panel would not come up after a reboot.
func (p *Panel) update(f func(*store.State) error) error {
	return p.updateStrict(f, nil)
}

// updateStrict also undoes the change if it leads to a warning of the given kind.
func (p *Panel) updateStrict(f func(*store.State) error, fatal error) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	next := *p.state
	// Copy the slices themselves. Nested slices need no copy: they are never
	// modified in place, only replaced as a whole.
	next.Peers, next.Forwards = slices.Clone(p.state.Peers), slices.Clone(p.state.Forwards)
	if err := f(&next); err != nil {
		return err
	}
	if err := store.Save(p.path, &next); err != nil {
		return err
	}
	res, err := wg.Reconcile(p.kernel, wg.FromState(&next))
	for _, w := range res.Warnings {
		if err == nil && fatal != nil && errors.Is(w, fatal) {
			err = w
		}
	}
	if err != nil {
		_, undoErr := wg.Reconcile(p.kernel, wg.FromState(p.state))
		return errors.Join(fmt.Errorf("change rolled back: %w", err), store.Save(p.path, p.state), undoErr)
	}
	p.state, p.warnings = &next, res.Warnings
	return nil
}

func find(s *store.State, id string) (*store.Peer, error) {
	for i := range s.Peers {
		if s.Peers[i].ID == id {
			return &s.Peers[i], nil
		}
	}
	return nil, ErrNotFound
}
