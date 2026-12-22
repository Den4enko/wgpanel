// Package store keeps the panel's state in a single JSON file.
//
// That file is the source of truth: the kernel follows it, not the reverse.
package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/ipam"
)

// Version is the file format version. Bump it when an old file can no longer be
// read as is; a new optional field does not require that.
const Version = 1

type State struct {
	Version int    `json:"version"`
	Server  Server `json:"server"`
	Peers   []Peer `json:"peers"`
	// Forwards are the public ports passed on to devices.
	Forwards []Forward `json:"forwards,omitempty"`
}

type Server struct {
	PrivateKey Secret `json:"private_key"`
	// Address is the server address with the VPN subnet mask: 10.8.0.1/24.
	Address netip.Prefix `json:"address"`
	// Address6 appears once IPv6 is enabled for a peer for the first time.
	Address6   netip.Prefix `json:"address6,omitzero"`
	ListenPort int          `json:"listen_port"`
	MTU        int          `json:"mtu"`
	// Endpoint is the server's public address for clients, without a port. While
	// it is empty no config can be built, but the tunnel itself works.
	Endpoint string `json:"endpoint,omitempty"`
	// DNS only goes into client configs, the server itself does not use it.
	DNS []netip.Addr `json:"dns,omitempty"`
}

type Peer struct {
	// ID survives a key reissue, so peers are always referred to by it.
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	PublicKey    PublicKey  `json:"public_key"`
	PresharedKey Secret     `json:"preshared_key"`
	Address      netip.Addr `json:"address"`
	// Address6 is only set for peers with IPv6 enabled.
	Address6 netip.Addr `json:"address6,omitzero"`
	// Subnets are the networks behind the peer, such as a home 192.168.2.0/24.
	Subnets []netip.Prefix `json:"subnets,omitempty"`
	// ClientAllowedIPs is what the client routes into the tunnel. Empty: the VPN
	// subnet and the networks behind other peers (split tunnel).
	ClientAllowedIPs []netip.Prefix `json:"client_allowed_ips,omitempty"`
	// Issued holds the settings of the config currently on the device.
	Issued    *Issued   `json:"issued,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// Issued is the part of a client config that can change. The UI compares it with
// the current settings to spot an outdated config. It contains no secrets.
type Issued struct {
	Endpoint   string         `json:"endpoint"` // host:port
	Address6   netip.Addr     `json:"address6,omitzero"`
	DNS        []netip.Addr   `json:"dns,omitempty"`
	AllowedIPs []netip.Prefix `json:"allowed_ips"`
}

// New creates the state for a first run, with a new server key.
// It writes nothing to disk.
func New(address netip.Prefix, port, mtu int) (*State, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generating the server key: %w", err)
	}
	s := &State{
		Version: Version,
		Server:  Server{PrivateKey: NewSecret(key), Address: address, ListenPort: port, MTU: mtu},
		Peers:   []Peer{}, // not nil, so that JSON gets [] rather than null
	}
	return s, s.Validate()
}

// NewULA creates a random private IPv6 subnet (RFC 4193) and returns the server
// address in it: fdxx:xxxx:xxxx::1/64. It is random to avoid clashing with other
// networks, as happens with 192.168.0.0/24.
func NewULA() netip.Prefix {
	var b [16]byte
	b[0] = 0xfd
	rand.Read(b[1:6]) // the error is not checked: it never happens since Go 1.24
	b[15] = 1
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// Load reads and validates the state. If the file is missing, the error matches
// fs.ErrNotExist. A damaged file is an error too: replacing it with a new one
// would lose the server key and every peer.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the state: %w", err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	// There is only one format so far. Migrations will go here.
	if s.Version != Version {
		return nil, fmt.Errorf("%s: format version %d, this build only understands %d", path, s.Version, Version)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// Save writes the state atomically: after a crash the disk holds either the
// complete old file or the complete new one.
func Save(path string, s *State) error {
	if err := s.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteAtomic(path, append(data, '\n')); err != nil {
		return fmt.Errorf("writing the state: %w", err)
	}
	return nil
}

// WriteAtomic replaces the whole file; the new one gets mode 0600.
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	// The temporary file must be in the same directory: rename is only atomic
	// within one file system. CreateTemp sets mode 0600 right away.
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	// After a successful rename there is nothing to remove, so the error is moot.
	defer os.Remove(tmp.Name())

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync() // the data must reach the disk before the rename
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename itself changes the directory, which has to be synced as well.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Validate checks the whole state. It runs after reading and before writing, so
// the rest of the code can assume that the data is valid.
func (s *State) Validate() error {
	srv := s.Server
	switch {
	case srv.PrivateKey.IsZero():
		return errors.New("server: no private key")
	case !srv.Address.IsValid() || !srv.Address.Addr().Is4():
		return errors.New("server: an IPv4 address with a mask is required, for example 10.8.0.1/24")
	case !ipam.IsHost(srv.Address, srv.Address.Addr()):
		return fmt.Errorf("server: %s is a network or broadcast address", srv.Address)
	case srv.Address6 != netip.Prefix{} && !validAddress6(srv.Address6):
		return errors.New("server: address6 must be an IPv6 address with a mask, for example fd12:3456:789a::1/64")
	case srv.ListenPort < 1 || srv.ListenPort > 65535:
		return fmt.Errorf("server: invalid port %d", srv.ListenPort)
	case srv.MTU < 1280 || srv.MTU > 65535:
		return fmt.Errorf("server: invalid MTU %d", srv.MTU)
	case srv.Endpoint != "" && !validHost(srv.Endpoint):
		return fmt.Errorf("server: %q is not a valid domain or IP address (the port is set separately)", srv.Endpoint)
	}

	// Disabled peers are checked like the others, otherwise enabling one could
	// end in a conflict.
	ids := map[string]bool{}
	keys := map[wgtypes.Key]bool{srv.PrivateKey.Reveal().PublicKey(): true}
	taken := map[netip.Addr]bool{srv.Address.Addr(): true, srv.Address6.Addr(): true}
	var subnets []netip.Prefix
	for i, p := range s.Peers {
		var err error
		switch {
		case p.ID == "" || ids[p.ID]:
			err = errors.New("empty or duplicate id")
		case !validName(p.Name):
			err = errors.New("the name must be non-empty, up to 64 characters and on a single line")
		case p.PublicKey.Key == wgtypes.Key{} || keys[p.PublicKey.Key]:
			err = errors.New("the public key is empty or already in use")
		case p.PresharedKey.IsZero():
			err = errors.New("no preshared key")
		case !ipam.IsHost(srv.Address, p.Address):
			err = fmt.Errorf("address %s does not fit the subnet %s", p.Address, srv.Address.Masked())
		case taken[p.Address]:
			err = fmt.Errorf("address %s is already taken", p.Address)
		case p.Address6.IsValid() && (!srv.Address6.IsValid() || !ipam.IsHost(srv.Address6, p.Address6)):
			err = fmt.Errorf("address %s is outside the server's IPv6 subnet", p.Address6)
		case p.Address6.IsValid() && taken[p.Address6]:
			err = fmt.Errorf("address %s is already taken", p.Address6)
		}
		if err != nil {
			return fmt.Errorf("device #%d %q: %w", i+1, p.Name, err)
		}
		ids[p.ID], keys[p.PublicKey.Key], taken[p.Address] = true, true, true
		if p.Address6.IsValid() {
			taken[p.Address6] = true
		}
		subnets = append(subnets, p.Subnets...)
	}
	if err := ipam.CheckSubnets(srv.Address, subnets); err != nil {
		return err
	}
	return s.validateForwards()
}

func validAddress6(p netip.Prefix) bool {
	a := p.Addr()
	return p.IsValid() && a.Is6() && !a.Is4In6() && a.Zone() == "" && ipam.IsHost(p, a)
}

func validName(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.ValidString(s) &&
		utf8.RuneCountInString(s) <= 64 && !strings.ContainsFunc(s, unicode.IsControl)
}

// validHost is strict on purpose: the value ends up in a .conf, so newlines and
// spaces must not get through.
func validHost(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return !strings.Contains(s, "%")
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.ContainsFunc(label, notHostChar) ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return len(s) <= 253
}

func notHostChar(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
}
