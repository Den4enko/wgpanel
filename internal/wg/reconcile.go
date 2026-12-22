package wg

import (
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
)

// Kernel is access to the kernel. It is an interface so that tests can fake it.
type Kernel interface {
	Snapshot() (Snapshot, error)
	Apply(Action) error
	DeleteLink() error
	Stats() (map[wgtypes.Key]Stats, error)
	Forwarding() bool
	Listening(store.Proto) ([]uint16, error)
}

// Stats are the counters of one peer. The kernel resets them on peer removal.
type Stats struct {
	LastHandshake time.Time // zero value: no handshake yet
	Rx, Tx        int64     // bytes, from the server's point of view
}

// ErrForwards marks a warning about port forwarding.
var ErrForwards = errors.New("port forwarding is not working")

// Result is what Reconcile did.
type Result struct {
	Applied []Action
	// Warnings are non-fatal errors: if a subnet behind one peer conflicts with a
	// host route or the host has no IPv6, the rest of the VPN should still work.
	Warnings []error
}

// Reconcile brings the kernel to want and only touches what differs.
func Reconcile(k Kernel, want Config) (Result, error) {
	var res Result
	have, err := k.Snapshot()
	if err != nil {
		return res, err
	}
	acts, err := Diff(want, have)
	if err != nil {
		return res, err
	}
	for _, a := range acts {
		if err := k.Apply(a); err != nil {
			err = fmt.Errorf("%s: %w", a, err)
			if !optional(a) {
				return res, err
			}
			if _, ok := a.(SetForwards); ok {
				err = fmt.Errorf("%w: %w", ErrForwards, err)
			}
			res.Warnings = append(res.Warnings, err)
			continue
		}
		res.Applied = append(res.Applied, a)
	}
	return res, nil
}

// optional reports actions the main tunnel can work without.
func optional(a Action) bool {
	switch a := a.(type) {
	case AddRoute, RemoveRoute, SetForwards:
		return true
	case AddAddress:
		return a.Address.Addr().Is6()
	}
	return false
}

// Teardown removes the interface if it belongs to the panel. Peers and routes go
// away with it, port forwarding is removed first. It returns false if there was nothing to remove.
func Teardown(k Kernel, key store.Secret) (bool, error) {
	have, err := k.Snapshot()
	if err != nil {
		return false, err
	}
	if err := checkOwner(key, have); err != nil {
		return false, err
	}
	for _, a := range diffForwards(nil, have.Forwards) {
		if err := k.Apply(a); err != nil {
			return false, fmt.Errorf("%s: %w", a, err)
		}
	}
	if !have.Exists {
		return false, nil
	}
	return true, k.DeleteLink()
}
