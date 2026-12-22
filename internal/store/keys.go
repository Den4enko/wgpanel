package store

import (
	"fmt"
	"io"
	"log/slog"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PublicKey is stored in JSON as base64.
//
// Embedding wgtypes.Key gives PublicKey all of its methods; MarshalText is added
// because encoding/json would otherwise write an array of 32 numbers.
type PublicKey struct{ wgtypes.Key }

func (k PublicKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *PublicKey) UnmarshalText(b []byte) (err error) {
	k.Key, err = parseKey(b)
	return err
}

// Secret is a private key or a preshared key. Unlike PublicKey it cannot be
// printed by accident: fmt and slog show a placeholder. The real value only goes
// to the state file and wherever Reveal is called explicitly.
type Secret struct{ key wgtypes.Key }

const redacted = "[redacted]"

func NewSecret(k wgtypes.Key) Secret { return Secret{k} }

func (s Secret) Reveal() wgtypes.Key { return s.key }
func (s Secret) IsZero() bool        { return s.key == wgtypes.Key{} }

// Format intercepts every fmt verb: %v, %+v, %x, %s and the rest.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue is needed too: slog would prefer MarshalText, which returns the key.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

func (s Secret) MarshalText() ([]byte, error) { return []byte(s.key.String()), nil }

func (s *Secret) UnmarshalText(b []byte) (err error) {
	s.key, err = parseKey(b)
	return err
}

// parseKey keeps the key itself out of the error, because errors are logged.
func parseKey(b []byte) (wgtypes.Key, error) {
	k, err := wgtypes.ParseKey(string(b))
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("a key must be a base64 string encoding 32 bytes")
	}
	return k, nil
}
