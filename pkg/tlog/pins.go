package tlog

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/mod/sumdb/note"
)

// Key pinning (12 Verification, 11 Rotation). Until witnesses cosign checkpoints, a verifier's trust in a
// log rests on log keys it learned outside the log's database: the gateway keeps them in its pin file, the CLI
// pins them at login. A key is trusted only for the checkpoint sizes of its window: from the first checkpoint it
// signed (the bootstrap checkpoint, or the dual-signed checkpoint of a rotation, signed also by a pinned key) to the
// last checkpoint signed before it was retired or disabled. A key planted in the database is not pinned, and a key
// disabled after a compromise verifies nothing newer than its window, however it signs.

// KeyPin is one pinned log key and its window of checkpoint sizes.
type KeyPin struct {
	VKey  string `json:"vkey"`            // note verifier key: "<origin>+<hash>+<base64 key>"
	From  uint64 `json:"from"`            // the smallest checkpoint size it may sign
	Until uint64 `json:"until,omitempty"` // the largest checkpoint size it may sign; 0 = still in use
}

// Contains reports whether the key may sign a checkpoint of the given size.
func (p KeyPin) Contains(size uint64) bool {
	return size >= p.From && (p.Until == 0 || size <= p.Until)
}

// ErrKeyWindow is returned when no key that signed a checkpoint may sign its size.
var ErrKeyWindow = errors.New("tlog: the checkpoint is signed only by keys outside their pinned windows")

// KeyPins is a set of pinned log keys. It implements note.Verifiers, so it can be passed wherever the log's keys
// are (Open, VerifierOptions.Keys); the Verifier then also enforces the windows.
type KeyPins struct {
	origin string
	pins   []KeyPin
	keys   []note.Verifier
}

var _ note.Verifiers = (*KeyPins)(nil)

// NewKeyPins parses pins for a log origin. Every key must be an Ed25519 note key named origin.
func NewKeyPins(origin string, pins []KeyPin) (*KeyPins, error) {
	if !ValidOrigin(origin) {
		return nil, ErrCheckpointOrigin
	}
	k := &KeyPins{origin: origin}
	for _, p := range pins {
		v, err := note.NewVerifier(p.VKey)
		if err != nil {
			return nil, fmt.Errorf("tlog: pinned key: %w", err)
		}
		if v.Name() != origin {
			return nil, ErrCheckpointOrigin
		}
		if p.Until != 0 && p.Until < p.From {
			return nil, errors.New("tlog: pinned key window ends before it starts")
		}
		k.pins = append(k.pins, p)
		k.keys = append(k.keys, v)
	}
	return k, nil
}

// Pins returns a copy of the pins.
func (k *KeyPins) Pins() []KeyPin { return slices.Clone(k.pins) }

// Verifier implements note.Verifiers. A key pinned with several windows verifies under any of them; Allows
// checks the window.
func (k *KeyPins) Verifier(name string, hash uint32) (note.Verifier, error) {
	if name == k.origin {
		for _, v := range k.keys {
			if v.KeyHash() == hash {
				return v, nil
			}
		}
	}
	return nil, &note.UnknownVerifierError{Name: name, KeyHash: hash}
}

// Allows checks that at least one pinned key that signed o may sign its size.
func (k *KeyPins) Allows(o Opened) error {
	for i, v := range k.keys {
		if slices.Contains(o.Signers, v.KeyHash()) && k.pins[i].Contains(o.Size) {
			return nil
		}
	}
	return ErrKeyWindow
}

// OpenPinned is Open with pinned keys: the signature, the origin and the signing key's window.
func OpenPinned(signed string, keys *KeyPins) (Opened, error) {
	o, err := Open(signed, keys.origin, keys)
	if err != nil {
		return o, err
	}
	return o, keys.Allows(o)
}
