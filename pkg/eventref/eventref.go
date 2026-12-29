// Package eventref derives the stable references of events (docs/design/23-events-and-watches.md):
//
//	event id  = "evt_" + base32(SHA-256("kelso-event-v1" ‖ lp(connection) ‖ lp(item type) ‖ lp(item id) ‖ lp(item version))[:16])
//	item ref  = "itm_" + base32(SHA-256("kelso-item-v1"  ‖ lp(connection) ‖ lp(item type) ‖ lp(item id))[:16])
//
// where lp(x) is x's length as a 4-byte big-endian unsigned integer followed by x's bytes, and base32 is the
// standard alphabet in lower case without padding (26 characters, as every kelso id). The tag is written raw,
// without a length prefix (as pkg/hpke's Info). Neither reference includes the source or the watch, so a re-sent
// batch and two overlapping watches give the same event id, and a subscription's queue keeps one copy.
//
// An item reference names an item without its version: every op result and event carries one per item in its
// screening block, and an app names it in kelso_taint_from (23 Taint). Vectors: api/testvectors/event-ids.json and
// api/testvectors/item-refs.json.
//
// This package is a public contract (docs/design/36-contracts.md). Standard library only, so the
// broker, the gateway, the connectors' tests and the SDK can share it.
package eventref

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strings"
)

// Prefixes and domain tags.
const (
	EventPrefix = "evt_"
	ItemPrefix  = "itm_"
	EventTag    = "kelso-event-v1"
	ItemTag     = "kelso-item-v1"
	// MaxFieldLen bounds each input; longer values are refused (ErrInput) rather than hashed, so a reference never
	// stands for an unbounded input.
	MaxFieldLen = 4096
	idLen       = 26
)

// ErrInput is returned for an empty or oversize input field. It never echoes the input.
var ErrInput = errors.New("eventref: each field must be 1..4096 bytes")

// ErrMalformed is returned by Parse for a string that is neither an event id nor an item reference.
var ErrMalformed = errors.New("eventref: malformed reference")

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// Item names one item of a service as a connector's normaliser sees it.
type Item struct {
	Connection string // "con_…"
	Type       string // the item type, "gitlab.issue"
	ID         string // the service's id, "gitlab:42#118"
	// Version is the item version (an updated_at, an etag, a history id), with "#" and the variant for an event that
	// has one (connectors/kit.Event.EventVersion); only event ids use it.
	Version string
}

// EventID returns the stable event id of one version of an item.
func EventID(it Item) (string, error) {
	return derive(EventPrefix, EventTag, it.Connection, it.Type, it.ID, it.Version)
}

// ItemRef returns the item reference of an item (any version).
func ItemRef(it Item) (string, error) {
	return derive(ItemPrefix, ItemTag, it.Connection, it.Type, it.ID)
}

// Preimage returns the bytes that are hashed for a tag and fields, for test vectors and other implementations.
func Preimage(tag string, fields ...string) ([]byte, error) {
	n := len(tag)
	for _, f := range fields {
		if f == "" || len(f) > MaxFieldLen {
			return nil, ErrInput
		}
		n += 4 + len(f)
	}
	b := make([]byte, 0, n)
	b = append(b, tag...)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // bounded by MaxFieldLen
		b = append(b, f...)
	}
	return b, nil
}

func derive(prefix, tag string, fields ...string) (string, error) {
	pre, err := Preimage(tag, fields...)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(pre)
	return prefix + strings.ToLower(enc.EncodeToString(sum[:16])), nil
}

// Kind of a reference.
type Kind int

// Reference kinds.
const (
	KindEvent Kind = iota + 1
	KindItem
)

// Parse checks that s is an event id or an item reference and returns its kind. It accepts exactly the form the
// derivation produces: the prefix and 26 characters of [a-z2-7] whose last one carries no stray bits.
func Parse(s string) (Kind, error) {
	var k Kind
	rest, ok := strings.CutPrefix(s, EventPrefix)
	if ok {
		k = KindEvent
	} else if rest, ok = strings.CutPrefix(s, ItemPrefix); ok {
		k = KindItem
	} else {
		return 0, ErrMalformed
	}
	if len(rest) != idLen {
		return 0, ErrMalformed
	}
	b, err := enc.DecodeString(strings.ToUpper(rest))
	if err != nil || len(b) != 16 || strings.ToLower(enc.EncodeToString(b)) != rest {
		return 0, ErrMalformed
	}
	return k, nil
}
