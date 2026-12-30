package pollspec

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// MaxUnnamed is how many items without a usable id or version a source remembers.
const MaxUnnamed = 128

// UnnamedGapEvery is the least time between two gaps of a source whose Unnamed list was full.
const UnnamedGapEvery = time.Hour

// maxDigestBytes bounds a digest in an encoded Unnamed.
const maxDigestBytes = 64

// Unnamed is what a source remembers of the items it delivered that the seen-set can't hold: those without a usable id or
// version, or with one over MaxSeenIDBytes. Each is known by a digest of its content (Poll.Digest), so it is
// delivered once, and once more when it changes, however often the service lists it: a connector reports most of them as
// a gap, and every gap makes the subscribers read again. It belongs to a cursor and is stored with it. A value is never
// changed in place.
type Unnamed struct {
	Digests [][]byte `json:"d,omitempty"` // oldest first, at most MaxUnnamed
	// Full is the unix second of the last gap reported for a full list, 0 when none is recent. While it is set, new
	// items are left out of the pages and only make Owed true, so they give one gap per UnnamedGapEvery.
	Full int64 `json:"f,omitempty"`
	// Owed is set when items were left out since Full. It isn't part of the encoding: it stays until a gap for them is
	// acked, whatever cursor is stored, so the caller stores it apart.
	Owed bool `json:"-"`
}

// Encode returns the encoding the broker stores; empty for the zero value.
func (u Unnamed) Encode() ([]byte, error) {
	if len(u.Digests) == 0 && u.Full == 0 {
		return []byte{}, nil
	}
	return json.Marshal(u)
}

// DecodeUnnamed decodes an encoding. One that can't be read is the zero value: its items are delivered once more.
func DecodeUnnamed(b []byte) Unnamed {
	var u Unnamed
	if len(b) == 0 || json.Unmarshal(b, &u) != nil || len(u.Digests) > MaxUnnamed ||
		slices.ContainsFunc(u.Digests, func(d []byte) bool { return len(d) == 0 || len(d) > maxDigestBytes }) {
		return Unnamed{}
	}
	return u
}

// unnamedPoll is a poll's work on an Unnamed.
type unnamedPoll struct {
	digest  func(context.Context, []byte) ([]byte, error)
	was     Unnamed
	known   map[string]bool
	order   [][]byte
	touched [][]byte // the items this poll read, each once
	left    bool     // an item was left out
}

func newUnnamedPoll(p Poll) *unnamedPoll {
	u := &unnamedPoll{digest: p.Digest, was: p.Unnamed, known: map[string]bool{}, order: slices.Clone(p.Unnamed.Digests)}
	for _, d := range u.order {
		u.known[string(d)] = true
	}
	return u
}

func (u *unnamedPoll) clone() *unnamedPoll {
	if u == nil {
		return nil
	}
	c := *u
	c.known, c.order, c.touched = maps.Clone(u.known), slices.Clone(u.order), slices.Clone(u.touched)
	return &c
}

// deliver reports whether an item of container ("" outside a fan-out) goes into the page, and remembers it. silent is
// a poll that only reads where the source starts.
func (u *unnamedPoll) deliver(ctx context.Context, container string, item any, silent bool) (bool, error) {
	content, err := json.Marshal(item) // decoded and encoded again: the order of keys and white space don't count
	if err != nil {
		return false, ErrPage
	}
	in := binary.BigEndian.AppendUint32(nil, uint32(len(container))) //nolint:gosec // at most 128 bytes
	d, err := u.digest(ctx, append(append(in, container...), content...))
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(u.touched, func(x []byte) bool { return bytes.Equal(x, d) }) && len(u.touched) < MaxUnnamed {
		u.touched = append(u.touched, d)
	}
	if u.known[string(d)] {
		return false, nil
	}
	room := len(u.order) < MaxUnnamed
	if room {
		u.known[string(d)] = true
		u.order = append(u.order, d)
	}
	if silent {
		return false, nil
	}
	if u.was.Full != 0 || !room {
		u.left = true
		return false, nil
	}
	return true, nil
}

// settle returns what the source remembers after the poll, and whether the poll reports a gap for items left out.
func (u *unnamedPoll) settle(now time.Time) (Unnamed, bool) {
	out := Unnamed{Digests: u.order, Full: u.was.Full, Owed: u.was.Owed || u.left}
	if out.Full != 0 {
		if since := now.Sub(time.Unix(out.Full, 0)); since >= 0 && since < UnnamedGapEvery {
			return out, false
		}
	}
	if !out.Owed {
		out.Full = 0
		return out, false
	}
	out.Full, out.Owed = now.Unix(), false
	if len(out.Digests) >= MaxUnnamed {
		out.Digests = u.touched // room for the items the service still lists
	}
	return out, true
}
