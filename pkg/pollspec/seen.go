package pollspec

import (
	"bytes"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/pkg/manifest"
)

// DefaultSeen is how many item versions a source remembers (23 Poll specs: "bounded, default 5 000").
const DefaultSeen = 5000

// MaxSeenIDBytes bounds an id or version kept in the seen-set; an item with a longer one is remembered by its content
// (Unnamed).
const MaxSeenIDBytes = 512

// MaxSeenBytes is a hard bound on a seen-set's size (its ids, versions and since values), whatever its entry
// bound: beyond it the oldest entries go. It bounds the broker's memory and the bytes stored with each commit.
const MaxSeenBytes = 128 << 10

// ErrSeen is returned for a seen-set encoding that doesn't decode.
var ErrSeen = errors.New("pollspec: invalid seen-set")

// Item is one item a poll found: its id and version at the spec's pointers.
type Item struct {
	ID      string `json:"i"`
	Version string `json:"v"`
	// At is the item's value at a since cursor's pointer, when the spec's from pointer reads it per item: an item
	// older than the committed value less the overlap can't be listed again, so Prune forgets it.
	At string `json:"a,omitempty"`
}

// fits reports whether the seen-set can tell an item of spec, whose id a fan-out qualifies with container, from its later
// states. An item without the version the spec names would count as seen for good.
func (it Item) fits(spec manifest.WatchSpec, container string) bool {
	if spec.Item.Version != "" && (!spec.VersionShown(it.Version, it.ID) ||
		spec.Item.VersionOrder == manifest.VersionNumber && !isDecimal(it.Version)) {
		return false
	}
	id := it.ID
	if container != "" {
		id = qualify(container, id)
	}
	return it.ID != "" && len(id) <= MaxSeenIDBytes && len(it.Version) <= MaxSeenIDBytes
}

func (it Item) size() int { return len(it.ID) + len(it.Version) + len(it.At) + 16 }

// Seen is the bounded set of item versions a source delivered since its committed cursor, oldest first; beyond
// its bound the oldest entries go. The zero value is not usable; use NewSeen. It is not safe for concurrent use.
type Seen struct {
	max   int
	bytes int
	order []Item
	set   map[Item]struct{}
}

// NewSeen returns an empty seen-set of at most n entries (DefaultSeen when n ≤ 0).
func NewSeen(n int) *Seen {
	if n <= 0 {
		n = DefaultSeen
	}
	return &Seen{max: n, set: map[Item]struct{}{}}
}

// Has reports whether the item version was delivered.
func (s *Seen) Has(it Item) bool {
	_, ok := s.set[it]
	return ok
}

// Add remembers item versions, dropping the oldest beyond the bound. Items without an id, or with an id or
// version over MaxSeenIDBytes, are not remembered.
func (s *Seen) Add(items ...Item) {
	for _, it := range items {
		if it.ID == "" || len(it.ID) > MaxSeenIDBytes || len(it.Version) > MaxSeenIDBytes ||
			len(it.At) > MaxSeenIDBytes || s.Has(it) {
			continue
		}
		s.order = append(s.order, it)
		s.set[it] = struct{}{}
		s.bytes += it.size()
	}
	// Drop the oldest beyond the entry bound, then beyond the byte bound.
	over := max(len(s.order)-s.max, 0)
	b := s.bytes
	for _, it := range s.order[:over] {
		b -= it.size()
	}
	for ; over < len(s.order) && b > MaxSeenBytes; over++ {
		b -= s.order[over].size()
	}
	if over > 0 {
		for _, it := range s.order[:over] {
			delete(s.set, it)
			s.bytes -= it.size()
		}
		s.order = append([]Item(nil), s.order[over:]...)
	}
}

// Prune forgets the entries keep rejects, keeping the order of the rest.
func (s *Seen) Prune(keep func(Item) bool) {
	out := s.order[:0]
	for _, it := range s.order {
		if keep(it) {
			out = append(out, it)
			continue
		}
		delete(s.set, it)
		s.bytes -= it.size()
	}
	clear(s.order[len(out):])
	s.order = out
}

// Items returns the remembered versions, oldest first (a copy).
func (s *Seen) Items() []Item { return append([]Item(nil), s.order...) }

// Len returns the number of remembered versions.
func (s *Seen) Len() int { return len(s.order) }

// Clone returns an independent copy.
func (s *Seen) Clone() *Seen {
	c := NewSeen(s.max)
	c.Add(s.order...)
	return c
}

// Encode returns the seen-set's encoding (the broker persists it with the committed cursor).
func (s *Seen) Encode() ([]byte, error) {
	return json.Marshal(s.order)
}

// DecodeSeen decodes an encoded seen-set of at most n entries; an empty encoding is an empty set.
func DecodeSeen(b []byte, n int) (*Seen, error) {
	s := NewSeen(n)
	if len(b) == 0 {
		return s, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var items []Item
	if err := dec.Decode(&items); err != nil || !atEnd(dec) {
		return nil, ErrSeen
	}
	s.Add(items...)
	return s, nil
}
