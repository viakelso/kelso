package pollspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

// CursorVersion is the version of the cursor encoding.
const CursorVersion = 1

// MaxValueBytes bounds a cursor value (a timestamp, a sync token, a validator, a continuation).
const MaxValueBytes = 1 << 10

// ErrCursor is returned for a cursor that doesn't decode or doesn't fit its spec.
var ErrCursor = errors.New("pollspec: invalid cursor")

// Cursor is a source's place in the service's change list. It travels as WatchBatch.cursor_after (opaque to the
// gateway, Encode) and is committed at the broker only when the gateway acked the batch that carried it.
type Cursor struct {
	V    int    `json:"v"`
	Kind string `json:"k"` // manifest.CursorSince, CursorToken, CursorOffset, CursorETag
	// Value is the newest timestamp seen (since), the sync token (token), the next offset in decimal (offset) or
	// the ETag (etag). Empty before the first poll.
	Value string `json:"val,omitempty"`
	// Modified is the Last-Modified validator (etag), when the service sends one.
	Modified string `json:"mod,omitempty"`
	// Primed is set on an etag cursor after its first poll, and on a token cursor relisting after an expired token:
	// later polls deliver what they list. A new etag or token source (without a start request) primes instead: its
	// first listing is read for the validator or the first token and not delivered (23 Poll specs).
	Primed bool `json:"primed,omitempty"`
	// Next continues a listing that stopped at the spec's page limit: a page token (cursor pages), an absolute
	// next-page URL (link-header pages) or an offset in decimal (offset pages). The next poll starts there. A token
	// or etag listing continues whenever it stopped; a since listing only when a full poll didn't move its value
	// (more items of one timestamp than a poll's pages hold), since a page position goes stale while items change;
	// an offset cursor never needs one.
	Next string `json:"next,omitempty"`
	// Full is set on a since cursor when the last poll stopped at the page limit: the next poll asks from the newest
	// value seen with at most one second of overlap, so an overlap window wider than a poll's pages can't stall
	// the source on items it already has.
	Full bool `json:"full,omitempty"`
	// Tight is set on a full since cursor whose poll didn't move its value (the items it already had, inside the
	// overlap, filled the poll's pages): the next poll asks from the newest value without overlap. Only when that
	// doesn't move it either (more items of one timestamp than a poll's pages hold) does the listing continue at
	// its next page.
	Tight bool `json:"tight,omitempty"`
	// Gapped is set on a since cursor of a declared descending listing whose last poll stopped at the page limit
	// before it reached the committed value less the overlap, a gap already reported for this Value: a later poll
	// that stops short again without moving the value reports no second gap (more pages of items inside the
	// overlap than a poll reads would otherwise report one on every poll until a newer item moves the cursor).
	Gapped bool `json:"gapped,omitempty"`
	// Pending and After belong to a fan-out (each.go): the since value the next cycle asks every container from
	// (the current cycle's start less a margin), and the last container id the current cycle has read. Both empty
	// between cycles.
	Pending string `json:"pend,omitempty"`
	After   string `json:"after,omitempty"`
	// Hush belongs to a fan-out with recency (each.first): the unix second before which its recency request is not
	// sent, after the service answered it 429 (its Retry-After, else a minute; at most an hour). Empty: none.
	Hush string `json:"hush,omitempty"`
}

// Start returns the cursor of a new source of spec.
func Start(spec manifest.WatchSpec) Cursor {
	return Cursor{V: CursorVersion, Kind: spec.Cursor.Kind}
}

// Started reports whether a source with this cursor, the one a poll left, delivers every later change. An etag or token
// source doesn't before its first listing has ended, which is read for its validator or token and not delivered.
func (c Cursor) Started() bool {
	switch c.Kind {
	case manifest.CursorETag:
		return c.Primed || c.Next == "" && (c.Value != "" || c.Modified != "")
	case manifest.CursorToken:
		return c.Primed || c.Value != ""
	}
	return true
}

// Encode returns the cursor's encoding, at most watchwire.MaxCursorBytes.
func (c Cursor) Encode() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(c)
	if err != nil || len(b) > watchwire.MaxCursorBytes {
		return nil, ErrCursor
	}
	return b, nil
}

func (c Cursor) check() error {
	if c.V != CursorVersion || len(c.Value) > MaxValueBytes || len(c.Modified) > MaxValueBytes ||
		len(c.Next) > 2*MaxValueBytes || ((c.Full || c.Tight || c.Gapped) && c.Kind != manifest.CursorSince) ||
		len(c.Pending) > MaxValueBytes || len(c.After) > MaxValueBytes ||
		((c.Pending != "" || c.After != "" || c.Hush != "") && c.Kind != manifest.CursorSince) ||
		(c.Hush != "" && (!isUint(c.Hush) || len(c.Hush) > 20)) ||
		(c.Next != "" && c.Kind == manifest.CursorOffset) ||
		(c.Primed && c.Kind != manifest.CursorETag && c.Kind != manifest.CursorToken) {
		return ErrCursor
	}
	switch c.Kind {
	case manifest.CursorSince, manifest.CursorToken, manifest.CursorETag:
	case manifest.CursorOffset:
		if c.Value != "" && !isUint(c.Value) {
			return ErrCursor
		}
	default:
		return ErrCursor
	}
	return nil
}

// DecodeCursor decodes an encoded cursor and checks it belongs to spec (an empty encoding is Start(spec)).
func DecodeCursor(b []byte, spec manifest.WatchSpec) (Cursor, error) {
	if len(b) == 0 {
		return Start(spec), nil
	}
	if len(b) > watchwire.MaxCursorBytes {
		return Cursor{}, ErrCursor
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Cursor
	if err := dec.Decode(&c); err != nil || !atEnd(dec) {
		return Cursor{}, ErrCursor
	}
	if err := c.check(); err != nil || c.Kind != spec.Cursor.Kind {
		return Cursor{}, ErrCursor
	}
	return c, nil
}

func isUint(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// A since value is a timestamp as the service writes it: RFC 3339, or a decimal number (unix seconds, possibly
// with a fraction, as chat services write message timestamps). Anything else compares as a string.

type sinceValue struct {
	raw    string
	t      time.Time
	layout string // the time layout t was parsed with; the overlap renders back in it
	n      *big.Rat
}

// sinceLayouts are the timestamp forms a since cursor compares as times: RFC 3339, and ISO 8601 with a numeric
// offset without a colon, as some services write it ("2026-01-15T09:30:05.000-0500"). A fractional second is
// accepted in either; the rendered overlap keeps the value's own form and offset.
var sinceLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05.000-0700"}

func parseSince(s string) sinceValue {
	v := sinceValue{raw: s}
	if len(s) > 64 {
		return v
	}
	for _, l := range sinceLayouts[:2] {
		if t, err := time.Parse(l, s); err == nil {
			v.t, v.layout = t, l
			if l != time.RFC3339Nano && strings.Contains(s, ".") && len(s) == len("2006-01-02T15:04:05.000-0700") {
				v.layout = sinceLayouts[2] // milliseconds, as written
			}
			return v
		}
	}
	if isDecimal(s) {
		if n, ok := new(big.Rat).SetString(s); ok {
			v.n = n
		}
	}
	return v
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	dot := false
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
		case c == '.' && !dot && i > 0 && i < len(s)-1:
			dot = true
		default:
			return false
		}
	}
	return true
}

// compareSince orders two since values: as times when both are RFC 3339, as numbers when both are decimal,
// as strings otherwise.
func compareSince(a, b string) int {
	va, vb := parseSince(a), parseSince(b)
	switch {
	case !va.t.IsZero() && !vb.t.IsZero():
		return va.t.Compare(vb.t)
	case va.n != nil && vb.n != nil:
		return va.n.Cmp(vb.n)
	}
	return strings.Compare(a, b)
}

// ofForm reports whether since value v can be compared with ref: a time with a time, a number with a number. Anything
// compares with a ref that is neither.
func ofForm(v, ref string) bool {
	a, b := parseSince(v), parseSince(ref)
	return (b.t.IsZero() || !a.t.IsZero()) && (b.n == nil || a.n != nil)
}

// olderSince reports whether an item's since value v lies before floor. A value that isn't of floor's form says nothing
// about the item's age.
func olderSince(v, floor string) bool {
	return v != "" && ofForm(v, floor) && compareSince(v, floor) < 0
}

// sinceRequestMs is sinceRequest for integer unix milliseconds (render unix_ms): newest less the overlap in
// milliseconds, never below 0. A value that isn't an unsigned integer is returned as it is.
func sinceRequestMs(newest string, overlap time.Duration) string {
	if !isUint(newest) || overlap <= 0 {
		return newest
	}
	n, ok := new(big.Int).SetString(newest, 10)
	if !ok {
		return newest
	}
	n.Sub(n, big.NewInt(overlap.Milliseconds()))
	if n.Sign() < 0 {
		n.SetInt64(0)
	}
	return n.String()
}

// sinceRequest returns the value sent for {cursor.since}: the newest value seen minus the overlap, in the
// service's own format where it can be computed (RFC 3339 in UTC, or a decimal with the same fraction digits).
func sinceRequest(newest string, overlap time.Duration) string {
	if newest == "" || overlap <= 0 {
		return newest
	}
	v := parseSince(newest)
	switch {
	case !v.t.IsZero() && v.layout == time.RFC3339Nano:
		return v.t.Add(-overlap).UTC().Format(time.RFC3339Nano)
	case !v.t.IsZero():
		return v.t.Add(-overlap).Format(v.layout) // in the value's own offset
	case v.n != nil:
		digits := 0
		if i := strings.IndexByte(newest, '.'); i >= 0 {
			digits = len(newest) - i - 1
		}
		r := new(big.Rat).Sub(v.n, new(big.Rat).SetInt64(int64(overlap/time.Second)))
		if r.Sign() < 0 {
			r.SetInt64(0)
		}
		return r.FloatString(digits)
	}
	return newest
}
