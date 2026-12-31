package tlog

// The second part of an entry (docs/design/12-audit-log.md#the-entry). An entry of version 2 commits to its content
// with the member content_commit, so the content and its salt can be deleted without touching the entry, its
// commitment or the tree. What records an execution, a removal or a deletion is only ever read from the first part.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/pkg/grant"
)

// ContentTag separates a content's commitment from every other SHA-256 use.
const ContentTag = "kelso-entry-content-v1"

// MaxContentBytes caps the canonical JSON of one content. It holds the evidence of the largest batch of approvals, or
// the openings of every request one call may send.
const MaxContentBytes = 128 << 10

// Members that carry the split.
const (
	MemberContentCommit = "content_commit" // of the entry: lower-case hex
	MemberOpenings      = "openings"       // of the content: Openings
)

// Content errors.
var (
	// ErrContentMissing: the entry commits to a content that isn't there.
	ErrContentMissing = errors.New("tlog: the entry's content is missing")
	// ErrContentMismatch: the content or its salt isn't the one the entry commits to, or the two parts contradict.
	ErrContentMismatch = errors.New("tlog: the content doesn't match the entry")
)

// CanonicalContent returns the JCS form of a content. It fails as Canonical does, with a content's own limit.
func CanonicalContent(content []byte) ([]byte, error) { return canonical(content, MaxContentBytes) }

// ContentCommit returns SHA-256(ContentTag ‖ salt ‖ JCS(content)).
func ContentCommit(salt, content []byte) (Hash, error) {
	if len(salt) != SaltSize {
		return Hash{}, ErrBadSalt
	}
	c, err := CanonicalContent(content)
	if err != nil {
		return Hash{}, err
	}
	h := sha256.New()
	h.Write([]byte(ContentTag))
	h.Write(salt)
	h.Write(c)
	var out Hash
	h.Sum(out[:0])
	return out, nil
}

// splitVersion is the version (v) from which every entry commits to a content, an empty one if nothing else.
const splitVersion = 2

// CheckContent checks a record's content against its entry, which the caller has checked (CheckRecord does both). It is
// nil for an entry from before the split, which commits to no content and has none, ErrContentMissing for one whose content isn't there, and
// ErrContentMismatch for everything else that doesn't fit.
func CheckContent(r Record) error {
	var m map[string]json.RawMessage
	if json.Unmarshal(r.Entry, &m) != nil {
		return ErrContentMismatch
	}
	raw, committed := m[MemberContentCommit]
	var version float64
	switch {
	case !committed && json.Unmarshal(m["v"], &version) == nil && version >= splitVersion:
		return ErrContentMismatch // or a content could be left out unnoticed
	case !committed && r.Content == nil && r.ContentSalt == nil:
		return nil
	case !committed:
		return ErrContentMismatch
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ErrContentMismatch
	}
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return ErrContentMismatch
	}
	want, err := HashFrom(b)
	if err != nil {
		return ErrContentMismatch
	}
	if r.Content == nil && r.ContentSalt == nil {
		return ErrContentMissing
	}
	if got, err := ContentCommit(r.ContentSalt, r.Content); err != nil || !Equal(got, want) {
		return ErrContentMismatch
	}
	_, err = mergeParts(r.Entry, r.Content)
	return err
}

// Body returns the members of both parts of a checked record as one object: the entry itself when it has no content.
// Members that are objects in both parts are merged. It is for what describes a call or an approval; what a verifier
// counts on after the content is deleted is read from Record.Entry.
func (r Record) Body() ([]byte, error) {
	if r.Content == nil {
		return r.Entry, nil
	}
	return mergeParts(r.Entry, r.Content)
}

// mergeParts merges two objects; a member other than an object in both is ErrContentMismatch, so neither part can
// contradict the other.
func mergeParts(a, b json.RawMessage) (json.RawMessage, error) {
	var x, y map[string]json.RawMessage
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil || x == nil || y == nil {
		return nil, ErrContentMismatch
	}
	for k, v := range y {
		if have, both := x[k]; both {
			var err error
			if v, err = mergeParts(have, v); err != nil {
				return nil, err
			}
		}
		x[k] = v
	}
	out, err := json.Marshal(x)
	if err != nil {
		return nil, ErrContentMismatch
	}
	return out, nil
}

// Opening is an element of a content's openings: what the commitment of one broker receipt (v4) opens to, with the
// hash of the signed receipt it belongs to. Binary values are lower-case hex.
type Opening struct {
	Receipt string   `json:"receipt"`
	Salt    string   `json:"salt"`
	RH      string   `json:"rh"`
	RespD   string   `json:"respd"`
	Acct    string   `json:"acct,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
}

// ParseOpenings reads a content's openings, by the bytes of the receipt hash. A content without any gives none.
func ParseOpenings(content []byte) (map[string]grant.ReceiptOpening, error) {
	if content == nil {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(content, &m) != nil {
		return nil, ErrContentMismatch
	}
	raw, ok := m[MemberOpenings]
	if !ok {
		return nil, nil
	}
	var list []Opening
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&list) != nil {
		return nil, ErrContentMismatch
	}
	out := make(map[string]grant.ReceiptOpening, len(list))
	for _, o := range list {
		var b [4][]byte
		for i, s := range []string{o.Receipt, o.Salt, o.RH, o.RespD} {
			var err error
			if b[i], err = hex.DecodeString(s); err != nil {
				return nil, ErrContentMismatch
			}
		}
		if _, dup := out[string(b[0])]; dup || len(b[0]) != HashSize {
			return nil, ErrContentMismatch
		}
		out[string(b[0])] = grant.ReceiptOpening{Salt: b[1], RH: b[2], RespD: b[3], Acct: o.Acct, Hosts: o.Hosts}
	}
	return out, nil
}
