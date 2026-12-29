package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"viakelso.com/kelso/pkg/keywrap"
)

// ErrBadRef is returned for a stored key reference that doesn't parse. It never quotes the input.
var ErrBadRef = errors.New("keys: malformed key reference")

// maxRefLen bounds a stored key reference; real ones are about 150 bytes.
const maxRefLen = 1024

// FormatRef encodes a KeyRef for the key_ref and <field>_kref columns: JSON with the fields in declaration order,
// so equal references encode to equal strings.
func FormatRef(r keywrap.KeyRef) string {
	b, _ := json.Marshal(r) // a struct of strings and an integer always marshals
	return string(b)
}

// ParseRef decodes a reference written by FormatRef. Unknown fields, trailing data, missing parts and anything that
// doesn't re-encode to the same string are refused.
func ParseRef(s string) (keywrap.KeyRef, error) {
	if len(s) == 0 || len(s) > maxRefLen {
		return keywrap.KeyRef{}, ErrBadRef
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()
	var r keywrap.KeyRef
	if err := dec.Decode(&r); err != nil {
		return keywrap.KeyRef{}, ErrBadRef
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return keywrap.KeyRef{}, ErrBadRef
	}
	if r.Backend == "" || r.Workspace == "" || r.Purpose == "" || r.KeyID == "" || r.Version == 0 || FormatRef(r) != s {
		return keywrap.KeyRef{}, ErrBadRef
	}
	return r, nil
}
