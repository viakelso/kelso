package policy

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
)

// Stored versions.
//
// A stored version loads only when it reads as a current document with its stored hash; any other is refused,
// which denies every call. A version stored before the permission settings (30 No migration) has no permissions
// section, so it never reads with its hash: there is no fallback, and an install that predates them is redeployed.

var (
	errHashMismatch = errors.New("policy: stored document does not match its hash")
	// errPredatesPermissions: the stored version has no permissions section (30 No migration).
	errPredatesPermissions = errors.New("policy: the stored version predates the permission settings and no longer loads; redeploy the install")
)

// predatesPermissionsDetail is the safe detail of a load refused for errPredatesPermissions.
const predatesPermissionsDetail = "the active policy version predates the permission settings and no longer loads; redeploy the install"

// Stored formats (policy_versions.format).
const (
	formatOld     int16 = 1 // stored with an uninterpreted masking section; such a version no longer loads
	formatCurrent int16 = 2 // every version stored now
)

// parseStored parses a stored version and checks it against its stored hash. A version that has no permissions
// section is refused with errPredatesPermissions, any other that doesn't read with its hash as corrupt.
func parseStored(src []byte, want [32]byte, opts ...Option) (*Policy, error) {
	_, p, err := parse(src, opts...)
	if err == nil {
		if got := p.Hash(); subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
			return p, nil
		}
		err = errHashMismatch
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(src, &top) == nil {
		if _, ok := top["permissions"]; !ok {
			return nil, errors.Join(errPredatesPermissions, err)
		}
	}
	return nil, err
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// MarshalJSON encodes the document without HTML escaping.
func (d Document) MarshalJSON() ([]byte, error) {
	type plain Document
	return marshalNoEscape(plain(d))
}

// regenerate re-reads a document built from a loaded one (a connection added or renamed): its canonical JSON
// parsed again. It returns the source to store.
func regenerate(d *Document, opts ...Option) (*Document, *Policy, []byte, error) {
	src, err := d.Canonical()
	if err != nil {
		return nil, nil, nil, err
	}
	ndoc, err := parseDocument(src)
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := Compile(ndoc, opts...)
	if err != nil {
		return nil, nil, nil, err
	}
	if src, err = ndoc.Canonical(); err != nil {
		return nil, nil, nil, err
	}
	return ndoc, p, src, nil
}
