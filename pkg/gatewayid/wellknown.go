package gatewayid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// WellKnown is the gateway identity part of the /.well-known/kelso JSON document (OpenAPI Discovery:
// gateway_identity_pub, tls_binding, identity_chain), base64url without padding as the API sends it.
type WellKnown struct {
	IdentityPub   string   `json:"gateway_identity_pub"`
	TLSBinding    string   `json:"tls_binding"`
	IdentityChain []string `json:"identity_chain,omitempty"`
}

// Discovery is a decoded WellKnown.
type Discovery struct {
	IdentityPub   ed25519.PublicKey
	TLSBinding    []byte
	IdentityChain [][]byte
}

var b64 = base64.RawURLEncoding

// Decode checks sizes and decodes the base64url fields. It verifies nothing.
func (w WellKnown) Decode() (Discovery, error) {
	pub, err := b64.DecodeString(w.IdentityPub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return Discovery{}, fmt.Errorf("%w: gateway_identity_pub is missing or malformed", ErrBindingMissing)
	}
	if w.TLSBinding == "" || len(w.TLSBinding) > b64.EncodedLen(MaxStatement) {
		return Discovery{}, fmt.Errorf("%w: tls_binding is missing", ErrBindingMissing)
	}
	bind, err := b64.DecodeString(w.TLSBinding)
	if err != nil {
		return Discovery{}, fmt.Errorf("%w: tls_binding is malformed", ErrBindingMissing)
	}
	if len(w.IdentityChain) > MaxChain {
		return Discovery{}, fmt.Errorf("%w: identity_chain is longer than %d", ErrChain, MaxChain)
	}
	d := Discovery{IdentityPub: pub, TLSBinding: bind}
	for _, s := range w.IdentityChain {
		if len(s) > b64.EncodedLen(MaxStatement) {
			return Discovery{}, fmt.Errorf("%w: identity_chain statement too large", ErrChain)
		}
		c, err := b64.DecodeString(s)
		if err != nil {
			return Discovery{}, fmt.Errorf("%w: identity_chain is malformed", ErrChain)
		}
		d.IdentityChain = append(d.IdentityChain, c)
	}
	return d, nil
}

// Encode is the inverse of Decode (the gateway's side).
func (d Discovery) Encode() WellKnown {
	w := WellKnown{IdentityPub: b64.EncodeToString(d.IdentityPub), TLSBinding: b64.EncodeToString(d.TLSBinding)}
	for _, c := range d.IdentityChain {
		w.IdentityChain = append(w.IdentityChain, b64.EncodeToString(c))
	}
	return w
}

// Checked is the outcome of a successful Discovery.Verify.
type Checked struct {
	IdentityPub ed25519.PublicKey
	GID         []byte
	// Rotated is true when the gateway's identity is not the pinned one but a verified chain links them; the caller
	// re-pins GID.
	Rotated bool
}

// Verify is the check a client runs on every new TLS connection to the gateway, with the document fetched over
// that same connection: the presented identity key must be the pinned one (pinnedGID) or reachable from it through
// the identity chain (VerifyChain), and the TLS binding it signed must cover the presented SPKI for origin at now
// (VerifyBinding). Errors wrap ErrChain, ErrBindingMissing or ErrBindingExpired.
func (d Discovery) Verify(pinnedGID []byte, origin string, presentedSPKISHA256 []byte, now time.Time) (Checked, error) {
	if len(d.IdentityPub) != ed25519.PublicKeySize {
		return Checked{}, fmt.Errorf("%w: no gateway identity key", ErrBindingMissing)
	}
	if len(pinnedGID) != sha256.Size {
		return Checked{}, fmt.Errorf("%w: no pinned gateway identity", ErrInvalid)
	}
	gid := GID(d.IdentityPub)
	rotated := !EqualGID(gid, pinnedGID)
	if rotated {
		if err := VerifyChain(pinnedGID, d.IdentityChain, d.IdentityPub); err != nil {
			return Checked{}, err
		}
	}
	if err := VerifyBinding(d.IdentityPub, d.TLSBinding, origin, presentedSPKISHA256, now); err != nil {
		return Checked{}, err
	}
	return Checked{IdentityPub: d.IdentityPub, GID: gid, Rotated: rotated}, nil
}

// VerifyFirstUse is Verify for a client that has no pin yet (trust on first use, or a fingerprint the user gave
// is checked by the caller): the binding must be signed by the identity key the document names and cover the
// presented SPKI. The chain is not consulted.
func (d Discovery) VerifyFirstUse(origin string, presentedSPKISHA256 []byte, now time.Time) (Checked, error) {
	if len(d.IdentityPub) != ed25519.PublicKeySize {
		return Checked{}, fmt.Errorf("%w: no gateway identity key", ErrBindingMissing)
	}
	return d.Verify(GID(d.IdentityPub), origin, presentedSPKISHA256, now)
}

// IsBindingError reports whether err means the TLS binding check failed (API code tls_binding_missing), as opposed
// to an identity change without a valid chain (ErrChain).
func IsBindingError(err error) bool {
	return errors.Is(err, ErrBindingMissing) || errors.Is(err, ErrBindingExpired)
}
