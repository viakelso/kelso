// Package passkeytest is a software authenticator for tests: it registers one passkey (ES256 or Ed25519) and makes
// WebAuthn assertions over any challenge, as a browser and an authenticator would together.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/passkey"
)

// Authenticator holds one passkey.
type Authenticator struct {
	t      testing.TB
	alg    int
	signer crypto.Signer
	cred   []byte
	cose   []byte
	rpID   string
	origin string
	count  uint32
}

// New registers a passkey with algorithm alg (passkey.AlgES256 or passkey.AlgEdDSA) for an RP ID and origin.
func New(t testing.TB, alg int, rpID, origin string) *Authenticator {
	t.Helper()
	a := &Authenticator{t: t, alg: alg, rpID: rpID, origin: origin, cred: make([]byte, 16)}
	_, _ = rand.Read(a.cred)
	var m map[int]any
	switch alg {
	case passkey.AlgES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		a.signer, m = k, map[int]any{1: 2, 3: alg, -1: 1, -2: pt[1:33], -3: pt[33:]}
	case passkey.AlgEdDSA, passkey.AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.signer, m = priv, map[int]any{1: 1, 3: alg, -1: 6, -2: []byte(pub)}
	default:
		t.Fatalf("passkeytest: algorithm %d", alg)
	}
	var err error
	if a.cose, err = dcbor.Marshal(m); err != nil {
		t.Fatal(err)
	}
	return a
}

// CredentialID is the passkey's credential id.
func (a *Authenticator) CredentialID() []byte { return append([]byte(nil), a.cred...) }

// COSEKey is the passkey's public key as a COSE_Key.
func (a *Authenticator) COSEKey() []byte { return append([]byte(nil), a.cose...) }

// Alg is the passkey's COSE algorithm.
func (a *Authenticator) Alg() int { return a.alg }

// Key is the registered key a relying party verifies against.
func (a *Authenticator) Key() passkey.Key {
	return passkey.Key{CredentialID: a.CredentialID(), COSEKey: a.COSEKey(), Alg: a.alg, RPID: a.rpID, Origin: a.origin}
}

// ClientData is the clientDataJSON a browser on origin writes for a get ceremony with challenge.
func ClientData(challenge []byte, origin string) []byte {
	return []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) +
		`","origin":"` + origin + `","crossOrigin":false}`)
}

// Assert makes an assertion over challenge with the user present and verified.
func (a *Authenticator) Assert(challenge []byte) passkey.Assertion {
	return a.AssertFlags(challenge, passkey.FlagUP|passkey.FlagUV, ClientData(challenge, a.origin))
}

// AssertFlags makes an assertion with the given authenticator flags and clientDataJSON.
func (a *Authenticator) AssertFlags(_ []byte, flags byte, cdj []byte) passkey.Assertion {
	a.t.Helper()
	a.count++
	rp := sha256.Sum256([]byte(a.rpID))
	ad := binary.BigEndian.AppendUint32(append(rp[:], flags), a.count)
	cdh := sha256.Sum256(cdj)
	msg := append(append([]byte(nil), ad...), cdh[:]...)
	var sig []byte
	var err error
	if a.alg == passkey.AlgES256 {
		h := sha256.Sum256(msg)
		sig, err = a.signer.Sign(rand.Reader, h[:], crypto.SHA256)
	} else {
		sig, err = a.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	if err != nil {
		a.t.Fatal(err)
	}
	return passkey.Assertion{Cred: a.CredentialID(), AD: ad, CDJ: cdj, Sig: sig}
}
