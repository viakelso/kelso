package webauthn_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// The parsers and verifiers take untrusted input from unauthenticated callers (sign-in, enrolment). These fuzz
// tests check that no input panics and that nothing but a genuine assertion verifies.

func FuzzParseAssertion(f *testing.F) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	opts, _ := rp.RequestOptions(webauthn.NewChallenge(), nil, 0)
	good, _ := k.Assert(opts)
	f.Add(good)
	f.Add([]byte(`{"id":"AQ","rawId":"AQ","type":"public-key","response":{}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := webauthn.ParseAssertion(b)
		if err != nil {
			return
		}
		// Whatever parses must not verify against a challenge the input couldn't know.
		if _, err := rp.VerifyAssertion(webauthn.NewChallenge(), a, webauthn.Credential{ID: a.CredentialID, PublicKey: k.COSEKey()}); err == nil {
			t.Fatal("a fuzzed assertion verified")
		}
	})
}

func FuzzVerifyAssertion(f *testing.F) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	ch := []byte("fuzz-challenge-0123456789abcdef!")
	opts, _ := rp.RequestOptions(ch, nil, 0)
	a, _ := k.AssertRaw(opts)
	f.Add(a.AuthenticatorData, a.ClientDataJSON, a.Signature, k.COSEKey())
	f.Fuzz(func(t *testing.T, ad, cd, sig, key []byte) {
		as := webauthn.Assertion{CredentialID: k.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig}
		_, _ = rp.VerifyAssertion(ch, as, webauthn.Credential{ID: k.CredentialID, PublicKey: key})
		_, _ = webauthn.ClientDataChallenge(cd)
	})
}

func FuzzVerifyRegistration(f *testing.F) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.Ed25519)
	ch := []byte("fuzz-challenge-0123456789abcdef!")
	opts, _ := rp.CreationOptions(ch, user(), nil, 0)
	good, _ := k.Register(opts)
	f.Add(good)
	f.Add([]byte(`{"id":"AQ","rawId":"AQ","type":"public-key","response":{"clientDataJSON":"e30","attestationObject":"oA"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = rp.VerifyRegistration(ch, b)
		// Nothing verifies against a challenge the input couldn't know.
		if _, err := rp.VerifyRegistration(webauthn.NewChallenge(), b); err == nil {
			t.Fatal("a fuzzed registration verified against a fresh challenge")
		}
	})
}
