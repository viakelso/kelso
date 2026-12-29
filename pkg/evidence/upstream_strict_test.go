package evidence

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"testing"
)

// A NumericDate is a JSON number (RFC 7519 §2): a quoted number is not one, so a reader that refuses it and one
// that accepts it can't disagree on the token's times.
func TestParseIDTokenNumericDateIsANumber(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := edProvider()
	for _, name := range []string{"exp", "iat", "auth_time"} {
		b, _ := json.Marshal(goodClaims(st, testCID))
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m[name] = json.RawMessage(`"1760000100"`)
		if _, err := ParseIDToken(p.sign(t, nil, m)); UpstreamReasonOf(err) != ReasonFormat {
			t.Errorf("%s as a string: %v", name, err)
		}
	}
}

// An RSA key larger than MaxRSABits is refused: verifying with it costs the verifier far more than any provider key.
func TestParseUpstreamKeyRSATooLarge(t *testing.T) {
	n := make([]byte, MaxRSABits/8+1)
	_, _ = rand.Read(n)
	n[0] |= 0x80
	raw := []byte(`{"kty":"RSA","e":"AQAB","n":"` + enc(n) + `"}`)
	if _, err := ParseUpstreamKey(raw); UpstreamReasonOf(err) != ReasonKey {
		t.Fatalf("a %d-bit key: %v", len(n)*8, err)
	}
}

// A decision's evidence set has one encoding: a lone WebAuthn evidence is its single map, never an array of one, and
// both kinds are [upstream-evidence, webauthn-evidence] (ADR-0027 §7), never the other order.
func TestDecisionEvidenceOneEncoding(t *testing.T) {
	st, _ := sampleStatement().Encode()
	ed := edPasskey()
	ed.cose = coseKey(t, ed.priv.Public(), AlgEd25519)
	wa := ed.assert(t, st, nil, assertOpts{})
	r1, _ := wa.Encode()
	up := upstreamEv(st, nil, edProvider().sign(t, nil, goodClaims(st, testCID)))
	ub, _ := up.Encode()

	arrayOfOne := append([]byte{0x81}, r1...)
	if _, err := DecodeDecisionEvidence(arrayOfOne); UpstreamReasonOf(err) != ReasonFormat {
		t.Errorf("[webauthn-evidence] decoded: %v", err)
	}
	reversed := append(append([]byte{0x82}, r1...), ub...)
	if _, err := DecodeDecisionEvidence(reversed); UpstreamReasonOf(err) != ReasonFormat {
		t.Errorf("[webauthn-evidence, upstream-evidence] decoded: %v", err)
	}
	if _, err := (DecisionEvidence{{WebAuthn: &wa}, {Upstream: &up}}).Encode(); UpstreamReasonOf(err) != ReasonFormat {
		t.Errorf("webauthn first encoded: %v", err)
	}
	// The canonical forms still round-trip byte for byte.
	for _, set := range []DecisionEvidence{{{WebAuthn: &wa}}, {{Upstream: &up}}, {{Upstream: &up}, {WebAuthn: &wa}}} {
		b, err := set.Encode()
		if err != nil {
			t.Fatal(err)
		}
		d, err := DecodeDecisionEvidence(b)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := d.Encode()
		if !bytes.Equal(again, b) {
			t.Fatal("round trip changed the bytes")
		}
	}
}
