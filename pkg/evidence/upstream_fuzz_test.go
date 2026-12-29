package evidence

import (
	"bytes"
	"strings"
	"testing"
)

// Fuzz the JWS and claims parsing, the key parsing and the evidence decoding.
// Nothing may panic, and only the seed's signed bytes may verify.

func FuzzParseIDToken(f *testing.F) {
	st, _ := sampleStatement().Encode()
	p := edProvider()
	signed := map[string]bool{} // the signing inputs of the seeds: only these may verify
	for _, s := range []string{
		p.sign(f, nil, goodClaims(st, testCID)),
		p.sign(f, map[string]any{"crit": []string{"x"}}, goodClaims(st, testCID)),
		p.sign(f, nil, []byte(`{"aud":["a","b"],"exp":1.5e9,"auth_time":17e8}`)),
	} {
		f.Add(s)
		signed[s[:strings.LastIndexByte(s, '.')]] = true
	}
	f.Add("e30.e30.AA")
	key := p.key(f)
	f.Fuzz(func(t *testing.T, s string) {
		tok, err := ParseIDToken(s)
		if err != nil {
			if UpstreamReasonOf(err) == "" {
				t.Fatal("refusal without a reason")
			}
			return
		}
		if tok.VerifySignature(key) == nil && !signed[string(tok.input)] {
			t.Fatal("verified a token over other signed bytes")
		}
	})
}

func FuzzVerifyUpstream(f *testing.F) {
	st, _ := sampleStatement().Encode()
	p := edProvider()
	seed := upstreamEv(st, nil, p.sign(f, nil, goodClaims(st, testCID)))
	b, _ := DecisionEvidence{{Upstream: &seed}}.Encode()
	f.Add(b)
	f.Add([]byte{0x80})
	key := p.key(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := DecodeDecisionEvidence(b)
		if err != nil {
			return
		}
		again, err := d.Encode()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("decoded a non-canonical evidence set")
		}
		for _, it := range d {
			if it.Upstream == nil {
				continue
			}
			if _, err := VerifyUpstream(*it.Upstream, key, goodLink(), tDecided, tChallenge); err == nil &&
				(it.Upstream.IDT != seed.IDT || !bytes.Equal(it.Upstream.ST, seed.ST) || it.Upstream.CID != seed.CID) {
				t.Fatal("verified an evidence the provider didn't sign")
			}
		}
	})
}

func FuzzParseUpstreamKey(f *testing.F) {
	f.Add(edProvider().jwk)
	f.Add(newProvider(f, JWSES256).jwk)
	f.Add([]byte(`{"kty":"RSA","n":"AQAB","e":"AQAB"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseUpstreamKey(b)
		if err == nil && (k.Thumbprint() == "" || k.pub == nil) {
			t.Fatal("key without thumbprint or public key")
		}
	})
}
