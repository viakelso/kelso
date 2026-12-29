package tokens

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func TestJWSRoundTripBothAlgorithms(t *testing.T) {
	for _, k := range []*tokenstest.Key{tokenstest.NewEd25519(), tokenstest.NewES256()} {
		tok := k.Sign(map[string]any{"typ": "x"}, map[string]any{"a": 1})
		j, err := parseJWS(tok)
		if err != nil {
			t.Fatal(err)
		}
		if err := j.verify(k.Public()); err != nil {
			t.Fatalf("%T: %v", k.Public(), err)
		}
		// Another key of the same type doesn't verify.
		other := tokenstest.NewEd25519()
		if _, ok := k.Public().(ed25519.PublicKey); !ok {
			other = tokenstest.NewES256()
		}
		if j.verify(other.Public()) == nil {
			t.Fatal("verified with a different key")
		}
	}
}

func TestJWSRefusals(t *testing.T) {
	k := tokenstest.NewEd25519()
	good := k.Sign(map[string]any{"typ": "x"}, map[string]any{"a": 1})
	parts := strings.Split(good, ".")
	enc := func(v any) string { b, _ := json.Marshal(v); return b64.EncodeToString(b) }
	cases := map[string]string{
		"empty":           "",
		"two parts":       parts[0] + "." + parts[1],
		"four parts":      good + ".x",
		"padding":         parts[0] + "=." + parts[1] + "." + parts[2],
		"none":            enc(map[string]any{"alg": "none"}) + "." + parts[1] + ".",
		"HS256":           enc(map[string]any{"alg": "HS256"}) + "." + parts[1] + "." + parts[2],
		"RS256":           enc(map[string]any{"alg": "RS256"}) + "." + parts[1] + "." + parts[2],
		"crit":            enc(map[string]any{"alg": "EdDSA", "crit": []string{"b64"}}) + "." + parts[1] + "." + parts[2],
		"jku":             enc(map[string]any{"alg": "EdDSA", "jku": "https://evil"}) + "." + parts[1] + "." + parts[2],
		"x5c":             enc(map[string]any{"alg": "EdDSA", "x5c": []string{"MII"}}) + "." + parts[1] + "." + parts[2],
		"duplicate alg":   b64.EncodeToString([]byte(`{"alg":"EdDSA","alg":"none"}`)) + "." + parts[1] + "." + parts[2],
		"trailing header": b64.EncodeToString([]byte(`{"alg":"EdDSA"} {}`)) + "." + parts[1] + "." + parts[2],
		"oversized":       strings.Repeat("a", maxJWSLen+1),
	}
	for name, tok := range cases {
		if j, err := parseJWS(tok); err == nil {
			if j.verify(k.Public()) == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	// Member names that encoding/json would treat as one (case variants, Kelvin sign, long s) are duplicates.
	for _, doc := range []string{`{"sub":"agt_a","SUB":"agt_b"}`, `{"kid":"a","Kid":"b"}`, `{"sub":1,"ſub":2}`, `{"a":{"x":1,"X":2}}`} {
		if noDuplicateKeys([]byte(doc)) == nil {
			t.Errorf("%s: case-variant duplicate accepted", doc)
		}
	}
	if noDuplicateKeys([]byte(`{"a":1,"b":{"a":2}}`)) != nil {
		t.Error("the same name in a nested object is not a duplicate")
	}
	// An ES256 header can't make an Ed25519 key's signature verify (no algorithm switching).
	es := enc(map[string]any{"alg": "ES256", "typ": "x"}) + "." + parts[1] + "." + parts[2]
	if j, err := parseJWS(es); err == nil && j.verify(k.Public()) == nil {
		t.Error("alg switched")
	}
	// A tampered payload fails.
	tampered := parts[0] + "." + enc(map[string]any{"a": 2}) + "." + parts[2]
	if j, err := parseJWS(tampered); err != nil || j.verify(k.Public()) == nil {
		t.Error("tampered payload verified")
	}
}

func TestJWKAndThumbprint(t *testing.T) {
	// RFC 8037 Appendix A.3: the thumbprint of the Ed25519 example key.
	raw := []byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`)
	pub, err := ParseJWK(raw)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := Thumbprint(pub)
	if err != nil || jkt != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("thumbprint %q %v", jkt, err)
	}
	for _, k := range []*tokenstest.Key{tokenstest.NewEd25519(), tokenstest.NewES256()} {
		b, _ := json.Marshal(k.JWK())
		pub, err := ParseJWK(b)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := Thumbprint(pub); got != k.JKT() || !validJKT(got) {
			t.Fatalf("thumbprint mismatch %s %s", got, k.JKT())
		}
	}
	bad := []string{
		`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}`,
		`{"kty":"OKP","crv":"X25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
		`{"kty":"RSA","n":"AQAB","e":"AQAB"}`,
		`{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`,
		`{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		`{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}`,
		`{"kty":"OKP","kty":"EC","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
		`[]`, `null`, ``,
	}
	for _, s := range bad {
		if _, err := ParseJWK([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestDERSignatureConversion(t *testing.T) {
	k := tokenstest.NewES256()
	_ = k
	// An Ed25519 signature passes through encodeJWS unchanged.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok, err := encodeJWS(map[string]string{"alg": AlgEdDSA}, map[string]int{"a": 1}, pub, func(b []byte) ([]byte, error) {
		return ed25519.Sign(priv, b), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	j, err := parseJWS(tok)
	if err != nil || j.verify(pub) != nil {
		t.Fatal("round trip failed")
	}
}

func FuzzParseJWS(f *testing.F) {
	k := tokenstest.NewES256()
	f.Add(k.Sign(map[string]any{"typ": "dpop+jwt", "jwk": k.JWK()}, map[string]any{"jti": "x"}))
	f.Add(tokenstest.NewEd25519().Proof("POST", "https://kelso.test/oauth2/token", tokenstest.ProofOpts{}))
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJFZERTQSJ9..")
	f.Fuzz(func(t *testing.T, s string) {
		j, err := parseJWS(s)
		if err != nil {
			return
		}
		if j.header.JWK != nil {
			if pub, err := ParseJWK(j.header.JWK); err == nil {
				_ = j.verify(pub)
				_, _ = Thumbprint(pub)
			}
		}
	})
}

func FuzzParseJWK(f *testing.F) {
	for _, k := range []*tokenstest.Key{tokenstest.NewEd25519(), tokenstest.NewES256()} {
		b, _ := json.Marshal(k.JWK())
		f.Add(b)
	}
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"","y":""}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		pub, err := ParseJWK(b)
		if err != nil {
			return
		}
		jkt, err := Thumbprint(pub)
		if err != nil || !validJKT(jkt) {
			t.Fatalf("parsed key without thumbprint: %v", err)
		}
	})
}
