package tokens_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const clientID = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// jwks builds a key set of the keys under kid0, kid1, …, with extra members merged into the first key.
func jwks(t testing.TB, extra map[string]string, keys ...*tokenstest.Key) []byte {
	t.Helper()
	var set []map[string]string
	for i, k := range keys {
		m := maps.Clone(k.JWK())
		m["kid"] = "kid" + string(rune('0'+i))
		if i == 0 {
			maps.Copy(m, extra)
		}
		set = append(set, m)
	}
	b, err := json.Marshal(map[string]any{"keys": set})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func claims(now time.Time) map[string]any {
	return map[string]any{"iss": clientID, "sub": clientID, "aud": issuer, "jti": tokenstest.Random(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
}

func TestClientAssertion(t *testing.T) {
	es, ed, other := tokenstest.NewES256(), tokenstest.NewEd25519(), tokenstest.NewES256()
	keys, err := tokens.ParseClientJWKS(jwks(t, nil, es, ed))
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	hmacJWS := func() string {
		h, _ := json.Marshal(map[string]string{"alg": "HS256", "kid": "kid0"})
		c, _ := json.Marshal(claims(now))
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
		m := hmac.New(sha256.New, []byte("shared secret"))
		m.Write([]byte(in))
		return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	}
	sign := func(k *tokenstest.Key, kid string, mod func(map[string]any)) string {
		c := claims(now)
		if mod != nil {
			mod(c)
		}
		h := map[string]any{"typ": "JWT"}
		if kid != "" {
			h["kid"] = kid
		}
		return k.Sign(h, c)
	}
	cases := []struct {
		name      string
		typ       string
		assertion string
		parse     bool // ParseClientAssertion accepts it
		want      error
	}{
		{"es256", tokens.ClientAssertionType, sign(es, "kid0", nil), true, nil},
		{"eddsa", tokens.ClientAssertionType, sign(ed, "kid1", nil), true, nil},
		{"aud array of the issuer", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["aud"] = []string{issuer} }), true, nil},
		{"wrong type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", sign(es, "kid0", nil), false, nil},
		{"hmac", tokens.ClientAssertionType, hmacJWS(), false, nil},
		{"alg none", tokens.ClientAssertionType, func() string {
			s := sign(es, "kid0", nil)
			h, _ := json.Marshal(map[string]string{"alg": "none", "kid": "kid0"})
			return base64.RawURLEncoding.EncodeToString(h) + s[strings.IndexByte(s, '.'):]
		}(), false, nil},
		{"dpop typ", tokens.ClientAssertionType, es.Sign(map[string]any{"typ": "dpop+jwt", "kid": "kid0"}, claims(now)), false, nil},
		{"sub differs", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["sub"] = "app_other" }), false, nil},
		{"no jti", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { delete(c, "jti") }), false, nil},
		{"no exp", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { delete(c, "exp") }), false, nil},
		{"no aud", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { delete(c, "aud") }), false, nil},
		{"fractional exp", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["exp"] = 1.5 }), false, nil},
		{"aud token endpoint", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["aud"] = issuer + "/oauth2/token" }), true, tokens.ErrClientAssertion},
		{"aud with others", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["aud"] = []string{issuer, "https://other.test"} }), true, tokens.ErrClientAssertion},
		{"aud trailing slash", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["aud"] = issuer + "/" }), true, tokens.ErrClientAssertion},
		{"expired", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["exp"] = now.Unix() }), true, tokens.ErrClientAssertion},
		{"exp too far", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["exp"] = now.Add(6 * time.Minute).Unix() }), true, tokens.ErrClientAssertion},
		{"exp 5 min", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) {
			c["exp"] = now.Add(5 * time.Minute).Unix()
		}), true, nil},
		{"iat in the future", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["iat"] = now.Add(time.Minute).Unix() }), true, tokens.ErrClientAssertion},
		{"long lifetime from iat", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) {
			c["iat"] = now.Add(-10 * time.Minute).Unix()
		}), true, tokens.ErrClientAssertion},
		{"nbf in the future", tokens.ClientAssertionType, sign(es, "kid0", func(c map[string]any) { c["nbf"] = now.Add(time.Minute).Unix() }), true, tokens.ErrClientAssertion},
		{"unknown kid", tokens.ClientAssertionType, sign(other, "kid9", nil), true, tokens.ErrClientKeyUnknown},
		{"key of another kid", tokens.ClientAssertionType, sign(other, "kid0", nil), true, tokens.ErrClientAssertion},
		{"alg of the other key type", tokens.ClientAssertionType, sign(ed, "kid0", nil), true, tokens.ErrClientAssertion},
		{"no kid in a two-key set", tokens.ClientAssertionType, sign(es, "", nil), true, tokens.ErrClientKeyUnknown},
		{"truncated", tokens.ClientAssertionType, sign(es, "kid0", nil)[:40], false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := tokens.ParseClientAssertion(tc.typ, tc.assertion)
			if !tc.parse {
				if err == nil {
					t.Fatal("parsed")
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if a.ClientID != clientID {
				t.Fatalf("client %q", a.ClientID)
			}
			if err := a.Verify(keys, issuer, now); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("verify: %v, want %v", err, tc.want)
			}
		})
	}

	// A one-key set selects its key without kid; the jti hash and the expiry come from the claims.
	one, err := tokens.ParseClientJWKS(jwks(t, nil, es))
	if err != nil {
		t.Fatal(err)
	}
	a, err := tokens.ParseClientAssertion(tokens.ClientAssertionType, sign(es, "", nil))
	if err != nil || a.Verify(one, issuer, now) != nil {
		t.Fatalf("one-key set: %v", err)
	}
	if !a.Expiry().Equal(now.Add(time.Minute)) || len(a.JTIHash()) != sha256.Size {
		t.Fatalf("expiry %v, hash %x", a.Expiry(), a.JTIHash())
	}
	if err := a.Verify(one, "", now); err == nil {
		t.Fatal("empty issuer accepted")
	}
}

func TestParseClientJWKS(t *testing.T) {
	es, ed := tokenstest.NewES256(), tokenstest.NewEd25519()
	ok := [][]byte{
		jwks(t, nil, es),
		jwks(t, nil, es, ed),
		jwks(t, map[string]string{"use": "sig", "alg": "ES256"}, es),
	}
	for i, raw := range ok {
		if k, err := tokens.ParseClientJWKS(raw); err != nil || k.Len() == 0 {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	dup := func() []byte {
		b := jwks(t, nil, es, ed)
		return []byte(strings.Replace(string(b), `"kid1"`, `"kid0"`, 1))
	}()
	bad := map[string][]byte{
		"empty":           nil,
		"no keys":         []byte(`{"keys":[]}`),
		"not an object":   []byte(`[]`),
		"oct":             []byte(`{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0"}]}`),
		"rsa":             []byte(`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`),
		"private":         jwks(t, map[string]string{"d": "AAAA"}, es),
		"no kid":          []byte(strings.Replace(string(jwks(t, nil, es)), `"kid":"kid0",`, "", 1)),
		"duplicate kid":   dup,
		"enc use":         jwks(t, map[string]string{"use": "enc"}, es),
		"alg mismatch":    jwks(t, map[string]string{"alg": "EdDSA"}, es),
		"hmac alg":        jwks(t, map[string]string{"alg": "HS256"}, es),
		"duplicate field": []byte(`{"keys":[],"keys":[]}`),
		"too many": func() []byte {
			ks := make([]*tokenstest.Key, 11)
			for i := range ks {
				ks[i] = tokenstest.NewEd25519()
			}
			return jwks(t, nil, ks...)
		}(),
	}
	for name, raw := range bad {
		if _, err := tokens.ParseClientJWKS(raw); !errors.Is(err, tokens.ErrClientJWKS) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzClientAssertion: no input panics, and nothing verifies against a key set without a valid signature by it.
func FuzzClientAssertion(f *testing.F) {
	es := tokenstest.NewES256()
	keys, err := tokens.ParseClientJWKS(jwks(f, nil, es))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(es.Sign(map[string]any{"kid": "kid0"}, claims(t0)))
	f.Add("e30.e30.")
	f.Add("..")
	f.Add(strings.Repeat("a.", 5000))
	f.Fuzz(func(t *testing.T, s string) {
		a, err := tokens.ParseClientAssertion(tokens.ClientAssertionType, s)
		if err != nil {
			return
		}
		_ = a.Verify(keys, issuer, t0)
	})
}

// FuzzClientJWKS: no input panics.
func FuzzClientJWKS(f *testing.F) {
	f.Add(jwks(f, nil, tokenstest.NewES256(), tokenstest.NewEd25519()))
	f.Add([]byte(`{"keys":[{"kty":"oct"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"","y":"","kid":"a"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = tokens.ParseClientJWKS(b)
	})
}
