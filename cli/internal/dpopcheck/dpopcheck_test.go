package dpopcheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"viakelso.com/kelso/sdk/go/dpop"
)

var now = time.Unix(1_800_000_000, 0)

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// TestAcceptsTheSDKProofs: the SDK's proofs pass, and the checker and SDK agree on the key thumbprint.
func TestAcceptsTheSDKProofs(t *testing.T) {
	k, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	c := &Checker{Now: func() time.Time { return now }}
	for _, tc := range []struct{ method, u, tok, nonce string }{
		{"POST", "https://gw.example/oauth2/token", "", ""},
		{"GET", "https://gw.example/v1/me?x=1#f", "at-1", "n-1"},
		{"POST", "https://GW.example:443/mcp", "at-2", ""},
		{"GET", "https://[::1]:443/v1/me", "at-3", ""},
		{"GET", "http://127.0.0.1:8080/v1/me", "at-4", ""},
	} {
		u := mustURL(tc.u)
		p, err := k.Proof(tc.method, u, tc.tok, tc.nonce, now)
		if err != nil {
			t.Fatal(err)
		}
		jkt, err := c.Check(p, Request{Method: tc.method, URL: u, AccessToken: tc.tok, Nonce: tc.nonce})
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.u, err)
		}
		if jkt != k.Thumbprint() {
			t.Fatalf("jkt %s != SDK thumbprint %s", jkt, k.Thumbprint())
		}
	}
}

func TestRejects(t *testing.T) {
	k, _ := dpop.Generate()
	u := mustURL("https://gw.example/v1/me")
	good := func() string {
		p, err := k.Proof("GET", u, "at", "n", now)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	req := Request{Method: "GET", URL: u, AccessToken: "at", Nonce: "n"}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sign := func(alg jose.SignatureAlgorithm, key any, typ string, embed bool, claims map[string]any) string {
		opts := &jose.SignerOptions{EmbedJWK: embed}
		if typ != "" {
			opts.WithType(jose.ContentType(typ))
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(claims)
		jws, err := s.Sign(b)
		if err != nil {
			t.Fatal(err)
		}
		out, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := func() map[string]any {
		return map[string]any{"jti": "j-" + time.Now().String(), "htm": "GET", "htu": "https://gw.example/v1/me", "iat": now.Unix(),
			"ath": dpop.ATH("at"), "nonce": "n"}
	}
	with := func(k string, v any) map[string]any { m := base(); m[k] = v; return m }
	without := func(k string) map[string]any { m := base(); delete(m, k); return m }

	cases := map[string]struct {
		proof string
		req   Request
		want  error
	}{
		"method":        {good(), Request{Method: "POST", URL: u, AccessToken: "at", Nonce: "n"}, nil},
		"url":           {good(), Request{Method: "GET", URL: mustURL("https://gw.example/v1/approvals"), AccessToken: "at", Nonce: "n"}, nil},
		"other host":    {good(), Request{Method: "GET", URL: mustURL("https://evil.example/v1/me"), AccessToken: "at", Nonce: "n"}, nil},
		"token":         {good(), Request{Method: "GET", URL: u, AccessToken: "other", Nonce: "n"}, nil},
		"nonce":         {good(), Request{Method: "GET", URL: u, AccessToken: "at", Nonce: "fresh"}, ErrNonce},
		"no ath":        {sign(jose.ES256, priv, "dpop+jwt", true, without("ath")), req, nil},
		"ath at token":  {good(), Request{Method: "GET", URL: u, Nonce: "n"}, nil},
		"no jti":        {sign(jose.ES256, priv, "dpop+jwt", true, without("jti")), req, nil},
		"no iat":        {sign(jose.ES256, priv, "dpop+jwt", true, without("iat")), req, nil},
		"old":           {sign(jose.ES256, priv, "dpop+jwt", true, with("iat", now.Add(-2*time.Minute).Unix())), req, nil},
		"future":        {sign(jose.ES256, priv, "dpop+jwt", true, with("iat", now.Add(2*time.Minute).Unix())), req, nil},
		"typ jwt":       {sign(jose.ES256, priv, "JWT", true, base()), req, nil},
		"no typ":        {sign(jose.ES256, priv, "", true, base()), req, nil},
		"no jwk":        {sign(jose.ES256, priv, "dpop+jwt", false, base()), req, nil},
		"hmac":          {sign(jose.HS256, []byte(strings.Repeat("k", 32)), "dpop+jwt", false, base()), req, nil},
		"tampered":      {tamper(good()), req, nil},
		"not a jws":     {"a.b", req, nil},
		"json jws":      {`{"payload":"e30","signatures":[]}`, req, nil},
		"claims not js": {signRaw(t, priv, []byte("not json")), req, nil},
	}
	for name, tc := range cases {
		c := &Checker{Now: func() time.Time { return now }}
		_, err := c.Check(tc.proof, tc.req)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}

	// A replayed jti is refused, a fresh one passes.
	c := &Checker{Now: func() time.Time { return now }}
	p := good()
	if _, err := c.Check(p, req); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(p, req); err == nil {
		t.Fatal("replay accepted")
	}
	if _, err := c.Check(good(), req); err != nil {
		t.Fatal(err)
	}
}

func signRaw(t *testing.T, priv *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, opts)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := jws.CompactSerialize()
	return out
}

// tamper flips one character of the payload.
func tamper(p string) string {
	parts := strings.Split(p, ".")
	b := []byte(parts[1])
	if b[2] == 'A' {
		b[2] = 'B'
	} else {
		b[2] = 'A'
	}
	parts[1] = string(b)
	return strings.Join(parts, ".")
}

func FuzzCheck(f *testing.F) {
	k, _ := dpop.Generate()
	u := mustURL("https://gw.example/v1/me")
	p, _ := k.Proof("GET", u, "at", "", now)
	f.Add(p)
	f.Add("e30.e30.e30")
	f.Fuzz(func(t *testing.T, proof string) {
		c := &Checker{Now: func() time.Time { return now }}
		_, _ = c.Check(proof, Request{Method: "GET", URL: u, AccessToken: "at"})
	})
}

func TestCheckActor(t *testing.T) {
	k, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := dpop.Generate()
	const aud = "https://gw.example/oauth2/token"
	c := &Checker{Now: func() time.Time { return now }}
	claims := func(mod func(m map[string]any)) map[string]any {
		m := map[string]any{"sub": "agt_1", "aud": aud, "iat": now.Unix(), "exp": now.Unix() + 30, "jti": "j", "cnf": map[string]string{"jkt": k.Thumbprint()}}
		if mod != nil {
			mod(m)
		}
		return m
	}
	good, _ := k.SignJWT("kelso-actor+jwt", claims(nil))
	if a, err := c.CheckActor(good, aud); err != nil || a.Agent != "agt_1" || a.JKT != k.Thumbprint() {
		t.Fatalf("%+v %v", a, err)
	}
	for name, mod := range map[string]func(m map[string]any){
		"aud":        func(m map[string]any) { m["aud"] = "https://gw.example/v1" },
		"long":       func(m map[string]any) { m["exp"] = now.Unix() + 120 },
		"expired":    func(m map[string]any) { m["iat"], m["exp"] = now.Unix()-90, now.Unix()-30 },
		"cnf":        func(m map[string]any) { m["cnf"] = map[string]string{"jkt": other.Thumbprint()} },
		"not agent":  func(m map[string]any) { m["sub"] = "dev_1" },
		"no jti":     func(m map[string]any) { delete(m, "jti") },
		"no expires": func(m map[string]any) { delete(m, "exp") },
	} {
		tok, _ := k.SignJWT("kelso-actor+jwt", claims(mod))
		if _, err := c.CheckActor(tok, aud); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if tok, _ := k.SignJWT("dpop+jwt", claims(nil)); func() error { _, err := c.CheckActor(tok, aud); return err }() == nil {
		t.Error("accepted another typ")
	}
	if _, err := c.CheckActor(tamper(good), aud); err == nil {
		t.Error("accepted a tampered token")
	}
}
