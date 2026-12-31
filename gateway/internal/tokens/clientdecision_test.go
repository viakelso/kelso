package tokens_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Client approvals (docs/design/35-client-approvals.md): a client's signed decision on a held call.

const (
	decUser     = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	decApproval = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	decMaxAge   = 5 * time.Minute
)

var decStHash = func() string {
	h := sha256.Sum256([]byte("statement"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}()

func decisionClaims(now time.Time) map[string]any {
	return map[string]any{"iss": clientID, "aud": issuer, "sub": decUser, "aid": decApproval, "st_hash": decStHash,
		"decision": "approve", "amr": []string{"passkey"}, "auth_time": now.Add(-10 * time.Second).Unix(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": tokenstest.Random()}
}

func decisionCheck(now time.Time) tokens.DecisionCheck {
	return tokens.DecisionCheck{Issuer: issuer, Client: clientID, Subject: decUser, Approval: decApproval, MaxAge: decMaxAge, Now: now}
}

// verifyDecision runs parse, signature and claims as the apps registry does and returns the first error.
func verifyDecision(compact string, keys tokens.ClientKeys, c tokens.DecisionCheck) (*tokens.ClientDecision, error) {
	d, err := tokens.ParseClientDecision(compact)
	if err != nil {
		return nil, err
	}
	if err := d.VerifySignature(keys); err != nil {
		return nil, err
	}
	return d, d.Check(c)
}

func TestClientDecision(t *testing.T) {
	es, ed, other := tokenstest.NewES256(), tokenstest.NewEd25519(), tokenstest.NewES256()
	keys, err := tokens.ParseClientJWKS(jwks(t, nil, es, ed))
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	sign := func(k *tokenstest.Key, kid string, mod func(h, c map[string]any)) string {
		c := decisionClaims(now)
		h := map[string]any{"typ": tokens.ClientDecisionType}
		if kid != "" {
			h["kid"] = kid
		}
		if mod != nil {
			mod(h, c)
		}
		return k.Sign(h, c)
	}
	claim := func(name string, v any) func(h, c map[string]any) {
		return func(_, c map[string]any) {
			if v == nil {
				delete(c, name)
				return
			}
			c[name] = v
		}
	}
	hmacJWS := func() string {
		h, _ := json.Marshal(map[string]string{"alg": "HS256", "kid": "kid0", "typ": tokens.ClientDecisionType})
		c, _ := json.Marshal(decisionClaims(now))
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
		m := hmac.New(sha256.New, []byte("shared secret"))
		m.Write([]byte(in))
		return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	}
	forged := func() string {
		s := sign(es, "kid0", nil)
		parts := strings.Split(s, ".")
		c := decisionClaims(now)
		c["decision"] = "reject"
		b, _ := json.Marshal(c)
		return parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
	}
	cases := []struct {
		name string
		jws  string
		mod  func(*tokens.DecisionCheck)
		want error
	}{
		{"es256", sign(es, "kid0", nil), nil, nil},
		{"eddsa", sign(ed, "kid1", nil), nil, nil},
		{"aud array of the issuer", sign(es, "kid0", claim("aud", []string{issuer})), nil, nil},
		{"reject", sign(es, "kid0", claim("decision", "reject")), nil, nil},
		{"step-up none without auth_time", sign(es, "kid0", func(_, c map[string]any) { c["amr"] = []string{"none"}; delete(c, "auth_time") }), nil, nil},
		{"several methods", sign(es, "kid0", claim("amr", []string{"password", "totp"})), nil, nil},

		{"forged signature", forged(), nil, tokens.ErrDecisionSignature},
		{"wrong key", sign(other, "kid0", nil), nil, tokens.ErrDecisionSignature},
		{"unknown kid", sign(es, "kid9", nil), nil, tokens.ErrClientKeyUnknown},
		{"no kid with two keys", sign(es, "", nil), nil, tokens.ErrClientKeyUnknown},
		{"hmac", hmacJWS(), nil, tokens.ErrDecisionSignature},
		{"alg none", sign(es, "kid0", func(h, _ map[string]any) { h["alg"] = "none" }), nil, tokens.ErrDecisionSignature},
		{"alg of the other key type", sign(es, "kid0", func(h, _ map[string]any) { h["alg"] = "EdDSA" }), nil, tokens.ErrDecisionSignature},
		{"typ JWT", sign(es, "kid0", func(h, _ map[string]any) { h["typ"] = "JWT" }), nil, tokens.ErrDecisionSignature},
		{"no typ", sign(es, "kid0", func(h, _ map[string]any) { delete(h, "typ") }), nil, tokens.ErrDecisionSignature},
		{"embedded jwk", sign(es, "kid0", func(h, _ map[string]any) { h["jwk"] = es.JWK() }), nil, tokens.ErrDecisionSignature},
		{"jku", sign(es, "kid0", func(h, _ map[string]any) { h["jku"] = "https://evil.example/jwks" }), nil, tokens.ErrDecisionSignature},
		{"not a jws", "a.b", nil, tokens.ErrDecisionSignature},

		{"unknown claim", sign(es, "kid0", claim("scope", "admin")), nil, tokens.ErrDecisionClaims},
		{"no aid", sign(es, "kid0", claim("aid", nil)), nil, tokens.ErrDecisionClaims},
		{"no st_hash", sign(es, "kid0", claim("st_hash", nil)), nil, tokens.ErrDecisionClaims},
		{"empty st_hash", sign(es, "kid0", claim("st_hash", "")), nil, tokens.ErrDecisionClaims},
		{"reject with an empty st_hash", sign(es, "kid0", func(_, c map[string]any) { c["decision"], c["st_hash"] = "reject", "" }), nil, tokens.ErrDecisionClaims},
		{"reject without st_hash", sign(es, "kid0", func(_, c map[string]any) { c["decision"] = "reject"; delete(c, "st_hash") }), nil, nil},
		{"short st_hash", sign(es, "kid0", claim("st_hash", "AAAA")), nil, tokens.ErrDecisionClaims},
		{"padded st_hash", sign(es, "kid0", claim("st_hash", decStHash+"=")), nil, tokens.ErrDecisionClaims},
		{"decision deny", sign(es, "kid0", claim("decision", "deny")), nil, tokens.ErrDecisionClaims},
		{"no amr", sign(es, "kid0", claim("amr", nil)), nil, tokens.ErrDecisionClaims},
		{"empty amr", sign(es, "kid0", claim("amr", []string{})), nil, tokens.ErrDecisionClaims},
		{"unknown method", sign(es, "kid0", claim("amr", []string{"sms"})), nil, tokens.ErrDecisionClaims},
		{"repeated method", sign(es, "kid0", claim("amr", []string{"totp", "totp"})), nil, tokens.ErrDecisionClaims},
		{"none with another method", sign(es, "kid0", claim("amr", []string{"none", "passkey"})), nil, tokens.ErrDecisionClaims},
		{"no auth_time", sign(es, "kid0", claim("auth_time", nil)), nil, tokens.ErrDecisionClaims},
		{"no jti", sign(es, "kid0", claim("jti", nil)), nil, tokens.ErrDecisionClaims},
		{"long jti", sign(es, "kid0", claim("jti", strings.Repeat("j", 129))), nil, tokens.ErrDecisionClaims},
		{"no exp", sign(es, "kid0", claim("exp", nil)), nil, tokens.ErrDecisionClaims},
		{"no iat", sign(es, "kid0", claim("iat", nil)), nil, tokens.ErrDecisionClaims},
		{"duplicate member", func() string {
			s := sign(es, "kid0", nil)
			parts := strings.Split(s, ".")
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			dup := `{"decision":"reject",` + string(b[1:])
			return parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(dup)) + "." + parts[2]
		}(), nil, tokens.ErrDecisionClaims},

		{"another client", sign(es, "kid0", nil), func(c *tokens.DecisionCheck) { c.Client = "app_bbbbbbbbbbbbbbbbbbbbbbbbbb" }, tokens.ErrDecisionClaims},
		{"another audience", sign(es, "kid0", claim("aud", "https://other.example")), nil, tokens.ErrDecisionClaims},
		{"aud with another member", sign(es, "kid0", claim("aud", []string{issuer, "https://other.example"})), nil, tokens.ErrDecisionClaims},
		{"another person", sign(es, "kid0", nil), func(c *tokens.DecisionCheck) { c.Subject = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb" }, tokens.ErrDecisionClaims},
		{"another approval", sign(es, "kid0", nil), func(c *tokens.DecisionCheck) { c.Approval = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb" }, tokens.ErrDecisionClaims},

		{"expired", sign(es, "kid0", nil), func(c *tokens.DecisionCheck) { c.Now = now.Add(time.Minute) }, tokens.ErrDecisionExpired},
		{"signed in the future", sign(es, "kid0", claim("iat", now.Add(time.Minute).Unix())), nil, tokens.ErrDecisionExpired},
		{"signed too long ago", sign(es, "kid0", func(_, c map[string]any) {
			c["iat"], c["auth_time"] = now.Add(-decMaxAge-time.Second).Unix(), now.Add(-decMaxAge-time.Second).Unix()
		}), nil, tokens.ErrDecisionExpired},
		{"valid too long", sign(es, "kid0", claim("exp", now.Add(decMaxAge+time.Second).Unix())), nil, tokens.ErrDecisionExpired},
		{"a longer max age accepts it", sign(es, "kid0", claim("exp", now.Add(decMaxAge+time.Second).Unix())),
			func(c *tokens.DecisionCheck) { c.MaxAge = time.Hour }, nil},
		{"stale step-up", sign(es, "kid0", claim("auth_time", now.Add(-decMaxAge-time.Second).Unix())), nil, tokens.ErrDecisionStepUpStale},
		{"step-up after signing", sign(es, "kid0", claim("auth_time", now.Add(time.Minute).Unix())), nil, tokens.ErrDecisionStepUpStale},
		{"none ignores a stale auth_time", sign(es, "kid0", func(_, c map[string]any) {
			c["amr"], c["auth_time"] = []string{"none"}, now.Add(-time.Hour).Unix()
		}), nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := decisionCheck(now)
			if tc.mod != nil {
				tc.mod(&c)
			}
			_, err := verifyDecision(tc.jws, keys, c)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// What a verified decision carries: the decision, the statement hash, the step-up, the replay key in its own domain
// and the thumbprint of the key that verified it.
func TestClientDecisionAccessors(t *testing.T) {
	es := tokenstest.NewES256()
	keys, err := tokens.ParseClientJWKS(jwks(t, nil, es))
	if err != nil {
		t.Fatal(err)
	}
	c := decisionClaims(t0)
	c["jti"] = "j1"
	jws := es.Sign(map[string]any{"typ": tokens.ClientDecisionType}, c) // one key: no kid needed
	d, err := verifyDecision(jws, keys, decisionCheck(t0))
	if err != nil {
		t.Fatal(err)
	}
	if d.Decision() != "approve" || base64.RawURLEncoding.EncodeToString(d.StatementHash()) != decStHash ||
		strings.Join(d.AMR(), ",") != "passkey" || d.KeyThumbprint() != es.JKT() || !d.Expiry().Equal(t0.Add(time.Minute).Truncate(time.Second)) {
		t.Fatalf("decision: %s %v %s", d.Decision(), d.AMR(), d.KeyThumbprint())
	}
	if at, ok := d.AuthTime(); !ok || !at.Equal(t0.Add(-10*time.Second).Truncate(time.Second)) {
		t.Fatalf("auth_time %v %v", at, ok)
	}
	plain := sha256.Sum256([]byte("j1"))
	if string(d.JTIHash()) == string(plain[:]) {
		t.Fatal("the decision's jti hash shares the client assertions' domain")
	}
	if !tokens.MeetsStepUp([]string{"password", "totp"}, []string{"totp"}) || tokens.MeetsStepUp([]string{"password"}, []string{"passkey"}) ||
		!tokens.MeetsStepUp([]string{"none"}, nil) || tokens.MeetsStepUp([]string{"none"}, []string{"passkey"}) {
		t.Fatal("MeetsStepUp")
	}
}
