package kelso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

func jwtPart(t *testing.T, tok string, i int) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[i])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func jwkThumbprint(t *testing.T, h map[string]any) string {
	t.Helper()
	j, _ := h["jwk"].(map[string]any)
	x, _ := base64.RawURLEncoding.DecodeString(j["x"].(string))
	y, _ := base64.RawURLEncoding.DecodeString(j["y"].(string))
	k, err := dpop.FromSigner(pubSigner(t, x, y))
	if err != nil {
		t.Fatal(err)
	}
	return k.Thumbprint()
}

// TestExchangeForAgent: the proof is by the device key over the subject token (ath); the actor token is by the agent
// key, audience the token endpoint; the form follows RFC 8693; the new tokens come back keyed by resource. A nonce
// refusal is retried once.
func TestExchangeForAgent(t *testing.T) {
	device, _ := dpop.Generate()
	agent, _ := dpop.Generate()
	now := time.Unix(1_765_000_000, 0)
	var form url.Values
	var proof string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = r.ParseForm()
		if calls == 1 {
			w.Header().Set("DPoP-Nonce", "n-1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		form, proof = r.PostForm, r.Header.Get("DPoP")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"agent-at","token_type":"DPoP","expires_in":600,"refresh_token":"agent-rt","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","kelso_session":"ws_1"}`))
	}))
	defer srv.Close()
	store := NewMemoryTokenStore(&Tokens{Refresh: "rt", Access: map[string]AccessToken{ResourceAPI: {Token: "device-at", Type: "DPoP", Expiry: time.Now().Add(time.Hour)}}})
	c, err := New(Config{BaseURL: srv.URL, Key: device, Tokens: store, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ExchangeForAgent(t.Context(), AgentExchange{
		Agent: "agt_1", AgentKey: agent, Resource: ResourceMCP, Scope: "ops:read",
		Constraints: json.RawMessage(`{"ttl":"1h"}`), Session: "new", Taint: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || got.Refresh != "agent-rt" || got.Access[ResourceMCP].Token != "agent-at" || got.Session != "ws_1" {
		t.Fatalf("calls %d, tokens %+v", calls, got)
	}
	want := map[string]string{
		"grant_type": GrantTokenExchange, "subject_token": "device-at", "subject_token_type": TokenTypeAccessToken,
		"actor_token_type": TokenTypeJWT, "resource": srv.URL + "/mcp", "scope": "ops:read", "client_id": DefaultClientID,
		"kelso_constraints": `{"ttl":"1h"}`, "kelso_session": "new", "kelso_session_taint": "base",
	}
	for k, v := range want {
		if form.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, form.Get(k), v)
		}
	}
	// The proof: the device key, over the token endpoint, ath = hash(subject token), with the server nonce.
	ph, pc := jwtPart(t, proof, 0), jwtPart(t, proof, 1)
	if jwkThumbprint(t, ph) != device.Thumbprint() || pc["ath"] != dpop.ATH("device-at") || pc["htu"] != srv.URL+"/oauth2/token" || pc["nonce"] != "n-1" {
		t.Fatalf("proof %v %v", ph, pc)
	}
	// The actor token: the agent key, typ kelso-actor+jwt, no kid, aud the token endpoint, at most 60 s.
	actor := form.Get("actor_token")
	ah, ac := jwtPart(t, actor, 0), jwtPart(t, actor, 1)
	if ah["typ"] != ActorTokenTyp || ah["alg"] != "ES256" || ah["kid"] != nil || jwkThumbprint(t, ah) != agent.Thumbprint() {
		t.Fatalf("actor header %v", ah)
	}
	cnf, _ := ac["cnf"].(map[string]any)
	iat, exp := int64(ac["iat"].(float64)), int64(ac["exp"].(float64))
	if ac["sub"] != "agt_1" || ac["aud"] != srv.URL+"/oauth2/token" || ac["jti"] == "" || cnf["jkt"] != agent.Thumbprint() ||
		iat != now.Unix() || exp <= iat || exp-iat > 60 {
		t.Fatalf("actor claims %v", ac)
	}
}

func TestExchangeForAgentNeedsTheAgent(t *testing.T) {
	device, _ := dpop.Generate()
	c, err := New(Config{BaseURL: "http://127.0.0.1:1", Key: device, Tokens: NewMemoryTokenStore(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExchangeForAgent(t.Context(), AgentExchange{Agent: "agt_1", Resource: ResourceAPI}); err == nil {
		t.Fatal("exchanged without an agent key")
	}
	k, _ := dpop.Generate()
	if _, err := c.ExchangeForAgent(t.Context(), AgentExchange{Agent: "agt_1", AgentKey: k, Resource: "/other"}); err == nil {
		t.Fatal("exchanged for an unknown resource")
	}
}

type pubKeyOnly struct{ pub *ecdsa.PublicKey }

func (p pubKeyOnly) Public() crypto.PublicKey                                { return p.pub }
func (pubKeyOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, nil }

func pubSigner(t *testing.T, x, y []byte) crypto.Signer {
	t.Helper()
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	return pubKeyOnly{pub}
}
