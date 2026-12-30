package fakes

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// rp is a minimal relying party: discovery, authorize, code exchange with PKCE, and the ID token checks of
// ADR-0026 that the faults exercise. It reports the first check that fails.
type rp struct {
	t        *testing.T
	o        *OIDC
	hc       *http.Client
	id       string
	secret   string
	key      ed25519.PrivateKey // private_key_jwt when set
	redirect string
	disc     map[string]any
}

func newRP(t *testing.T, o *OIDC) *rp {
	r := &rp{t: t, o: o, hc: o.Client(), id: "kelso", secret: "s3cret", redirect: "https://kelso.test/auth/upstream/callback"}
	o.Register(OIDCClient{ID: r.id, Secret: r.secret, RedirectURIs: []string{r.redirect}})
	return r
}

func (r *rp) getJSON(u string, v any) error {
	resp, err := r.hc.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return json.NewDecoder(resp.Body).Decode(v)
	}
	return fmt.Errorf("status %d", resp.StatusCode)
}

func (r *rp) discover() error {
	r.disc = map[string]any{}
	if err := r.getJSON(r.o.Issuer+"/.well-known/openid-configuration", &r.disc); err != nil {
		return err
	}
	if r.disc["issuer"] != r.o.Issuer {
		return errors.New("discovery issuer")
	}
	return nil
}

// flow runs one sign-in and returns the verified claims, or the first failed check.
func (r *rp) flow(scope string) (map[string]any, string, error) {
	if err := r.discover(); err != nil {
		return nil, "", err
	}
	verifier, nonce, state := randToken(32), randToken(16), randToken(16)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {r.id}, "redirect_uri": {r.redirect},
		"scope": {scope}, "state": {state}, "nonce": {nonce}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "prompt": {"login"},
		"max_age": {"0"}, "response_mode": {"query"}}
	resp, err := r.hc.Get(r.disc["authorization_endpoint"].(string) + "?" + q.Encode())
	if err != nil {
		return nil, "", err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return nil, "", errors.New("form_post") // a response that isn't a query redirect is refused
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	cb := loc.Query()
	if cb.Get("state") != state {
		return nil, "", errors.New("state")
	}
	if e := cb.Get("error"); e != "" {
		return nil, "", errors.New(e)
	}
	if r.disc["authorization_response_iss_parameter_supported"] == true && cb.Get("iss") != r.o.Issuer {
		return nil, "", errors.New("iss parameter")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {r.redirect}, "code_verifier": {verifier}}
	tok, err := r.tokenRequest(form)
	if err != nil {
		return nil, "", err
	}
	cl, err := r.verify(tok["id_token"].(string), nonce)
	rt, _ := tok["refresh_token"].(string)
	return cl, rt, err
}

func (r *rp) tokenRequest(form url.Values) (map[string]any, error) {
	te := r.disc["token_endpoint"].(string)
	if r.key != nil {
		a, err := SignClientAssertion(r.id, te, r.key, time.Now())
		if err != nil {
			return nil, err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", a)
	}
	req, _ := http.NewRequest(http.MethodPost, te, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.key == nil {
		req.SetBasicAuth(url.QueryEscape(r.id), url.QueryEscape(r.secret))
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		_ = json.Unmarshal(b, &out)
		if e, _ := out["error"].(string); e != "" {
			return nil, errors.New(e)
		}
		return nil, fmt.Errorf("token status %d", resp.StatusCode)
	}
	return out, json.Unmarshal(b, &out)
}

// verify checks an ID token: ES256 only, a kid from the JWKS, iss, aud/azp, exp, iat, auth_time, nonce.
func (r *rp) verify(idt, nonce string) (map[string]any, error) {
	parts := strings.Split(idt, ".")
	if len(parts) != 3 {
		return nil, errors.New("token")
	}
	var hdr struct{ Alg, Kid string }
	var cl map[string]any
	if decodeSeg(parts[0], &hdr) != nil || decodeSeg(parts[1], &cl) != nil {
		return nil, errors.New("token")
	}
	if hdr.Alg != "ES256" {
		return nil, errors.New("alg")
	}
	var set struct{ Keys []map[string]string }
	if err := r.getJSON(r.disc["jwks_uri"].(string), &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var pub *ecdsa.PublicKey
	for _, k := range set.Keys {
		if k["kid"] == hdr.Kid {
			x, _ := base64.RawURLEncoding.DecodeString(k["x"])
			y, _ := base64.RawURLEncoding.DecodeString(k["y"])
			var err error
			if pub, err = ecdsa.ParseUncompressedPublicKey(p256(), append(append([]byte{4}, x...), y...)); err != nil {
				return nil, fmt.Errorf("jwk: %w", err)
			}
		}
	}
	if pub == nil {
		return nil, errors.New("kid")
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("signature")
	}
	if cl["iss"] != r.o.Issuer {
		return nil, errors.New("iss")
	}
	auds := audList(cl["aud"])
	azp, hasAzp := cl["azp"]
	switch {
	case !slices.Contains(auds, r.id):
		return nil, errors.New("aud")
	case len(auds) > 1 && !hasAzp:
		return nil, errors.New("aud")
	case hasAzp && azp != r.id:
		return nil, errors.New("azp")
	}
	now := float64(time.Now().Unix())
	if exp, _ := cl["exp"].(float64); exp < now {
		return nil, errors.New("exp")
	}
	iat, ok := cl["iat"].(float64)
	if !ok || iat > now+60 || iat < now-300 {
		return nil, errors.New("iat")
	}
	at, ok := cl["auth_time"].(float64)
	if !ok || at > now+60 || at < now-300 {
		return nil, errors.New("auth_time")
	}
	if nonce != "" && cl["nonce"] != nonce {
		return nil, errors.New("nonce")
	}
	return cl, nil
}

func TestOIDCCodeFlow(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{IssParameter: true})
	r := newRP(t, o)
	o.SignIn(OIDCLogin{Subject: "alice", ACR: "urn:mfa", AMR: []string{"pwd", "otp"}, Email: "a@example.com"})
	cl, rt, err := r.flow("openid email offline_access")
	if err != nil {
		t.Fatal(err)
	}
	if cl["sub"] != "alice" || cl["acr"] != "urn:mfa" || rt == "" {
		t.Fatalf("claims %v refresh %q", cl, rt)
	}
	// Refresh, then revocation and the refresh faults.
	tok, err := r.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := r.verify(tok["id_token"].(string), ""); err != nil || c["sub"] != "alice" {
		t.Fatalf("refresh: %v %v", c, err)
	}
	o.Inject(FaultOtherSubOnRefresh)
	tok, _ = r.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if c, _ := r.verify(tok["id_token"].(string), ""); c["sub"] == "alice" {
		t.Fatal("refresh_sub fault kept the subject")
	}
	o.Inject(FaultInvalidGrant)
	if _, err := r.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}); err == nil || err.Error() != "invalid_grant" {
		t.Fatalf("invalid_grant fault: %v", err)
	}
	o.RevokeRefresh("alice")
	if _, err := r.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}); err == nil {
		t.Fatal("revoked refresh token accepted")
	}
	// No login: login_required.
	if _, _, err := r.flow("openid"); err == nil || err.Error() != "login_required" {
		t.Fatalf("without a login: %v", err)
	}
}

func TestOIDCPrivateKeyJWT(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{})
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := &rp{t: t, o: o, hc: o.Client(), id: "pkj", key: priv, redirect: "https://kelso.test/cb"}
	o.Register(OIDCClient{ID: r.id, PublicKey: pub, RedirectURIs: []string{r.redirect}})
	o.SignIn(OIDCLogin{Subject: "bob"})
	if _, _, err := r.flow("openid"); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r.key = other
	o.SignIn(OIDCLogin{Subject: "bob"})
	if _, _, err := r.flow("openid"); err == nil || err.Error() != "invalid_client" {
		t.Fatalf("wrong client key: %v", err)
	}
}

func TestOIDCPKCE(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{})
	r := newRP(t, o)
	if err := r.discover(); err != nil {
		t.Fatal(err)
	}
	o.SignIn(OIDCLogin{Subject: "c"})
	q := url.Values{"response_type": {"code"}, "client_id": {r.id}, "redirect_uri": {r.redirect}, "scope": {"openid"},
		"state": {"s"}, "code_challenge_method": {"S256"}, "code_challenge": {"x"}}
	resp, err := r.hc.Get(r.disc["authorization_endpoint"].(string) + "?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	_, err = r.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {r.redirect}, "code_verifier": {"wrong"}})
	if err == nil || err.Error() != "invalid_grant" {
		t.Fatalf("wrong verifier: %v", err)
	}
}

func TestOIDCFaults(t *testing.T) {
	cases := []struct {
		f    OIDCFault
		want string
	}{
		{FaultWrongNonce, "nonce"}, {FaultWrongAud, "aud"}, {FaultAudsNoAzp, "aud"}, {FaultAudWithAzp, "azp"},
		{FaultWrongAzp, "azp"}, {FaultWrongIss, "iss"}, {FaultDiscoveryIssuer, "discovery issuer"},
		{FaultNoAuthTime, "auth_time"}, {FaultStaleAuthTime, "auth_time"}, {FaultFutureAuthTime, "auth_time"},
		{FaultNoIat, "iat"}, {FaultStaleIat, "iat"}, {FaultFutureIat, "iat"},
		{FaultAlgNone, "alg"}, {FaultHS256, "alg"}, {FaultUnknownKid, "kid"}, {FaultMixUp, "signature"},
		{FaultFormPost, "form_post"}, {FaultServerError, "token status 503"},
		{FaultJWKSRedirect, "jwks: status 302"},
	}
	o := StartOIDC(t, OIDCOptions{})
	r := newRP(t, o)
	for _, c := range cases {
		t.Run(string(c.f), func(t *testing.T) {
			o.SignIn(OIDCLogin{Subject: "f"})
			o.Inject(c.f)
			_, _, err := r.flow("openid")
			if err == nil || err.Error() != c.want {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	// Faults are one-shot: the next flow succeeds.
	o.SignIn(OIDCLogin{Subject: "f"})
	if _, _, err := r.flow("openid"); err != nil {
		t.Fatalf("after the faults: %v", err)
	}
}

func TestOIDCSessionReuseAndSilent(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{})
	r := newRP(t, o)
	old := time.Now().Add(-10 * time.Minute)
	o.SignIn(OIDCLogin{Subject: "d", AuthTime: old})
	// A stale auth_time fails the RP's freshness check: the provider reused its session despite prompt=login.
	if _, _, err := r.flow("openid"); err == nil || err.Error() != "auth_time" {
		t.Fatalf("first: %v", err)
	}
	o.SignIn(OIDCLogin{Subject: "d", ReuseSession: true})
	if _, _, err := r.flow("openid"); err == nil || err.Error() != "auth_time" {
		t.Fatalf("reused session: %v", err)
	}
	o.Inject(FaultSilentSignIn)
	if _, _, err := r.flow("openid"); err == nil || err.Error() != "auth_time" {
		t.Fatalf("silent: %v", err)
	}
}

func TestOIDCOtherHostAndRotation(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{EndpointsOnOtherHost: true})
	r := newRP(t, o)
	if err := r.discover(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.disc["token_endpoint"].(string), o.OtherHost) || !strings.HasPrefix(r.disc["end_session_endpoint"].(string), o.OtherHost) {
		t.Fatalf("endpoints not on the other host: %v", r.disc)
	}
	o.SignIn(OIDCLogin{Subject: "e"})
	if _, _, err := r.flow("openid"); err != nil {
		t.Fatal(err)
	}
	var before struct{ Keys []map[string]string }
	_ = r.getJSON(r.disc["jwks_uri"].(string), &before)
	if err := o.Rotate(); err != nil {
		t.Fatal(err)
	}
	var after struct{ Keys []map[string]string }
	_ = r.getJSON(r.disc["jwks_uri"].(string), &after)
	if len(after.Keys) != len(before.Keys)+1 {
		t.Fatalf("rotation: %d → %d keys", len(before.Keys), len(after.Keys))
	}
	o.Retire()
	o.SignIn(OIDCLogin{Subject: "e"})
	if _, _, err := r.flow("openid"); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	// End session redirects back with the state.
	resp, err := r.hc.Get(r.disc["end_session_endpoint"].(string) + "?post_logout_redirect_uri=" +
		url.QueryEscape("https://kelso.test/signed-out") + "&state=z")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "state=z") {
		t.Fatalf("end session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestOIDCSlowAndUnavailable(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{})
	discovery := o.Issuer + "/.well-known/openid-configuration"
	o.Inject(FaultSlow)
	start := time.Now()
	resp, err := o.Client().Get(discovery)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if took := time.Since(start); took < 2*time.Second {
		t.Fatalf("slow fault answered after %v, want 2s", took)
	}

	// A client that gives up gets no answer. It closes only its sending side here: to the server it is gone, and it
	// still sees every byte the server sends.
	held := make(chan struct{})
	o.mu.Lock()
	o.slowWait = func(ctx context.Context) {
		close(held)
		<-ctx.Done()
	}
	o.mu.Unlock()
	o.Inject(FaultSlow)
	host := strings.TrimPrefix(o.Issuer, "https://")
	c, err := tls.Dial("tcp", host, &tls.Config{RootCAs: o.CA.Pool})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "GET /.well-known/openid-configuration HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	case <-time.After(30 * time.Second):
		t.Fatal("no request took the slow fault")
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(c); err != nil || len(got) > 0 {
		t.Fatalf("the abandoned request was answered %q (%v), want its connection closed", got, err)
	}
	o.Inject(FaultUnavailable)
	if resp, err := o.Client().Get(discovery); err == nil {
		_ = resp.Body.Close()
		t.Fatal("unavailable fault answered")
	}
}

func p256() elliptic.Curve { return elliptic.P256() }
