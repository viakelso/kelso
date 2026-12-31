package tokens_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// ip_allow is enforced at verification against the connection's address; an unknown address never passes.
func TestIPAllowEnforced(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	r := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"ip_allow":["10.0.0.0/8","2001:db8::/32"]}`})
	url := issuer + "/v1/catalog"
	at := func(addr string) error {
		var ip netip.Addr
		if addr != "" {
			ip = netip.MustParseAddr(addr)
		}
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: r.AccessToken, Scheme: "DPoP", Method: "GET", URL: url,
			Resource: "/v1", ClientAddr: ip, DPoP: e.proof(ak, "GET", url, tokenstest.ProofOpts{AccessToken: r.AccessToken})})
		return err
	}
	for _, ok := range []string{"10.1.2.3", "::ffff:10.9.9.9", "2001:db8::1"} {
		if err := at(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"192.168.1.1", "11.0.0.1", "2001:db9::1", ""} {
		err := at(bad)
		if code(err) != problem.PolicyDenied {
			t.Errorf("%q: %v", bad, err)
		}
		// Told as the token's own limit: the workspace's admin would look for a rule in vain.
		if layer(err) != kelso.LayerAuthorization {
			t.Errorf("%q: %+v doesn't name the token's limits", bad, err)
		}
	}
	// Without ip_allow the address doesn't matter, even when unknown.
	e.mustVerify(dev.AccessToken, e.keyOf[dev.AccessToken])
}

// 05 Scopes: admin areas and deciding approvals are for user sessions. A device never holds them; a standard
// authorization-code family neither; only top (fresh passkey) does.
func TestSessionOnlyScopes(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	r := e.login(e.owner, k, "ops:read admin:policy admin:users approvals:decide")
	if r.Scope != "ops:read" {
		t.Fatalf("device scopes %q", r.Scope)
	}
	if p := e.mustVerify(r.AccessToken, k); slices.ContainsFunc(p.Scopes, func(s string) bool { return strings.HasPrefix(s, "admin:") || s == core.ScopeApprovalsDecide }) {
		t.Fatalf("device principal scopes %v", p.Scopes)
	}
	url := issuer + "/oauth2/device_authorization"
	if _, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "kelso-cli", Scope: "admin:policy",
		DPoP: e.proof(k, "POST", url, tokenstest.ProofOpts{}), Method: "POST", URL: url}); oauthCode(err) != "invalid_scope" {
		t.Fatalf("only admin scopes: %v", err)
	}
	authz := func(level core.Level, scope string) (core.TokenResult, error) {
		v, c := tokenstest.PKCE()
		p := e.web(e.owner)
		res, err := e.svc.DecideAuthorization(e.ctx, p, core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli",
			RedirectURI: loopback, CodeChallenge: c, CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1",
			Level: level, Scope: scope, DPoPJKT: k.JKT()}, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
		if err != nil {
			return core.TokenResult{}, err
		}
		if strings.Contains(res.RedirectURI, "error=") {
			return core.TokenResult{}, &core.OAuthError{Code: "redirect: " + res.RedirectURI}
		}
		return e.redeem(k, codeOf(t, res), v)
	}
	std, err := authz(core.LevelStandard, "ops:read admin:policy")
	if err != nil || std.Scope != "ops:read" {
		t.Fatalf("standard code: %+v %v", std, err)
	}
	if _, err := authz(core.LevelStandard, "admin:policy"); !strings.Contains(oauthCode(err), "invalid_scope") {
		t.Fatalf("standard code with only admin scopes: %v", err)
	}
	top, err := authz(core.LevelTop, "ops:read admin:policy")
	if err != nil || top.Scope != "admin:policy ops:read" || top.RefreshToken != "" {
		t.Fatalf("top code: %+v %v", top, err)
	}
}

// RFC 8628 §5.4: no verification_uri_complete; the confirm view says when and from which client the request came.
// The step-up assertion is bound to a hash the service computes from the user code, verdict and device name.
func TestDeviceConfirmView(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "ops:read")
	if g.VerificationURIComplete != "" || g.VerificationURI != issuer+"/device" {
		t.Fatalf("%+v", g)
	}
	e.clock.Advance(30 * time.Second)
	v, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode)
	if err != nil || !v.CreatedAt.Equal(t0) || v.ClientName != "kelso CLI" {
		t.Fatalf("%+v %v", v, err)
	}
	var got [32]byte
	e.stepUp.StepUp = func(_ core.Principal, h [32]byte, _ core.StepUpAssertion) error {
		got = h
		return nil
	}
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	want, _ := tokens.DeviceDecisionHash(string(e.wsp), g.UserCode, "approve", "laptop")
	if got != want {
		t.Fatal("the step-up hash is not the service's own")
	}
	// An assertion made for one request doesn't approve another: the verifier sees the other request's hash.
	g2 := e.startDevice(tokenstest.NewEd25519(), "ops:read")
	e.stepUp.StepUp = func(_ core.Principal, h [32]byte, _ core.StepUpAssertion) error {
		if h == want {
			return nil
		}
		return kelso.New(problem.StepUpRequired, "")
	}
	if err := e.approve(e.owner, g2.UserCode); code(err) != problem.StepUpRequired {
		t.Fatalf("assertion for another request: %v", err)
	}
}

// Device start limits are per key, or per client address for a request without one.
func TestDeviceLimitsPerKey(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DeviceMaxOpen = 2 })
	k := tokenstest.NewEd25519()
	e.startDevice(k, "")
	e.startDevice(k, "")
	if _, err := e.startFrom(k, "192.0.2.1"); oauthCode(err) != "slow_down" {
		t.Fatalf("per-key limit: %v", err)
	}
	if _, err := e.startFrom(tokenstest.NewEd25519(), "192.0.2.1"); err != nil {
		t.Fatalf("another key is blocked: %v", err)
	}
}

// startFrom asks for a device code with a new proof by k, from a client address.
func (e *env) startFrom(k *tokenstest.Key, addr string) (core.DeviceAuthorizationGrant, error) {
	url := issuer + "/oauth2/device_authorization"
	return e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "kelso-cli",
		DPoP: e.proof(k, "POST", url, tokenstest.ProofOpts{}), Method: "POST", URL: url, ClientAddr: addr})
}

// A flood of device requests with fresh keys displaces its own requests: whoever signs in from elsewhere still gets a
// code, and the code still works when the flood goes on.
func TestDeviceFloodDisplacesItself(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DeviceRequests = 6 })
	start := func(addr string) core.DeviceAuthorizationGrant {
		t.Helper()
		e.clock.Advance(time.Millisecond)
		g, err := e.startFrom(tokenstest.NewEd25519(), addr)
		if err != nil {
			t.Fatalf("a request from %s: %v", addr, err)
		}
		return g
	}
	open := func(g core.DeviceAuthorizationGrant) bool {
		_, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode)
		return err == nil
	}
	approved := start("198.51.100.1") // the flood's own address, decided already
	if err := e.approve(e.owner, approved.UserCode); err != nil {
		t.Fatal(err)
	}
	early := start("192.0.2.7")
	var flood []core.DeviceAuthorizationGrant
	for i := range 20 {
		// One IPv6 subscriber, a new address each time.
		flood = append(flood, start(fmt.Sprintf("2001:db8:1:2::%x", i+1)))
	}
	late := start("203.0.113.8")
	for i := range 20 {
		flood = append(flood, start(fmt.Sprintf("2001:db8:1:2:1::%x", i+1)))
	}
	if !open(early) || !open(late) {
		t.Fatalf("a flood displaced someone else's request: early %v, late %v", open(early), open(late))
	}
	var n int
	for _, g := range flood {
		if open(g) {
			n++
		}
	}
	if n != 3 || !open(flood[len(flood)-1]) {
		t.Fatalf("%d of the flood's requests are open, want the newest 3 (limit 6, 1 approved, 2 of others)", n)
	}
	// A customer's whole /48: one request from each of its networks.
	for i := range 20 {
		start(fmt.Sprintf("2001:db8:2:%x::1", i+1))
	}
	if !open(early) || !open(late) {
		t.Fatalf("a flood from many networks displaced someone else's request: early %v, late %v", open(early), open(late))
	}
	if err := e.approve(e.owner, early.UserCode); err != nil {
		t.Fatalf("the early request can't be approved: %v", err)
	}
}

// What was issued before the process started may have been used in it, so the empty replay cache refuses it. Here server
// nonces are off.
func TestRestartRefusesEarlierProofs(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	url := issuer + "/v1/catalog"
	access := func(p string) error {
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: dev.AccessToken, Scheme: "DPoP", DPoP: p, Method: "GET", URL: url, Resource: "/v1"})
		return err
	}
	used := e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
	if err := access(used); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Second)
	e.restart()
	if err := access(used); err == nil {
		t.Fatal("a proof used before the restart is accepted again")
	}
	if err := access(e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: dev.AccessToken})); err != nil {
		t.Fatalf("a proof made after the restart: %v", err)
	}
}

// With server nonces, which are on by default, a proof of the process before gets the nonce challenge, also in the second
// of the restart, and a client whose clock runs behind carries on at once with the new nonce.
func TestRestartWithNonces(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DisableDPoPNonces = false })
	v := e.svc.ProofVerifier(e.wsp)
	k := tokenstest.NewEd25519()
	url := issuer + "/v1/me"
	for _, behind := range []time.Duration{0, 30 * time.Second, -4 * time.Second} {
		sign := func() string {
			t.Helper()
			n, err := e.svc.DPoPNonce(e.ctx, e.wsp)
			if err != nil {
				t.Fatal(err)
			}
			return e.proof(k, "GET", url, tokenstest.ProofOpts{Nonce: n, IAT: e.clock.Now().Add(-behind)})
		}
		used := sign()
		if _, err := v.VerifyProof(e.ctx, used, "GET", url); err != nil {
			t.Fatalf("%v behind: %v", behind, err)
		}
		e.restart()
		v = e.svc.ProofVerifier(e.wsp)
		if _, err := v.VerifyProof(e.ctx, used, "GET", url); !errors.Is(err, tokens.ErrDPoPNonce) {
			t.Fatalf("%v behind, a proof used before the restart: %v", behind, err)
		}
		if _, err := v.VerifyProof(e.ctx, sign(), "GET", url); err != nil {
			t.Fatalf("%v behind, a new proof after the restart: %v", behind, err)
		}
	}
}

// An actor token buys one exchange, whichever process of the gateway serves it: another one that runs beside it and one
// started later refuse it too. One that wasn't used is still good after a restart, and so is that of an agent whose clock
// runs behind.
func TestActorTokenBuysOneExchange(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	exchangeAt := func(svc *tokens.Service, actor, scope string) error {
		req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange,
			SubjectToken: dev.AccessToken, SubjectTokenType: tokens.TokenTypeAccess, ActorToken: actor, ActorTokenType: tokens.TokenTypeJWT,
			Resource: issuer + "/v1", Scope: scope})
		req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
		_, err := svc.Token(e.ctx, e.wsp, req)
		return err
	}
	actor := func(behind time.Duration) string {
		return ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now().Add(-behind), 30*time.Second)
	}
	rows := func() int { return storetest.ActorTokens(t, e.db) }
	first := e.svc
	used, unused := actor(0), actor(0)
	if err := exchangeAt(first, used, ""); err != nil {
		t.Fatal(err)
	}
	e.restart()
	second := e.svc
	for name, svc := range map[string]*tokens.Service{"the same process": first, "another process": second} {
		if err := exchangeAt(svc, used, ""); oauthCode(err) != "invalid_request" {
			t.Fatalf("%s accepts a used actor token: %v", name, err)
		}
	}
	e.clock.Advance(2 * time.Second)
	e.restart()
	if err := exchangeAt(e.svc, used, ""); oauthCode(err) != "invalid_request" {
		t.Fatalf("an actor token used before the restart: %v", err)
	}
	if err := exchangeAt(e.svc, unused, ""); err != nil {
		t.Fatalf("an unused actor token from before the restart: %v", err)
	}
	if err := exchangeAt(e.svc, actor(20*time.Second), ""); err != nil {
		t.Fatalf("an agent whose clock runs behind: %v", err)
	}

	// A refused exchange spends nothing.
	kept := actor(0)
	if err := exchangeAt(first, kept, "ops:write"); oauthCode(err) != "invalid_scope" {
		t.Fatalf("a scope the device lacks: %v", err)
	}
	if err := exchangeAt(second, kept, ""); err != nil {
		t.Fatalf("after a refused exchange: %v", err)
	}

	// At the same time, at both processes: one wins.
	raced := actor(0)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		svc := first
		if i%2 == 1 {
			svc = second
		}
		wg.Go(func() { errs[i] = exchangeAt(svc, raced, "") })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if oauthCode(err) != "invalid_request" {
			t.Errorf("a raced exchange: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d of %d exchanges with one actor token succeeded", won, len(errs))
	}

	// An exchange deletes the rows of tokens that expired more than a minute ago by the database's clock.
	if n := rows(); n != 5 {
		t.Fatalf("%d actor tokens recorded, want 5", n)
	}
	storetest.ExpireActorTokens(t, e.db)
	if err := exchangeAt(e.svc, actor(0), ""); err != nil {
		t.Fatal(err)
	}
	if n := rows(); n != 2 {
		t.Fatalf("%d actor tokens kept, want the last one and the one that just expired", n)
	}
}

// The clocks of a gateway's processes may differ, and one may be set back, without an actor token buying two exchanges:
// the database's time decides its expiry and when it is forgotten.
func TestActorTokenOnceWhateverTheClocks(t *testing.T) {
	for _, c := range []struct {
		name string
		// Offsets from the database's clock: of the process that gets the token twice, and of the one whose exchange in
		// between deletes old rows.
		first, other time.Duration
		oneProcess   bool // it is the same process, its clock set forward and back
		refused      bool // the shared time refuses the token the first time already
	}{
		{name: "the other one two minutes ahead", other: 2 * time.Minute},
		{name: "the first one two minutes behind", first: -2 * time.Minute, refused: true},
		{name: "the first one twenty seconds behind", first: -20 * time.Second},
		{name: "one clock set forward and back", other: 2 * time.Minute, oneProcess: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			start := time.Now().UTC().Truncate(time.Second)
			e.clock.Set(start.Add(-3 * time.Minute)) // so that the login is good by every clock below
			e.restart()
			dev, dk, dp := e.device("ops:read")
			a, ak := e.agent(dp, "a")
			process := func() (*tokens.Service, *testkit.Clock) {
				clock := testkit.NewClock(start.Add(-3 * time.Minute)) // started before any proof below
				svc, err := tokens.New(tokens.Config{Issuer: issuer, DisableDPoPNonces: true}, tokens.Deps{Store: e.st, Keys: e.keys,
					Clock: clock, Audit: e.audit, StepUp: e.stepUp})
				if err != nil {
					t.Fatal(err)
				}
				return svc, clock
			}
			first, firstClock := process()
			other, otherClock := first, firstClock
			if !c.oneProcess {
				other, otherClock = process()
			}
			// The agent's clock agrees with that of the process it calls.
			actor := func(offset time.Duration) string {
				return ak.ActorToken(string(a.ID), issuer+"/oauth2/token", start.Add(offset), 50*time.Second)
			}
			exchange := func(svc *tokens.Service, clock *testkit.Clock, offset time.Duration, actor string) error {
				clock.Set(start.Add(offset))
				req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange,
					SubjectToken: dev.AccessToken, SubjectTokenType: tokens.TokenTypeAccess, ActorToken: actor, ActorTokenType: tokens.TokenTypeJWT,
					Resource: issuer + "/v1"})
				req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken, IAT: clock.Now()})
				_, err := svc.Token(e.ctx, e.wsp, req)
				return err
			}
			token := actor(c.first)
			err := exchange(first, firstClock, c.first, token)
			if c.refused && (oauthCode(err) != "invalid_request" || oauthDesc(err) != "actor_token") || !c.refused && err != nil {
				t.Fatalf("the first exchange: %v", err)
			}
			if err := exchange(other, otherClock, c.other, actor(c.other)); err != nil {
				t.Fatalf("the exchange in between: %v", err)
			}
			if err := exchange(first, firstClock, c.first, token); oauthCode(err) != "invalid_request" || oauthDesc(err) != "actor_token" {
				t.Fatalf("the token again: %v", err)
			}
		})
	}
}

// A gateway that refuses an actor token only because its clock differs from the database's says so in its log, at most
// once a minute and without anything from the token. A used or expired token is no reason for it.
func TestClockDifferenceIsLogged(t *testing.T) {
	e := setup(t)
	start := time.Now().UTC().Truncate(time.Second)
	e.clock.Set(start.Add(-3 * time.Minute))
	e.restart()
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	var out bytes.Buffer
	svc, err := tokens.New(tokens.Config{Issuer: issuer, DisableDPoPNonces: true}, tokens.Deps{Store: e.st, Keys: e.keys,
		Clock: e.clock, Audit: e.audit, StepUp: e.stepUp, Log: slog.New(slog.NewTextHandler(&out, nil))})
	if err != nil {
		t.Fatal(err)
	}
	actor := func() string {
		return ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 50*time.Second)
	}
	exchange := func(actor string) error {
		req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange,
			SubjectToken: dev.AccessToken, SubjectTokenType: tokens.TokenTypeAccess, ActorToken: actor, ActorTokenType: tokens.TokenTypeJWT,
			Resource: issuer + "/v1"})
		req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken, IAT: e.clock.Now()})
		_, err := svc.Token(e.ctx, e.wsp, req)
		return err
	}
	refused := func(actor string) {
		t.Helper()
		if err := exchange(actor); oauthCode(err) != "invalid_request" || oauthDesc(err) != "actor_token" {
			t.Fatalf("the exchange: %v", err)
		}
	}
	e.clock.Set(start)
	used := actor()
	if err := exchange(used); err != nil {
		t.Fatal(err)
	}
	refused(used)
	if out.Len() != 0 {
		t.Fatalf("a used token is logged as a clock difference: %s", out.String())
	}
	e.clock.Set(start.Add(-2 * time.Minute))
	first := actor()
	refused(first)
	refused(actor())
	log := out.String()
	if strings.Count(log, "\n") != 1 || !strings.Contains(log, "clock is behind the database's") || !strings.Contains(log, "behind=2m") {
		t.Fatalf("log %q, want one line with the difference", log)
	}
	for _, part := range append(strings.Split(first, "."), string(a.ID), ak.JKT()) {
		if strings.Contains(log, part) {
			t.Fatalf("the log names something of the token: %q", log)
		}
	}
}

// A proof sent without a valid credential doesn't spend its jti, so throwaway proofs can't fill the replay cache; with
// the credential, the same proof is accepted once.
func TestProofSpentOnlyWithCredential(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	req := e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: "kelso_rt_x_" + tokens.NewSecret()})
	if _, err := e.svc.Token(e.ctx, e.wsp, req); oauthCode(err) != "invalid_grant" {
		t.Fatalf("bad refresh token: %v", err)
	}
	req.RefreshToken = dev.RefreshToken
	r, err := e.svc.Token(e.ctx, e.wsp, req)
	if err != nil {
		t.Fatalf("the proof was burnt by a request without a credential: %v", err)
	}
	e.keep(r)
	// Replaying the proof with the new refresh token is refused (and doesn't count as reuse of that token).
	req.RefreshToken = r.RefreshToken
	if _, err := e.svc.Token(e.ctx, e.wsp, req); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("replayed proof: %v", err)
	}
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: r.RefreshToken})); err != nil {
		t.Fatalf("a refused replay rolled back: the token still works: %v", err)
	}
	// At the resource: a proof with a forged token is not spent either.
	url := issuer + "/v1/catalog"
	p := e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: r.AccessToken})
	if _, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: r.AccessToken + "x", Scheme: "DPoP", DPoP: p, Method: "GET", URL: url, Resource: "/v1"}); err == nil {
		t.Fatal("forged token")
	}
	if _, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: r.AccessToken, Scheme: "DPoP", DPoP: p, Method: "GET", URL: url, Resource: "/v1"}); err != nil {
		t.Fatalf("proof burnt by a forged token: %v", err)
	}
}

// RFC 8707 §2.2: a refresh keeps the family's audience.
func TestRefreshKeepsResource(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	refresh := func(resource string) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
			RefreshToken: dev.RefreshToken, Resource: resource}))
	}
	if _, err := refresh(issuer + "/mcp"); oauthCode(err) != "invalid_target" {
		t.Fatalf("switching audience: %v", err)
	}
	r, err := refresh(issuer + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	e.keep(r)
	if _, err := e.verify(r.AccessToken, dk, "/mcp"); code(err) != problem.Unauthenticated {
		t.Fatalf("v1 family at mcp: %v", err)
	}
}

// At execution the family's current scopes must still cover the action.
func TestCheckLineageScopes(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read ops:write")
	a, ak := e.agent(dp, "a")
	cp := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{}).AccessToken, ak)
	write := core.Descriptor{Connection: core.ConnectionRef{ID: "con_x", Label: "work"}, Op: &core.OpRef{ID: "github.issue.create", Version: 1, Kind: "write"}}
	read := write
	read.Op = &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, write); err != nil {
		t.Fatal(err)
	}
	narrow := write
	narrow.Principal.Scopes = []string{core.ScopeOpsWrite, core.ScopeAuditRead} // a token refreshed for writing alone
	if p, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, narrow); err != nil || !slices.Equal(p.Scopes, []string{core.ScopeOpsWrite}) {
		t.Fatalf("the caller has %v: %v", p.Scopes, err)
	}
	narrow.Op = read.Op // what the family may do doesn't help a token that may not
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, narrow); code(err) != problem.InsufficientScope {
		t.Fatalf("a read with a token for writing alone: %v", err)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{}, []string{"ops:read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, write); code(err) != problem.InsufficientScope {
		t.Fatalf("write after losing ops:write: %v", err)
	}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, read); err != nil {
		t.Fatalf("read: %v", err)
	}
	unknown := write
	unknown.Op = &core.OpRef{ID: "github.issue.create", Version: 1}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, unknown); code(err) != problem.InsufficientScope {
		t.Fatalf("an op of unknown kind counts as a write: %v", err)
	}
	raw := core.Descriptor{Connection: write.Connection, HTTP: &core.HTTPRef{}}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, raw); code(err) != problem.InsufficientScope {
		t.Fatalf("raw door without http:raw: %v", err)
	}
}

// A raw request held for a login without ops:write runs only when it is a read, and the refusal names the right.
func TestCheckLineageRawWrites(t *testing.T) {
	e := setup(t)
	_, _, dp := e.device("ops:read http:raw graphql:raw")
	_, _, wp := e.device("ops:read ops:write http:raw graphql:raw")
	for _, tier := range []core.Tier{core.TierHTTP, core.TierGraphQL} {
		d := core.Descriptor{Tier: tier, Connection: core.ConnectionRef{ID: "con_x", Label: "work"}, Op: &core.OpRef{Kind: "read"}}
		if _, err := e.svc.CheckLineage(e.ctx, e.wsp, dp.Family, d); err != nil {
			t.Errorf("%s, a read: %v", tier, err)
		}
		for _, op := range []*core.OpRef{{Kind: "write"}, {}, nil} {
			d.Op = op
			_, err := e.svc.CheckLineage(e.ctx, e.wsp, dp.Family, d)
			if code(err) != problem.InsufficientScope || !strings.Contains(err.Error(), "ops:write") {
				t.Errorf("%s, %+v without ops:write: %v", tier, op, err)
			}
			if _, err := e.svc.CheckLineage(e.ctx, e.wsp, wp.Family, d); err != nil {
				t.Errorf("%s, %+v with ops:write: %v", tier, op, err)
			}
		}
	}
}

// Families without a DPoP key idle out after a day, not thirty.
func TestBearerFamiliesIdleSooner(t *testing.T) {
	e := setup(t, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "legacy-mcp", Grants: []string{tokens.GrantDeviceCode, tokens.GrantRefreshToken}, AllowBearer: true})
	})
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "legacy-mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "legacy-mcp", DeviceCode: g.DeviceCode}))
	if err != nil {
		t.Fatal(err)
	}
	e.pass(25 * time.Hour)
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "legacy-mcp", RefreshToken: r.RefreshToken})); oauthCode(err) != "invalid_grant" {
		t.Fatalf("bearer refresh after a day: %v", err)
	}
	k := tokenstest.NewEd25519()
	dev := e.login(e.owner, k, "ops:read")
	e.pass(25 * time.Hour)
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: dev.RefreshToken})); err != nil {
		t.Fatalf("DPoP refresh after a day: %v", err)
	}
}

// 05 rule 1: a token family holds at most what its root user's roles allow, at issue and on every use. An auditor
// can't get admin scopes through the consent page, a member's device doesn't get audit:read, and a role taken away
// narrows the tokens already issued.
func TestScopesWithinRoles(t *testing.T) {
	e := setup(t)
	auditor := e.addUser("aud", store.RoleAuditor)
	k := tokenstest.NewEd25519()
	e.signedIn(auditor, k)
	_, c := tokenstest.PKCE()
	req := core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli", RedirectURI: loopback, CodeChallenge: c,
		CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: core.LevelTop,
		Scope: "audit:read admin:policy admin:brokers approvals:decide", DPoPJKT: k.JKT()}
	p := e.web(auditor)
	if got, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || strings.Join(got.Scopes, " ") != "audit:read" {
		t.Fatalf("an auditor's top request: %+v %v", got, err)
	}
	only := req
	only.Scope = "admin:policy"
	if got, err := e.svc.DescribeAuthorization(e.ctx, p, only); err != nil || got.Error != "invalid_scope" {
		t.Fatalf("an auditor asking only for admin:policy: %+v %v", got, err)
	}
	r, err := e.svc.DecideAuthorization(e.ctx, p, only, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
	if err != nil || !strings.Contains(r.RedirectURI, "error=invalid_scope") {
		t.Fatalf("allowing it anyway: %+v %v", r, err)
	}
	member := e.addUser("mem")
	mk := tokenstest.NewEd25519()
	dev := e.login(member, mk, "ops:read approvals:wait audit:read")
	if dev.Scope != "approvals:wait ops:read" {
		t.Fatalf("a member's device: %q", dev.Scope)
	}
	// The confirm page shows the member what the device will hold, not what it asked for.
	g := e.startDevice(tokenstest.NewEd25519(), "ops:read audit:read")
	if v, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(member), g.UserCode); err != nil || strings.Join(v.Scopes, " ") != "ops:read" {
		t.Fatalf("the confirm page of a member: %+v %v", v, err)
	}
	// An auditor-member's device holds audit:read until the roles are taken away.
	both := e.addUser("both", store.RoleMember, store.RoleAuditor)
	ok := tokenstest.NewEd25519()
	odev := e.login(both, ok, "ops:read audit:read")
	if pr := e.mustVerify(odev.AccessToken, ok); !slices.Contains(pr.Scopes, core.ScopeAuditRead) {
		t.Fatalf("the device %v", pr.Scopes)
	}
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.DeleteUserRoleBindings(e.ctx, string(e.wsp), string(both))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if pr := e.mustVerify(odev.AccessToken, ok); len(pr.Scopes) != 0 || len(pr.Roles) != 0 {
		t.Fatalf("after the roles were taken away: %v %v", pr.Scopes, pr.Roles)
	}
	// A refresh mints only what the roles still allow: the token itself carries no scope the user lost.
	ref, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(ok, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: odev.RefreshToken}))
	if err != nil || ref.Scope != "" {
		t.Fatalf("a refresh after the roles were taken away: %q %v", ref.Scope, err)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, core.FamilyID(e.mustVerify(ref.AccessToken, ok).Family), tokens.ConstraintRequest{}, []string{"ops:read"}); code(err) != problem.InsufficientScope {
		t.Fatalf("narrowing to a scope the roles no longer allow: %v", err)
	}
}

// The top level is only for kelso's own device-bound CLI; another code-flow client gets standard at most.
func TestTopLevelOnlyForDeviceBoundClients(t *testing.T) {
	e := setup(t, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "web-tool", Name: "A web tool",
			RedirectURIs: []string{"https://tool.example/cb"}, Grants: []string{tokens.GrantAuthorizationCode}})
	})
	k := tokenstest.NewEd25519()
	e.signedIn(e.owner, k)
	_, c := tokenstest.PKCE()
	req := core.AuthorizeRequest{ResponseType: "code", ClientID: "web-tool", RedirectURI: "https://tool.example/cb",
		CodeChallenge: c, CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: core.LevelTop,
		Scope: "ops:read admin:policy", DPoPJKT: k.JKT()}
	got, err := e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), req)
	if err != nil || got.Error != "invalid_request" || got.Level != "" {
		t.Fatalf("a top request of another client: %+v %v", got, err)
	}
	std := req
	std.Level, std.Scope = core.LevelStandard, "ops:read"
	if got, err := e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), std); err != nil || got.Error != "" {
		t.Fatalf("a standard request of another client: %+v %v", got, err)
	}
}

// A code bound to a device key is redeemed only while that device is still signed in.
func TestCodeOfASignedOutDevice(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	dev := e.login(e.owner, k, "ops:read events:read")
	e.devices = map[string]bool{string(e.owner) + k.JKT(): true}
	v, c := tokenstest.PKCE()
	p := e.web(e.owner)
	r, err := e.authorize(&p, core.LevelTop, c, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, core.FamilyID(e.mustVerify(dev.AccessToken, k).Family), "signed out"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.redeem(k, codeOf(t, r), v); oauthCode(err) != "invalid_grant" {
		t.Fatalf("the code of a signed-out device: %v", err)
	}
}

// The step-up binder's TopClients come from the same list: the device-bound clients, and only those.
func TestTopLevelClientsAreTheDeviceBoundOnes(t *testing.T) {
	cs := append(tokens.DefaultClients(), tokens.Client{ID: "web-tool", Grants: []string{tokens.GrantAuthorizationCode}})
	if got := tokens.TopLevelClients(cs); !slices.Equal(got, []string{authn.CLIClientID}) {
		t.Fatalf("top-level clients: %v", got)
	}
}

// That a work session ended is the holder's business: a bearer client, which proves nothing, gets the bare refusal, and one
// with a key gets the cause.
func TestEndedSessionIsNamedOnlyToAProvenClient(t *testing.T) {
	e := setup(t, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "legacy-mcp", Grants: []string{tokens.GrantDeviceCode, tokens.GrantRefreshToken}, AllowBearer: true})
	})
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "legacy-mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	bearer, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "legacy-mcp", DeviceCode: g.DeviceCode}))
	if err != nil {
		t.Fatal(err)
	}
	k := tokenstest.NewEd25519()
	proven := e.login(e.owner, k, "ops:read")
	for name, tc := range map[string]struct {
		tok    core.TokenResult
		key    *tokenstest.Key
		client string
		cause  problem.Code
	}{"bearer": {bearer, nil, "legacy-mcp", ""}, "with a key": {proven, k, "kelso-cli", problem.SessionEnded}} {
		ws, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{})
		if err != nil {
			t.Fatal(err)
		}
		rt, _, err := tokens.ParseSecret(tokens.KindRefresh, tc.tok.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		var row store.RefreshToken
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
			row, err = q.GetRefreshToken(e.ctx, string(e.wsp), rt)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		storetest.SetFamilySession(t, e.db, row.FamilyID, string(ws.ID))
		if err := e.svc.CloseSession(e.ctx, e.web(e.owner), ws.ID); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = e.svc.Token(e.ctx, e.wsp, e.tokenReq(tc.key, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: tc.client, RefreshToken: tc.tok.RefreshToken}))
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != tc.cause || (oe.CanPass != nil) != (tc.cause != "") {
			t.Errorf("%s: %+v", name, err)
		}
	}
}
