package tokens_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Exchanging a disabled user's token says user_disabled to the holder of its key, and the agent's token works again
// with the user's.
func TestExchangeForADisabledUser(t *testing.T) {
	e := setup(t)
	u, dk := e.addUser("ann", "member"), tokenstest.NewES256()
	dev := e.login(u, dk, "ops:read agents:mint")
	a, ak := e.agent(e.mustVerify(dev.AccessToken, dk), "a")
	status := func(s string) {
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			_, err := q.TeamSetUserStatus(e.ctx, s, e.clock.Now(), string(e.wsp), string(u))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	status("disabled")
	_, err := e.exchange(dev.AccessToken, a, ak, exch{})
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "unauthorized_client" || oe.Problem != problem.UserDisabled {
		t.Fatalf("exchange: %+v", err)
	}
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{proofKey: tokenstest.NewES256()}); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("exchange without the token's key: %v", err)
	}
	// A captured request sent again is a replay before it is anything else, on both ways to exchange.
	req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", ClientID: "kelso-cli"})
	req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
	withActor := req
	withActor.Resource, withActor.ClientID, withActor.ActorTokenType = issuer+"/v1", "", tokens.TokenTypeJWT
	withActor.ActorToken = ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second)
	withActor.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
	for name, r := range map[string]core.TokenRequest{"resource": req, "actor": withActor} {
		if _, err := e.svc.Token(e.ctx, e.wsp, r); !errors.As(err, &oe) || oe.Problem != problem.UserDisabled {
			t.Fatalf("%s exchange: %+v", name, err)
		}
		if _, err := e.svc.Token(e.ctx, e.wsp, r); oauthCode(err) != "invalid_dpop_proof" {
			t.Fatalf("%s exchange, replayed: %v", name, err)
		}
	}
	status("active")
	e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{}).AccessToken, ak)
}

// can_pass is true only when enabling the user is enough: an ended work session or an address outside ip_allow would
// still be refused, so it is what the caller hears of.
func TestOtherFaultsComeBeforeDisabled(t *testing.T) {
	e := setup(t)
	u, dk := e.addUser("ann", "member"), tokenstest.NewES256()
	dev := e.login(u, dk, "ops:read agents:mint")
	p := e.mustVerify(dev.AccessToken, dk)
	inSession := e.withSession(dev, dk)
	a, ak := e.agent(p, "a")
	bound := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"ip_allow":["10.0.0.0/8"]}`})
	session := e.mustVerify(inSession.AccessToken, dk).Session
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		now := e.clock.Now()
		if _, err := q.CloseWorkSession(e.ctx, &now, string(e.wsp), string(session)); err != nil {
			return err
		}
		_, err := q.TeamSetUserStatus(e.ctx, "disabled", now, string(e.wsp), string(u))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, dk, "/v1"); code(err) != problem.UserDisabled {
		t.Fatalf("only disabled: %v", err)
	}
	if _, err := e.verify(inSession.AccessToken, dk, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("ended work session: %v", err)
	}
	url := issuer + "/v1/catalog"
	for addr, want := range map[string]problem.Code{"10.1.2.3": problem.UserDisabled, "192.168.1.1": problem.PolicyDenied} {
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: bound.AccessToken, Scheme: "DPoP", Method: "GET", URL: url,
			Resource: "/v1", ClientAddr: netip.MustParseAddr(addr),
			DPoP: e.proof(ak, "GET", url, tokenstest.ProofOpts{AccessToken: bound.AccessToken})})
		if code(err) != want {
			t.Errorf("from %s: %v, want %s", addr, err, want)
		}
	}
}

// A bearer token shows only that someone holds it: whatever its holder asks for, a disabled user answers as a revoked
// family does, so no second fault in the request tells the two apart.
func TestDisabledUserIsNotToldToABearer(t *testing.T) {
	type probe struct{ name, got string }
	probes := func(disable bool) []probe {
		e := setup(t, func(c *tokens.Config) {
			c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "legacy-mcp",
				Grants: []string{tokens.GrantDeviceCode, tokens.GrantRefreshToken}, AllowBearer: true})
		})
		login := func() (core.TokenResult, core.Principal) {
			g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "legacy-mcp", Scope: "ops:read"})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.approve(e.owner, g.UserCode); err != nil {
				t.Fatal(err)
			}
			r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantDeviceCode,
				ClientID: "legacy-mcp", DeviceCode: g.DeviceCode}))
			if err != nil {
				t.Fatal(err)
			}
			return r, e.mustVerify(r.AccessToken, nil)
		}
		r, p := login()
		bound, bp := login()
		_, _, dp := e.device("ops:read")
		a, ak := e.agent(dp, "a")
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			n, err := q.NarrowTokenFamily(e.ctx, []byte(`{"ip_allow":["10.0.0.0/8"]}`), []string{"ops:read"}, string(e.wsp), string(bp.Family))
			if err != nil || n != 1 {
				t.Fatalf("narrow: %d %v", n, err)
			}
			if disable {
				_, err = q.TeamSetUserStatus(e.ctx, "disabled", e.clock.Now(), string(e.wsp), string(e.owner))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !disable {
			for _, f := range []core.FamilyID{p.Family, bp.Family} {
				if err := e.svc.RevokeFamily(e.ctx, e.wsp, f, "test"); err != nil {
					t.Fatal(err)
				}
			}
		}
		request := func(tok string) string {
			_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: tok, Scheme: "Bearer", Method: "GET", URL: issuer + "/v1/catalog",
				Resource: "/v1", ClientAddr: netip.MustParseAddr("192.168.1.1")})
			return string(code(err))
		}
		refresh := func(client, scope string) string {
			_, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
				ClientID: client, RefreshToken: r.RefreshToken, Scope: scope}))
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Problem != "" || oe.CanPass != nil {
				t.Fatalf("refresh as %q: %+v", client, err)
			}
			return oe.Code
		}
		_, exchanged := e.exchange(r.AccessToken, a, ak, exch{scope: "ops:write"})
		return []probe{
			{"request", request(r.AccessToken)}, {"request from outside ip_allow", request(bound.AccessToken)},
			{"refresh", refresh("legacy-mcp", "")}, {"refresh with a wider scope", refresh("legacy-mcp", "ops:write")},
			{"refresh as another client", refresh("kelso-cli", "")}, {"exchange", oauthCode(exchanged)},
		}
	}
	disabled, revoked := probes(true), probes(false)
	for i, want := range revoked {
		if want.got != "invalid_grant" && want.got != string(problem.Unauthenticated) {
			t.Errorf("%s, revoked: %s", want.name, want.got)
		}
		if disabled[i] != want {
			t.Errorf("%s: %s for a disabled user, %s for a revoked family", want.name, disabled[i].got, want.got)
		}
	}
}
