package httpapi_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Something on the way may send a signed request twice. The copy is refused for its used proof, and a "no" there would
// deny the write that the first one did.
func TestSecondCopyOfASignedCallDoesNotDenyTheFirst(t *testing.T) {
	const issuer, app, back = "https://gw.test", "test-app", "http://127.0.0.1:53682/callback"
	ctx := t.Context()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	var svc *tokens.Service
	var wsp ids.WorkspaceID
	var owner ids.UserID
	w := newWorld(t, func(c *httpapi.Config) {
		clock := c.Clock.(*fakes.Clock)
		km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
		res, err := st.Bootstrap(context.Background(), store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice", Provision: km.Provision})
		if err != nil {
			t.Fatal(err)
		}
		svc, err = tokens.New(tokens.Config{Issuer: issuer, DisableDPoPNonces: true, Clients: []tokens.Client{{ID: app, Name: "An app",
			RedirectURIs: []string{back}, Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken}}}},
			tokens.Deps{Store: st, Keys: km, Clock: clock, Audit: &fakes.AuditLog{}, StepUp: &fakes.Authenticator{}})
		if err != nil {
			t.Fatal(err)
		}
		wsp, owner = res.WorkspaceID, res.OwnerID
		c.Workspace, c.Tokens = wsp, svc
	})
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}}
	}
	w.router.Func = okComment

	key := tokenstest.NewES256()
	verifier, challenge := tokenstest.PKCE()
	web := core.Principal{Workspace: wsp, ID: core.PrincipalID(owner), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(owner)}}, WebSession: "wss_test", AuthTime: w.clock.Now()}
	ar, err := svc.DecideAuthorization(ctx, web, core.AuthorizeRequest{ResponseType: "code", ClientID: app, RedirectURI: back,
		CodeChallenge: challenge, CodeChallengeMethod: "S256", State: "s", Scope: "ops:read ops:write", Resource: issuer + "/v1"},
		core.AuthorizationDecision{Allow: true, PasskeyAt: web.AuthTime})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(ar.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := svc.Token(ctx, wsp, core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: app,
		Code: u.Query().Get("code"), CodeVerifier: verifier, RedirectURI: back, Method: http.MethodPost, URL: issuer + "/oauth2/token",
		DPoP: key.Proof(http.MethodPost, issuer+"/oauth2/token", tokenstest.ProofOpts{IAT: w.clock.Now()})})
	if err != nil {
		t.Fatal(err)
	}

	signed := []string{"Authorization", "DPoP " + tok.AccessToken, "DPoP", key.Proof(http.MethodPost, issuer+commentPath,
		tokenstest.ProofOpts{AccessToken: tok.AccessToken, IAT: w.clock.Now()})}
	if r := w.do(http.MethodPost, commentPath, comment("LGTM"), signed...); r.code != http.StatusOK {
		t.Fatalf("first copy: %d %s", r.code, r.body)
	}
	p := w.do(http.MethodPost, commentPath, comment("LGTM"), signed...).problem()
	if p["code"] != string(problem.InvalidDPoP) || p["detail"] != "replayed" {
		t.Fatalf("second copy: %v", p)
	}
	if said, ok := p["reached_service"]; ok {
		t.Errorf("the second copy says %v of the service", said)
	}
}
