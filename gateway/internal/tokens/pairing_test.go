package tokens_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) pairStart(k *tokenstest.Key, connection string) core.DeviceAuthorizationGrant {
	e.t.Helper()
	u := issuer + "/oauth2/device_authorization"
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{
		ClientID: "kelso-cli", Scope: cliScope, Method: "POST", URL: u,
		DPoP:    e.proof(k, "POST", u, tokenstest.ProofOpts{}),
		Pairing: &core.AgentPairingRequest{Name: "worker", Machine: `my "laptop"`, Connection: connection},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.issued = append(e.issued, g.DeviceCode)
	return g
}

// An agent pairs directly from its own machine, without creating or borrowing a person's device login.
// Its default follows new personal accounts but never includes workspace accounts or another person's account.
func TestAgentPairsWithoutAPersonalCLILogin(t *testing.T) {
	e := setup(t)
	own := e.connection("mine", e.owner)
	shared := e.connection("workspace")
	other := e.connection("other", e.addUser("bob"))
	k := tokenstest.NewEd25519()
	g := e.pairStart(k, own)
	view, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode)
	if err != nil || view.Pairing == nil || view.Pairing.JKT != k.JKT() || view.Pairing.Name != "worker" {
		t.Fatalf("pairing metadata absent or changed: %v", err)
	}
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Verdict: "approve", Pairing: &core.AgentPairingChoice{Reach: "personal"}}); code(err) != problem.StepUpRequired {
		t.Fatalf("without confirmation: %v", err)
	}
	e.stepUp.Shown = func([32]byte) []string {
		lines, err := e.svc.AgentPairingStepUpDetails(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Pairing: &core.AgentPairingChoice{Reach: "personal"}})
		if err != nil {
			t.Fatal(err)
		}
		return lines
	}
	_, err = e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Verdict: "approve", Pairing: &core.AgentPairingChoice{Reach: "personal"}, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.poll(k, g.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	p := e.mustVerify(result.AccessToken, k)
	if p.ClientID != "kelso-cli" || p.Kind != ids.KindAgent || p.Root() != core.PrincipalID(e.owner) || len(p.Chain.IDs) != 2 || p.HasScope(core.ScopeApprovalsDecide) {
		t.Fatal("pairing did not make a standard agent rooted directly at its person")
	}
	later := e.connection("later", e.owner)
	p = e.mustVerify(result.AccessToken, k)
	for _, c := range []string{own, later} {
		if !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(c)) {
			t.Error("a personal account was left out")
		}
	}
	for _, c := range []string{shared, other} {
		if tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(c)) {
			t.Error("pairing reached an account outside its person's own accounts")
		}
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || list[0].Kind != "agent" {
		t.Fatalf("pairing left a personal device login: %v", err)
	}
	e.clock.Advance(6 * time.Second)
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "expired_token" {
		t.Fatalf("pairing collected twice: %v", err)
	}
	e.noLeaks()
}

func (e *env) pairApprove(g core.DeviceAuthorizationGrant, choice core.AgentPairingChoice) {
	e.t.Helper()
	d := core.DeviceDecision{Verdict: "approve", Pairing: &choice, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"}}
	e.stepUp.Shown = func([32]byte) []string {
		lines, err := e.svc.AgentPairingStepUpDetails(e.ctx, e.web(e.owner), g.UserCode, d)
		if err != nil {
			e.t.Fatal(err)
		}
		return lines
	}
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, d); err != nil {
		e.t.Fatal(err)
	}
}

// A wider reach needs an explicit choice; one-account access never grows when another account is added.
func TestAgentPairingReachSurvivesMCPAndRefresh(t *testing.T) {
	for _, reach := range []string{"personal", "connection", "all"} {
		t.Run(reach, func(t *testing.T) {
			e := setup(t)
			own := e.connection("mine", e.owner)
			shared := e.connection("workspace")
			other := e.connection("other", e.addUser("bob"))
			k := tokenstest.NewEd25519()
			g := e.pairStart(k, own)
			no := false
			e.pairApprove(g, core.AgentPairingChoice{Reach: reach, UntilEnded: &no})
			if _, err := e.poll(tokenstest.NewEd25519(), g.DeviceCode); oauthCode(err) != "invalid_dpop_proof" {
				t.Fatalf("another machine collected the login: %v", err)
			}
			r, err := e.poll(k, g.DeviceCode)
			if err != nil {
				t.Fatal(err)
			}
			if reach == "personal" {
				req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: r.AccessToken, SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", ClientID: "kelso-cli", KelsoSession: "new"})
				req.DPoP = e.proof(k, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: r.AccessToken})
				if _, err := e.svc.Token(e.ctx, e.wsp, req); code(err) != problem.SessionInheritRequired {
					t.Fatalf("pairing resource exchange started a clean session: %v", err)
				}
			}
			mcp, err := e.resourceExchange(r.AccessToken, k, r.AccessToken, issuer+"/mcp", "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.resourceExchange(mcp.AccessToken, k, mcp.AccessToken, issuer+"/v1", ""); oauthCode(err) != "invalid_grant" {
				t.Fatalf("MCP child moved back to the API: %v", err)
			}
			later := e.connection("later", e.owner)
			root := e.mustVerify(r.AccessToken, k)
			for _, item := range []struct{ token, resource string }{{r.AccessToken, "/v1"}, {mcp.AccessToken, "/mcp"}} {
				p, err := e.verify(item.token, k, item.resource)
				if err != nil {
					t.Fatal(err)
				}
				if p.CountsFor != root.Family {
					t.Fatal("resource use did not belong to the paired agent's own login")
				}
				for _, c := range []string{own, later, shared, other} {
					want := c == own || reach == "all" || reach == "personal" && c == later
					if tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(c)) != want {
						t.Errorf("%s: reach %s changed for account %s", item.resource, reach, c)
					}
				}
			}
			refreshed, err := e.refreshAt(k, r.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			p := e.mustVerify(refreshed.AccessToken, k)
			if tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(later)) != (reach != "connection") {
				t.Fatal("refresh changed the reach")
			}
			e.noLeaks()
		})
	}
}

// Cancelling or expiring a pairing leaves neither a device nor an agent; a token holder cannot approve it.
func TestAgentPairingDenialExpiryAndWebSession(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprint(expired), func(t *testing.T) {
			e := setup(t)
			k := tokenstest.NewEd25519()
			g := e.pairStart(k, "")
			tokenHolder := e.web(e.owner)
			tokenHolder.WebSession = ""
			tokenHolder.Family = "fam_test"
			if _, err := e.svc.DecideDeviceAuthorization(e.ctx, tokenHolder, g.UserCode, core.DeviceDecision{Verdict: "deny"}); code(err) != problem.InsufficientScope {
				t.Fatalf("token holder decided: %v", err)
			}
			if expired {
				e.clock.Advance(11 * time.Minute)
			} else {
				if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Verdict: "deny"}); err != nil {
					t.Fatal(err)
				}
			}
			want := "access_denied"
			if expired {
				want = "expired_token"
			}
			if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != want {
				t.Fatalf("closed pairing: %v", err)
			}
			list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
			if err != nil || len(list) != 0 {
				t.Fatal("closed pairing left a login")
			}
			e.noLeaks()
		})
	}
}

// A stored confirmation for one reach must not approve another reach, and bad choices leave the request pending.
func TestAgentPairingRejectsChangedReviewAndInvalidChoices(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.pairStart(k, "")
	old := core.DeviceDecision{Pairing: &core.AgentPairingChoice{Reach: "personal"}}
	lines, err := e.svc.AgentPairingStepUpDetails(e.ctx, e.web(e.owner), g.UserCode, old)
	if err != nil {
		t.Fatal(err)
	}
	e.stepUp.Shown = func([32]byte) []string { return lines }
	for _, reach := range []string{"all", "connection", "invalid"} {
		_, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Verdict: "approve", Pairing: &core.AgentPairingChoice{Reach: reach}, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"}})
		if err == nil {
			t.Fatalf("unreviewed choice %s succeeded", reach)
		}
	}
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "authorization_pending" {
		t.Fatalf("refusal consumed pairing: %v", err)
	}
	e.clock.Advance(6 * time.Second)
	e.pairApprove(g, core.AgentPairingChoice{Reach: "personal"})
	r, err := e.poll(k, g.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	agent := core.AgentID(e.mustVerify(r.AccessToken, k).ID)
	now, err := e.svc.AgentLimits(e.ctx, e.web(e.owner), agent)
	if err != nil || !now.PersonalOnly || now.Connections != nil {
		t.Fatal("personal reach was lost in limits")
	}
	want := core.LimitsOfAgent{ReadOnly: true, PersonalOnly: true}
	if _, err := e.svc.SetAgentLimits(e.ctx, e.web(e.owner), agent, now.Version, want, false); err != nil {
		t.Fatal(err)
	}
	later := e.connection("later", e.owner)
	p := e.mustVerify(r.AccessToken, k)
	if p.HasScope(core.ScopeOpsWrite) || !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(later)) {
		t.Fatal("read-only edit lost the personal selector")
	}
	e.noLeaks()
}

// Invalid metadata or an unbound start must not leave a request that can later be approved as a personal device.
func TestAgentPairingRequiresItsOwnKeyAndValidMetadata(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	u := issuer + "/oauth2/device_authorization"
	for _, tc := range []struct {
		name, machine, connection string
		key                       bool
	}{{"worker", "machine", "", false}, {"bad name", "machine", "", true}, {"worker", "", "", true}, {"worker", "machine", "not-an-id", true}} {
		req := core.DeviceAuthorizationRequest{ClientID: "kelso-cli", Scope: cliScope, Method: "POST", URL: u, Pairing: &core.AgentPairingRequest{Name: tc.name, Machine: tc.machine, Connection: tc.connection}}
		if tc.key {
			req.DPoP = e.proof(k, "POST", u, tokenstest.ProofOpts{})
		}
		if _, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, req); err == nil {
			t.Fatal("invalid pairing accepted")
		}
	}
}

// The personal default remains useful before any account exists; it must not become unrestricted or expire as empty.
func TestAgentPairingBeforeConnectingAnAccount(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.pairStart(k, "")
	e.pairApprove(g, core.AgentPairingChoice{Reach: "personal"})
	r, err := e.poll(k, g.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	p := e.mustVerify(r.AccessToken, k)
	shared := e.connection("workspace")
	if tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(shared)) {
		t.Fatal("empty personal reach became unrestricted")
	}
	later := e.connection("mine", e.owner)
	p = e.mustVerify(r.AccessToken, k)
	if !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(later)) {
		t.Fatal("first personal account was not reached")
	}
	e.noLeaks()
}

// Several logins must neither label a union as every accessible account nor hide an explicitly added shared account.
func TestAgentPairingMixedLoginReachIsShownAccurately(t *testing.T) {
	e := setup(t)
	own := e.connection("mine", e.owner)
	shared := e.connection("workspace")
	k := tokenstest.NewEd25519()
	g := e.pairStart(k, own)
	e.pairApprove(g, core.AgentPairingChoice{Reach: "personal"})
	r, err := e.poll(k, g.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	agent := core.AgentID(e.mustVerify(r.AccessToken, k).ID)
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), agent, core.AgentLoginRequest{Connections: []string{shared}}); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || list[0].Reach != core.ReachPersonal || !slices.Contains(list[0].Connections, shared) {
		t.Fatal("the mixed reach hid its named shared account")
	}
	now, err := e.svc.AgentLimits(e.ctx, e.web(e.owner), agent)
	if err != nil || now.PersonalOnly || !now.Differ || !slices.Equal(slices.Sorted(slices.Values(now.Connections)), slices.Sorted(slices.Values([]string{own, shared}))) {
		t.Fatal("mixed limits reported unrestricted accounts")
	}
	later := e.connection("later", e.owner)
	after, err := e.svc.AgentLimits(e.ctx, e.web(e.owner), agent)
	if err != nil || !slices.Contains(after.Connections, later) || after.Version == now.Version {
		t.Fatal("mixed limits did not notice another personal account")
	}
	e.noLeaks()
}

// An ordinary API-only agent login does not gain a resource that its person left out.
func TestAgentPairingExchangeDoesNotWidenOtherAgentLogins(t *testing.T) {
	e := setup(t)
	a, k := e.agent(e.web(e.owner), "api-only")
	login, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{Resources: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	r := e.mustRefreshAt(k, login.RefreshTokens["/v1"])
	if _, err := e.resourceExchange(r.AccessToken, k, r.AccessToken, issuer+"/mcp", ""); oauthCode(err) != "invalid_grant" {
		t.Fatalf("API-only login gained MCP: %v", err)
	}
	e.noLeaks()
}
