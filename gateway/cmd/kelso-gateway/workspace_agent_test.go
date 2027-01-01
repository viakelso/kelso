package main

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/apitest"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// forWorkspaceAgent is what an operation is to an agent of the workspace.
type forWorkspaceAgent int

const (
	works    forWorkspaceAgent = iota + 1 // it gets that far for what is its own: the answer is the one a person's agent gets
	personal                              // refused: it is about a person, or only a person does it
	nothing                               // it has nothing there: a web session, and what a person's own session makes
	scoped                                // its scopes refuse the operation
)

// workspaceAgentRoutes records what an operation is to an agent of the workspace. An explicit scoped row also guards its scope refusal.
var workspaceAgentRoutes = rowsOf(map[forWorkspaceAgent]string{
	scoped: `listAgentOffers acceptAgentOffer declineAgentOffer setWorkspaceAgentResponsible buildClientApprovalStatement decideApprovalByClient`,
	works: `getMe listTokenFamilies revokeTokenFamily listAgents createAgent deleteAgent createSession getSession closeSession getCatalog
		listConnectors listConnections getConnection callOp callHTTP callGraphQL listMCPTools callMCPTool callOpAny getIdempotencyKey
		requestContentRelease listApprovals getApproval waitApproval cancelApproval getSetupMode explainPolicy fetchFile createStage
		listWatchKinds listWatches createWatch getWatch updateWatch deleteWatch pauseWatch resumeWatch listSubscriptions createSubscription
		getSubscription updateSubscription deleteSubscription listSubscriptionEvents listDeadLetters ackSubscription streamSubscription
		openBrowserSession getBrowserSession getBrowserSessionAddress closeBrowserSession`,
	personal: `getBrowserProfileSignIn beginBrowserProfileSignIn openBrowserProfileViewer endBrowserProfileSignIn listBrowserProfiles getBrowserProfile getBrowserProfileUncertain createBrowserProfile updateBrowserProfile deleteBrowserProfile releaseBrowserProfile
		stepUpOptions createConfirmation listPasskeys addPasskey addPasskeyOptions removePasskey
		listSignedInDevices revokeSignedInDevice stateDeviceWithoutAgent withdrawDeviceWithoutAgent listAccessBundles createAccessBundle
		getAccessBundle updateAccessBundle deleteAccessBundle keepAccess seeEndedAccess keepAccessUntilEnded keepAccessWhileUsed
		removeChosenEnd getNotificationSettings putNotificationSettings deleteNotificationSettings stageNotificationDestination
		testNotification getDeviceAuthorization decideDeviceAuthorization startRemoteSignIn describeAuthorization decideAuthorization
		createAgentLogin getAgentLimits putAgentLimits resetAgentKey offerAgent withdrawAgentOffer confirmChangeSet denyChangeSet narrowChangeSet undoChangeSet openSetupMode extendSetupMode
		prepareConnectionConfirmation openConnectionConfirmationHandOff listMyApps revokeMyApp addMyAppConnection
		removeMyAppConnection addMyAppRule removeMyAppRule checkAppReturn listIdentities unlinkIdentity leaveWorkspace`,
	nothing: `getStepUp getStepUpHandOff denyStepUpHandOff getConnectionConfirmation getConnectionConfirmationHandOff checkApprovalReturn
		endSetupMode getConfirmation completeStepUpHandOff completeConnectionConfirmation confirmWithPasskey signOut`,
})

func rowsOf(m map[forWorkspaceAgent]string) map[string]forWorkspaceAgent {
	out := map[string]forWorkspaceAgent{}
	for k, ops := range m {
		for _, op := range strings.Fields(ops) {
			out[op] = k
		}
	}
	return out
}

// noConnection and noGroup have the form of an id and name nothing: a change refuses a name before it looks at the caller.
var noConnection, noGroup = ids.New(ids.PrefixConnection), ids.New(ids.PrefixBrokerGroup)

// workspaceAgentBodies are for operations that look at the body before they look at the caller.
var workspaceAgentBodies = map[string]string{
	"beginBrowserProfileSignIn": `{}`,
	"createBrowserProfile":      `{"label":"shop"}`,
	"updateBrowserProfile":      `{}`,
	"releaseBrowserProfile":     `{"run":"x","accept_risk":true}`,
	"openBrowserSession":        `{"purpose":"order paper"}`,
	"callHTTP":                  `{"method":"GET","path":"/x"}`,
	"decideAuthorization": `{"client_id":"kelso-cli","redirect_uri":"http://127.0.0.1/cb","response_type":"code","code_challenge":"` +
		strings.Repeat("A", 43) + `","code_challenge_method":"S256","resource":"` + gwOrigin + `/v1","verdict":"allow"}`,
	"signOut":                        `{"everywhere":true}`,
	"completeStepUpHandOff":          `{"challenge_id":"x","credential_id":"AA","authenticator_data":"AA","client_data_json":"AA","signature":"AA"}`,
	"completeConnectionConfirmation": `{"credential":{"id":"AA"}}`,
	"createAccessBundle":             `{"name":"x","entries":[{"connection":"` + noConnection + `"}]}`,
	"updateAccessBundle":             `{"name":"x","entries":[{"connection":"` + noConnection + `"}],"version":1}`,
	"prepareConnectionConfirmation":  `{"broker_group":"` + noGroup + `"}`,
	"confirmWithPasskey":             `{"challenge_id":"x","credential":{"id":"AA"}}`,
}

// Every operation is sent by an agent of the workspace to a real gateway. Its access holds every scope there is, so what refuses it
// is what it is, and not what it was given. An agent of a person sends the same, which shows that the request gets that far.
func TestEveryOperationForAnAgentOfTheWorkspace(t *testing.T) {
	home, _, _ := newSides(t)
	person := core.Principal{Workspace: home.cfg.Workspace, ID: core.PrincipalID(home.ownerID), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(home.ownerID)}}, WebSession: "wss_test"}
	hash, err := authn.StepUpRequestHash(core.StepUpRequest{Workspace: "x", Method: http.MethodPost, Route: "/v1/agents", Params: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	const request = `"request":{"workspace":"x","method":"POST","route":"/v1/agents"}}`
	hashed := map[string]string{
		"stepUpOptions":      `{"request_hash":"` + b64.EncodeToString(hash[:]) + `","summary":"x",` + request,
		"createConfirmation": `{"purpose":"step_up","reference":"` + b64.EncodeToString(hash[:]) + `",` + request,
	}
	// Without a policy in force an upload fails for everybody.
	policies := policy.NewStore(policy.StoreConfig{WithWorkspace: home.st.WithWorkspace, Clock: core.SystemClock{}, Audit: home.audit})
	v, err := policies.Create(t.Context(), home.cfg.Workspace, person.ID, "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policies.Activate(t.Context(), home.cfg.Workspace, v.Version, person.ID, "", true); err != nil {
		t.Fatal(err)
	}
	all := slices.Clone(tokens.WorkspaceAgentScopes) // the raw scopes are in no operation's list: the handlers ask for them
	for _, op := range apitest.Operations(t) {
		all = append(all, op.Scopes...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	type client struct {
		pk  proofKey
		tok string
	}
	agent := func(name string, ofWorkspace bool) client {
		t.Helper()
		pk := newProofKey(t)
		a, err := home.tokens.CreateAgent(t.Context(), person, name, pk.jkt())
		if err != nil {
			t.Fatal(err)
		}
		l, err := home.tokens.CreateAgentLogin(t.Context(), person, a.ID, core.AgentLoginRequest{UntilEnded: true})
		if err != nil {
			t.Fatal(err)
		}
		storetest.SetScopes(t, home.db, string(a.ID), all)
		if ofWorkspace {
			storetest.ToWorkspace(t, home.db, string(a.ID), true)
		}
		nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		r, err := home.tokens.Token(t.Context(), home.cfg.Workspace, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
			RefreshToken: l.RefreshTokens["/v1"], Method: "POST", URL: gwOrigin + "/oauth2/token", DPoP: pk.proof(t, "POST", gwOrigin+"/oauth2/token", nonce)})
		if err != nil {
			t.Fatal(err)
		}
		return client{pk, r.AccessToken}
	}
	send := func(op apitest.Op, c client, body ...string) answer {
		t.Helper()
		nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		op.Route = strings.ReplaceAll(op.Route, "{connection}", noConnection)
		r := op.Request(t, gwOrigin)
		b := workspaceAgentBodies[op.ID] + hashed[op.ID]
		if len(body) > 0 {
			b = body[0]
		}
		if b != "" {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(b)), int64(len(b))
		}
		if op.ID == "putAgentLimits" {
			r.Header.Set("If-Match", `"x"`) // without it the request is refused before anybody asks whose it is
		}
		r.Header.Set("Authorization", "DPoP "+c.tok)
		r.Header.Set("DPoP", c.pk.proof(t, r.Method, gwOrigin+r.URL.EscapedPath(), nonce, c.tok))
		return home.serve(r)
	}
	persons, theirs := agent("persons", false), agent("of-the-workspace", true)
	left := 0
	for _, op := range apitest.Operations(t) {
		if !op.NeedsCaller() {
			continue
		}
		p, w := send(op, persons), send(op, theirs)
		row, decided := workspaceAgentRoutes[op.ID]
		if decided {
			left++
		}
		if len(op.Scopes) > 0 && !slices.ContainsFunc(op.Scopes, func(s string) bool { return slices.Contains(tokens.WorkspaceAgentScopes, s) }) {
			if decided && row != scoped {
				t.Errorf("%s has a row and needs none: its scopes refuse", op.ID)
			}
			if w.code != http.StatusForbidden || w.problem() != "insufficient_scope" {
				t.Errorf("%s: %d %s, want insufficient_scope", op.ID, w.code, w.body)
			}
			continue
		}
		switch {
		case row == scoped:
			t.Errorf("%s: its scopes no longer refuse an agent of the workspace", op.ID)
		case !decided:
			t.Errorf("%s: may an agent of the workspace do it?", op.ID)
		case row == works && (w.code != p.code || w.problem() != p.problem() || w.code == http.StatusUnauthorized || w.code == http.StatusForbidden || w.code >= 500):
			t.Errorf("%s: %d %s, for a person's agent %d %s", op.ID, w.code, w.body, p.code, p.body)
		case row == personal && w.code != http.StatusUnauthorized && w.code != http.StatusForbidden:
			t.Errorf("%s: %d %s, want a refusal", op.ID, w.code, w.body)
		case row == nothing && w.code != http.StatusNotFound && (op.ID != "signOut" || w.code != http.StatusBadRequest):
			t.Errorf("%s: %d %s, want not_found", op.ID, w.code, w.body)
		}
	}
	if left != len(workspaceAgentRoutes) {
		t.Errorf("%d rows, %d of them for operations of the API", len(workspaceAgentRoutes), left)
	}
	// Each whole-history operation is admitted through the same call route for an agent of the workspace.
	for _, row := range []struct{ op, input string }{
		{"github.repo.activity.list", `{"owner":"acme","name":"api","since":"2026-01-01T00:00:00Z"}`},
		{"slack.channel.activity.list", `{"channel":"C0ACTIVITY","since":"2026-01-01T00:00:00Z","until":"2026-02-01T00:00:00Z"}`},
	} {
		for _, op := range apitest.Operations(t) {
			if op.ID != "callOp" {
				continue
			}
			op.Route = strings.ReplaceAll(op.Route, "{op}", row.op)
			p, w := send(op, persons, row.input), send(op, theirs, row.input)
			if p.code != http.StatusNotFound || w.code != p.code || w.problem() != p.problem() {
				t.Errorf("%s: %d %s, for a person's agent %d %s", row.op, w.code, w.body, p.code, p.body)
			}
		}
	}
}
