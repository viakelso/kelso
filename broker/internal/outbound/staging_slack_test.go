package outbound_test

import (
	"errors"
	"google.golang.org/protobuf/proto"
	"slices"
	"strconv"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	pooltest "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func slackStagingWorld(t *testing.T, client fakes.Client, shared ...*fakes.Env) *hostWorld {
	t.Helper()
	var opts []option
	if len(shared) != 0 {
		opts = append(opts, func(c *outbound.Config) { c.Dialer, c.RootCAs = dialer(shared[0], nil), shared[0].CA.Pool })
	}
	w := newHostWorldSealing(t, nil, nil, opts...)
	if len(shared) != 0 {
		w.env = shared[0]
	}
	_, err := w.state.LocalEditSettings(w.ctx, func(settings *brokerlocal.BrokerSettings) bool {
		settings.CreationCap.Access = brokerlocal.AccessReadWrite
		return true
	})
	must(t, err)
	_, err = w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}})
	must(t, err)
	client.Scopes = slices.Clone(fakes.SlackClient.Scopes)
	w.env.OAuth.Register(client)
	_, err = w.apps.SetSecret(w.ctx, "slack", client.ID, "", []string{"https://" + fakes.HostOAuth}, []byte(client.Secret))
	must(t, err)
	must(t, w.apps.Allow("slack", client.ID, managingApp, true))
	return w
}

func TestSlackBotAlreadyConnectedDoesNotDiscloseItsOwner(t *testing.T) {
	pooltest.RunSlackSelection(t, func(t *testing.T) pooltest.SlackSelectionTarget {
		w := slackStagingWorld(t, fakes.SlackUserClient)
		next := 0
		return pooltest.SlackSelectionTarget{Connect: func(person bool, owner string) pooltest.StagingDecision {
			next++
			variant, user := "oauth_app", usrA
			if owner == "second" {
				user = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
			}
			if person {
				variant = "oauth_user"
				client := fakes.SlackUserClient
				client.Account = fakes.SlackPeerID
				w.env.OAuth.Register(client)
			}
			a := w.slackAction(t, variant, "cse_slack_owner_"+strconv.Itoa(next), false, user)
			begin := stagedResult(t, w.stagingCall(a), "begun")
			code, st := w.consent(begin.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthCode, a.OauthState = grant.OpStagingStage, begin.Generation, code, st
			frame := w.stagingCall(a)
			if frame.Staging == nil {
				t.Fatal("stage has no outcome")
			}
			got := frame.Staging
			if got.Code == "already_connected" && got.Account != nil {
				t.Fatal("bot refusal disclosed account metadata")
			}
			if got.Status == "staged" {
				got = stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			}
			canary.AssertAbsent(t, "Slack outcome", []byte(got.String()))
			return pooltest.StagingDecision{Status: got.Status, Code: got.Code, Generation: got.Generation}
		}}
	})
}

func TestEndingOneSlackOAuthStoreKeepsTheOtherInstallation(t *testing.T) {
	env := fakes.Start(t)
	var worlds []*hostWorld
	var actions []*brokerv1.CredentialAction
	for range 2 {
		w := slackStagingWorld(t, fakes.SlackUserClient, env)
		a := w.slackAction(t, "oauth_app", "cse_slack_shared", false)
		w.stage(a)
		stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
		worlds, actions = append(worlds, w), append(actions, a)
	}
	first, err := worlds[0].st.Credential(worlds[0].ctx, actions[0].Staging.Connection, "default")
	must(t, err)
	defer first.Secret.Clear()
	worlds[0].destroy(actions[0].Staging.Connection, first.Generation)
	got := worlds[1].call(actions[1].Staging.Connection, "slack.channel.list@1", httpReq{method: "POST", url: "https://slack.com/api/conversations.list"}, "read")
	expect(t, got, brokerv1.ExecResult_OK, "")
	for _, req := range env.Requests(fakes.HostSlack) {
		if req.Path == "/api/auth.revoke" || req.Path == "/api/apps.uninstall" {
			t.Fatal("ending revoked another store's installation")
		}
	}
}

func (w *hostWorld) slackAction(t *testing.T, variant, session string, read bool, owners ...string) *brokerv1.CredentialAction {
	t.Helper()
	owner := usrA
	if len(owners) != 0 {
		owner = owners[0]
	}
	ceiling := brokerlocal.DefaultCreationCap()
	ceiling.Access = brokerlocal.AccessReadWrite
	if read {
		ceiling.Access = brokerlocal.AccessRead
	}
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "slack", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: owner, Ceiling: &ceiling})
	must(t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Owner = owner
	a.StagingBegin.Authorization = variant
	return a
}

func TestSlackStagingKeepsOnlyTheSelectedTokenAndActualScopes(t *testing.T) {
	for _, variant := range []string{"oauth_app", "oauth_user_read", "oauth_user", "oauth_user_no_search"} {
		t.Run(variant, func(t *testing.T) {
			client := fakes.SlackUserClient
			client.Scopes = slices.Clone(fakes.SlackClient.Scopes)
			client.HeldUserScopes = []string{"chat:write"}
			w := slackStagingWorld(t, client)
			a := w.slackAction(t, variant, "cse_slack", variant == "oauth_user_read")
			staged := w.stage(a)
			wantID := fakes.SlackTeamID + ":" + fakes.SlackUserID
			if variant == "oauth_app" {
				wantID = fakes.SlackTeamID + ":" + fakes.SlackBotUserID
			}
			if staged.Account == nil || staged.Account.Id != wantID || !slices.Contains(staged.Account.Scopes, "chat:write") {
				t.Fatal("selected identity or actual granted scopes lost")
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); err == nil {
				t.Fatal("staging made the token live")
			}
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			cred, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer cred.Secret.Clear()
			var count int
			must(t, w.st.View(func(tx *store.Tx) error { count = len(tx.Credentials(a.Staging.Connection)); return nil }))
			if cred.Variant != variant || count != 1 {
				t.Fatal("exchange kept an unselected token")
			}
			if variant == "oauth_user_read" {
				n := len(w.env.Requests(fakes.HostSlack))
				got := w.call(a.Staging.Connection, "slack.message.post@1", httpReq{method: "POST", url: "https://slack.com/api/chat.postMessage", body: []byte(`{"channel":"C0KELSOGEN","text":"test"}`)}, "write", grant.EffectOutward)
				expect(t, got, brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
				if len(w.env.Requests(fakes.HostSlack)) != n {
					t.Fatal("read-only connection sent a write using accumulated scopes")
				}
			}
		})
	}
}

func TestSlackAccumulatedScopesStillRefuseAWritableReadOnlySelection(t *testing.T) {
	client := fakes.SlackUserClient
	client.HeldUserScopes = []string{"chat:write"}
	w := slackStagingWorld(t, client)
	a := w.slackAction(t, "oauth_user_read", "cse_slack_writable", false)
	begin := stagedResult(t, w.stagingCall(a), "begun")
	code, st := w.consent(begin.Oauth.AuthorizeUrl)
	a.Op, a.Staging.Generation, a.OauthCode, a.OauthState = grant.OpStagingStage, begin.Generation, code, st
	result := stagedResult(t, w.stagingCall(a), "dropped")
	if result.Code != "oauth_failed" || result.FailureClass != "configuration" {
		t.Fatal("extra scopes escaped the selected authorization on a writable ceiling")
	}
}

func TestSlackStagingDoesNotInventMissingGrantedScopes(t *testing.T) {
	w := slackStagingWorld(t, fakes.SlackUserClient)
	a := w.slackAction(t, "oauth_app", "cse_slack_scopes_unknown", false)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Path: "/token", Status: 200, Body: `{"ok":true,"access_token":"` + fakes.SlackBotToken + `","token_type":"bot"}`})
	got := w.stage(a)
	if got.Account == nil || len(got.Account.Scopes) != 0 || got.Account.NoScopes {
		t.Fatal("requested scopes were reported as granted")
	}
}

// Without granted scopes in the answer, the chosen way still bounds what the product may do, whatever the ceiling becomes.
func TestSlackMissingGrantedScopesKeepTheSelectedUse(t *testing.T) {
	for _, tc := range []struct {
		variant string
		renew   bool
		writes  bool
	}{{"oauth_user_read", false, false}, {"oauth_user_read", true, false}, {"oauth_user", false, true}, {"oauth_user", true, true}} {
		t.Run(tc.variant+"/renewed="+strconv.FormatBool(tc.renew), func(t *testing.T) {
			client := fakes.SlackUserClient
			client.NoExpiry, client.HeldUserScopes, client.OmitScopes = false, []string{"chat:write"}, true
			w := slackStagingWorld(t, client)
			w.env.OAuth.AccessTTL = time.Hour
			a := w.slackAction(t, tc.variant, "cse_slack_unknown_use", tc.variant == "oauth_user_read")
			if staged := w.stage(a); staged.Account == nil || len(staged.Account.Scopes) != 0 || staged.Account.NoScopes {
				t.Fatal("unknown granted scopes were reported as known")
			}
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			ceiling := brokerlocal.DefaultCreationCap()
			ceiling.Access = brokerlocal.AccessReadWrite
			_, err := w.state.LocalEditConnection(w.ctx, a.Staging.Connection, state.LocalEdit{Ceiling: &ceiling})
			must(t, err)
			if tc.renew {
				cred, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
				must(t, err)
				defer cred.Secret.Clear()
				renewed, err := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", cred.Version)
				must(t, err)
				renewed.Secret.Clear()
			}
			got := w.call(a.Staging.Connection, "slack.channel.list@1", httpReq{method: "POST", url: "https://slack.com/api/conversations.list"}, "read")
			expect(t, got, brokerv1.ExecResult_OK, "")
			n := len(w.env.Requests(fakes.HostSlack))
			got = w.call(a.Staging.Connection, "slack.message.post@1", httpReq{method: "POST", url: "https://slack.com/api/chat.postMessage", body: []byte(`{"channel":"C0KELSOGEN","text":"test"}`)}, "write", grant.EffectOutward)
			if tc.writes {
				expect(t, got, brokerv1.ExecResult_OK, "")
				return
			}
			expect(t, got, brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
			if len(w.env.Requests(fakes.HostSlack)) != n {
				t.Fatal("a read-only selection reached Slack with a write")
			}
		})
	}
}

func TestSlackStagedOutcomeSurvivesManagerRestartAndDrop(t *testing.T) {
	for _, activate := range []bool{false, true} {
		t.Run(strconv.FormatBool(activate), func(t *testing.T) {
			w := slackStagingWorld(t, fakes.SlackUserClient)
			a := w.slackAction(t, "oauth_user", "cse_slack_restart", false)
			staged := w.stage(a)
			m := w.newStagingManager(nil, nil)
			op, status := grant.OpStagingDrop, "dropped"
			if activate {
				op, status = grant.OpStagingActivate, "activated"
			}
			action := nextStageAction(a, op)
			got, err := m.ExecStaging(w.ctx, w.stagingUnsigned(action), action)
			must(t, err)
			if got.Status != status || activate && !proto.Equal(got.Account, staged.Account) {
				t.Fatal("restart lost staged account or outcome")
			}
			m = w.newStagingManager(nil, nil)
			again, err := m.ExecStaging(w.ctx, w.stagingUnsigned(action), action)
			must(t, err)
			if !proto.Equal(got, again) {
				t.Fatal("repeated decision changed after restart")
			}
			if !activate {
				later := nextStageAction(a, grant.OpStagingActivate)
				retired, err := m.ExecStaging(w.ctx, w.stagingUnsigned(later), later)
				must(t, err)
				if retired.Status == "activated" {
					t.Fatal("drop was revived")
				}
			}
		})
	}
}

func TestSlackStagedBotAndPersonTokensRotateThroughGeneralRenewal(t *testing.T) {
	for _, variant := range []string{"oauth_app", "oauth_user"} {
		t.Run(variant, func(t *testing.T) {
			client := fakes.SlackUserClient
			client.NoExpiry, client.Scopes = false, slices.Clone(fakes.SlackClient.Scopes)
			w := slackStagingWorld(t, client)
			w.env.OAuth.AccessTTL = 30 * time.Second
			a := w.slackAction(t, variant, "cse_slack_rotation", false)
			w.stage(a)
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer before.Secret.Clear()
			tokens, err := oauth.DecodeTokens(before.SecretUnsent())
			must(t, err)
			defer tokens.Clear()
			if len(tokens.Refresh) == 0 || before.ExpiresAt.IsZero() {
				t.Fatal("rotating exchange lost refresh or expiry")
			}
			w.env.OAuth.AccessTTL = time.Hour
			renewed, err := w.oauth.Prepare(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer renewed.Secret.Clear()
			if renewed.Fingerprint == before.Fingerprint || renewed.Variant != variant || renewed.Generation != before.Generation {
				t.Fatal("rotation lost credential binding")
			}
			next, err := oauth.DecodeTokens(renewed.SecretUnsent())
			must(t, err)
			defer next.Clear()
			if string(next.Refresh) == string(tokens.Refresh) || len(next.Refresh) == 0 {
				t.Fatal("refresh token did not rotate")
			}
			last, err := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", renewed.Version)
			if err != nil {
				t.Fatal("renewed pair cannot be renewed again")
			}
			last.Secret.Clear()
			w.env.Inject(fakes.HostOAuth, fakes.Fault{Path: "/token", Status: 400, Body: `{"ok":false,"error":"invalid_grant"}`})
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", last.Version)
			refused, ok := errors.AsType[*state.RenewRefused](err)
			if !ok || refused.Code != grant.RefusalOAuthRefreshRejected {
				t.Fatal("definitive refusal lost sign-in-again classification")
			}
			n := len(w.env.Requests(fakes.HostOAuth))
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", last.Version)
			if err == nil || len(w.env.Requests(fakes.HostOAuth)) != n {
				t.Fatal("a refused refresh token was retried")
			}
		})
	}
}

// Signed in again only to read, an account that could write before can't any more, though its connection keeps its ceiling and
// Slack's token keeps the earlier rights.
func TestSlackSignedInAgainOnlyToReadStopsWriting(t *testing.T) {
	client := fakes.SlackUserClient
	client.HeldUserScopes = []string{"chat:write"}
	w := slackStagingWorld(t, client)
	first := w.slackAction(t, "oauth_user", "cse_slack_writes", false)
	w.stage(first)
	stagedResult(t, w.stagingCall(nextStageAction(first, grant.OpStagingActivate)), "activated")
	con := first.Staging.Connection
	post := func() verify.Result {
		return w.call(con, "slack.message.post@1", httpReq{method: "POST", url: "https://slack.com/api/chat.postMessage", body: []byte(`{"channel":"C0KELSOGEN","text":"test"}`)}, "write", grant.EffectOutward)
	}
	expect(t, post(), brokerv1.ExecResult_OK, "")

	again := w.slackAction(t, "oauth_user_read", "cse_slack_reads", true)
	again.StagingBegin.Reconnect = con
	if staged := w.stage(again); !slices.Contains(staged.Account.Scopes, "chat:write") {
		t.Fatal("the test needs the earlier right in the new token")
	}
	if got := stagedResult(t, w.stagingCall(nextStageAction(again, grant.OpStagingActivate)), "activated"); got.Connection != con || !got.Reconnected {
		t.Fatalf("not the same connection: %s", got)
	}
	n := len(w.env.Requests(fakes.HostSlack))
	expect(t, post(), brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
	if len(w.env.Requests(fakes.HostSlack)) != n {
		t.Fatal("the write reached Slack")
	}
	expect(t, w.call(con, "slack.channel.list@1", httpReq{method: "POST", url: "https://slack.com/api/conversations.list"}, "read"), brokerv1.ExecResult_OK, "")
}
