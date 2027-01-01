package outbound_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/conformance/testkit"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func stagingWorld(t *testing.T) *hostWorld { return stagingWorldClock(t, nil) }

func stagingWorldClock(t *testing.T, now func() time.Time) *hostWorld {
	t.Helper()
	w := newHostWorldClock(t, now)
	_, err := w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}})
	must(t, err)
	w.enter(fakes.GitHubClient.ID, "", fakes.GitHubClient.Secret)
	w.allow(fakes.GitHubClient.ID, true)
	return w
}

func stageAction(con, session string) *brokerv1.CredentialAction {
	return &brokerv1.CredentialAction{Op: grant.OpStagingBegin, Slot: "default", Staging: &brokerv1.StagingReference{Session: session, Connection: con, Slot: "default"}, StagingBegin: &brokerv1.StagingBegin{Owner: usrA}}
}

func (w *hostWorld) personal() string {
	w.t.Helper()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA})
	must(w.t, err)
	return rec.ID
}

func (w *world) stagingCall(a *brokerv1.CredentialAction, mutate ...func(*grant.Grant)) *brokerv1.ExecResult {
	return w.exec.Exec(w.ctx, w.stagingRequest(a, mutate...), nil).Frame
}

func (w *world) stagingRequest(a *brokerv1.CredentialAction, mutate ...func(*grant.Grant)) *brokerv1.ExecRequest {
	w.t.Helper()
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, _ := grant.ChainHash(a.StagingBegin.Owner)
	hash, err := stagingwire.Hash(a)
	must(w.t, err)
	now := uint64(time.Now().Unix())
	g := grant.Grant{V: 1, Kid: w.gk.Kid, Iss: "https://kelso.example.org", Aud: w.brokerID, Wsp: workspace, Gid: gid, Iat: now, Exp: now + 60, Call: "call_staging", Con: a.Staging.Connection,
		Act: grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: a.Staging.Slot, Gen: a.Staging.Generation, StagingHash: hash},
		Cls: grant.Class{Kind: "write", Eff: []grant.Effect{}}, Chain: grant.Chain{Root: a.StagingBegin.Owner, Leaf: a.StagingBegin.Owner, H: ch}, Dec: grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	if a.Op == grant.OpStagingStage && a.StagingInput == nil {
		sh := sha256.Sum256([]byte(a.OauthState))
		g.Act.SH = sh[:]
	}
	for _, f := range mutate {
		f(&g)
	}
	signed, err := grant.Sign(w.ctx, w.gk, g)
	must(w.t, err)
	return &brokerv1.ExecRequest{ExecId: "staging", Grant: signed, Action: &brokerv1.ExecRequest_Credential{Credential: a}}
}

func stagedResult(t *testing.T, frame *brokerv1.ExecResult, status string) *brokerv1.StagingResult {
	t.Helper()
	if frame.Status != brokerv1.ExecResult_OK || frame.Staging == nil || frame.Staging.Status != status {
		t.Fatalf("want %s, got %s", status, frame)
	}
	canary.AssertAbsent(t, "staging result", []byte(frame.String()))
	return frame.Staging
}

func (w *hostWorld) stage(a *brokerv1.CredentialAction) *brokerv1.StagingResult {
	w.t.Helper()
	begun := stagedResult(w.t, w.stagingCall(a), "begun")
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	return stagedResult(w.t, w.stagingCall(a), "staged")
}

func nextStageAction(a *brokerv1.CredentialAction, op string) *brokerv1.CredentialAction {
	next := proto.Clone(a).(*brokerv1.CredentialAction)
	next.Op, next.OauthState, next.OauthCode, next.OauthIss = op, "", "", ""
	return next
}

// A real signed order and code exchange cannot make a credential callable until the activation transaction.
func TestStagingExchangeIsUnusableUntilActivation(t *testing.T) {
	w := stagingWorld(t)
	con := w.personal()
	a := stageAction(con, "cse_unusable")
	begun := stagedResult(t, w.stagingCall(a), "begun")
	again := stagedResult(t, w.stagingCall(a), "begun")
	if !proto.Equal(begun, again) {
		t.Fatal("begin retry changed its URL or generation")
	}
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	// The ordinary completion route cannot steal a staging authorization.
	sh := sha256.Sum256([]byte(st))
	old := w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, sh[:])
	if old.Refusal != grant.RefusalOAuthStateUnknown {
		t.Fatalf("ordinary completion: %s", old)
	}
	a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	staged := stagedResult(t, w.stagingCall(a), "staged")
	if staged.Account == nil || staged.Account.Id == "" || staged.Account.Label != fakes.GitHubLogin || staged.Code != "" {
		t.Fatalf("staged: %s", staged)
	}
	n := w.tokenRequests()
	stagedResult(t, w.stagingCall(a), "staged")
	if w.tokenRequests() != n {
		t.Fatal("stage retry exchanged the code again")
	}
	must(t, w.st.View(func(tx *store.Tx) error {
		if len(tx.Credentials(con)) != 0 {
			t.Fatal("staged credential in ordinary report")
		}
		return nil
	}))
	if _, err := w.st.Credential(w.ctx, con, "default"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("live read: %v", err)
	}
	beforeUse := len(w.env.Requests(""))
	r := w.get(con)
	if r.Frame.Status == brokerv1.ExecResult_OK {
		t.Fatal("staged credential used for a call")
	}
	checked := w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}, nil)
	if checked.Status == brokerv1.ExecResult_OK {
		t.Fatal("staged credential used for a check")
	}
	if c, err := w.oauth.Prepare(w.ctx, con, "default"); err == nil {
		c.Secret.Clear()
		t.Fatal("staged credential prepared for renewal")
	}
	if len(w.env.Requests("")) != beforeUse {
		t.Fatal("a call, check or renewal used staged credentials")
	}
	activate := nextStageAction(a, grant.OpStagingActivate)
	activated := stagedResult(t, w.stagingCall(activate), "activated")
	if activated.Account == nil || activated.Connection != con {
		t.Fatalf("activate: %s", activated)
	}
	stagedResult(t, w.stagingCall(activate), "activated")
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	drop := nextStageAction(a, grant.OpStagingDrop)
	stagedResult(t, w.stagingCall(drop), "already_activated")
	// The original proposed connection can be removed, yet the durable receipt remains readable.
	must(t, w.st.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con) }))
	ended := stagedResult(t, w.stagingCall(activate), "activated")
	if ended.Account != nil || !ended.AccessEnded {
		t.Fatalf("destroyed access: %s", ended)
	}
}

func TestStagingDropAndBindingMismatchNeverExchange(t *testing.T) {
	w := stagingWorld(t)
	con := w.personal()
	a := stageAction(con, "cse_drop")
	begun := stagedResult(t, w.stagingCall(a), "begun")
	a.Staging.Generation = begun.Generation
	drop := nextStageAction(a, grant.OpStagingDrop)
	stagedResult(t, w.stagingCall(drop), "dropped")
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	a.Op, a.OauthState, a.OauthCode = grant.OpStagingStage, st, code
	n := w.tokenRequests()
	stagedResult(t, w.stagingCall(a), "dropped")
	changed := proto.Clone(drop).(*brokerv1.CredentialAction)
	changed.StagingBegin.Authorization = "other"
	got := w.stagingCall(changed)
	if got.Refusal != grant.RefusalBindingMismatch {
		t.Fatalf("changed binding: %s", got)
	}
	if w.tokenRequests() != n {
		t.Fatal("retired callback exchanged a code")
	}
}

func TestStagingReconnectKeepsTheOldCredentialUntilActivation(t *testing.T) {
	w := stagingWorld(t)
	old := w.personal()
	first := stageAction(old, "cse_first")
	w.stage(first)
	firstActivate := nextStageAction(first, grant.OpStagingActivate)
	stagedResult(t, w.stagingCall(firstActivate), "activated")
	before := w.credentialOf(old)
	before.Secret.Clear()
	proposed := w.personal()
	second := stageAction(proposed, "cse_reconnect")
	second.StagingBegin.Reconnect = old
	w.stage(second)
	during := w.credentialOf(old)
	during.Secret.Clear()
	if during.Fingerprint != before.Fingerprint {
		t.Fatal("stage replaced the working credential")
	}
	expect(t, w.get(old), brokerv1.ExecResult_OK, "")
	activated := stagedResult(t, w.stagingCall(nextStageAction(second, grant.OpStagingActivate)), "activated")
	if activated.Connection != old || !activated.Reconnected {
		t.Fatalf("canonical reconnect: %s", activated)
	}
	after := w.credentialOf(old)
	after.Secret.Clear()
	if after.Fingerprint == before.Fingerprint {
		t.Fatal("activation kept the old credential")
	}
	// An old activation receipt resolves metadata from the canonical connection's current credential.
	again := stagedResult(t, w.stagingCall(firstActivate), "activated")
	if again.Account == nil || again.AccessEnded {
		t.Fatalf("old activation replay: %s", again)
	}
	must(t, w.st.Update(func(tx *store.Tx) error { return tx.DeleteRecord(proposed) }))
	again = stagedResult(t, w.stagingCall(nextStageAction(second, grant.OpStagingActivate)), "activated")
	if again.Account == nil || again.Connection != old {
		t.Fatalf("lost proposed record: %s", again)
	}
}

func TestStagingDeadlineAndAppWithdrawal(t *testing.T) {
	for _, when := range []string{"before callback", "before activation", "app withdrawn"} {
		t.Run(when, func(t *testing.T) {
			clock := testkit.NewClock(time.Now())
			w := stagingWorldClock(t, clock.Now)
			a := stageAction(w.personal(), "cse_deadline")
			begun := stagedResult(t, w.stagingCall(a), "begun")
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			if when == "before callback" {
				clock.Advance(10 * time.Minute)
				result := stagedResult(t, w.stagingCall(a), "expired")
				if result.Account != nil {
					t.Fatal("expired callback exposed account")
				}
				return
			}
			stagedResult(t, w.stagingCall(a), "staged")
			if when == "before activation" {
				clock.Advance(5 * time.Minute)
			} else {
				w.allow(fakes.GitHubClient.ID, false)
			}
			want := "expired"
			if when == "app withdrawn" {
				want = "dropped"
			}
			result := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), want)
			if result.Account != nil {
				t.Fatal("ended attempt retained identity")
			}
			if when == "app withdrawn" && (result.Code != "oauth_failed" || result.FailureClass != "configuration") {
				t.Fatalf("withdrawal: %s", result)
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("activation stored credential: %v", err)
			}
		})
	}
}

func (w *world) stagingUnsigned(a *brokerv1.CredentialAction) grant.Grant {
	now := time.Now()
	if w.storeOptions.Now != nil {
		now = w.storeOptions.Now()
	}
	hash, _ := stagingwire.Hash(a)
	g := grant.Grant{Iat: uint64(now.Unix()), Exp: uint64(now.Add(time.Duration(grant.MaxLifetimeSeconds) * time.Second).Unix()), Con: a.Staging.Connection, Chain: grant.Chain{Root: a.StagingBegin.Owner}, Act: grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: a.Staging.Slot, Gen: a.Staging.Generation, StagingHash: hash}}
	if a.Op == grant.OpStagingStage && a.StagingInput == nil {
		sh := sha256.Sum256([]byte(a.OauthState))
		g.Act.SH = sh[:]
	}
	return g
}

func (w *hostWorld) newStagingManager(client *http.Client, now func() time.Time) *oauth.Manager {
	w.t.Helper()
	if client == nil {
		client = outbound.Client(outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool})
	}
	m, err := oauth.New(oauth.Config{State: w.state, BrokerID: w.brokerID, RedirectURI: redirectURI, HTTP: client, Apps: w.apps.Of(managingApp), Now: now})
	must(w.t, err)
	return m
}

// A restarted handler has no usable PKCE state and refuses to invent a begin or re-exchange a one-use code.
func TestStagingLostPendingStateRequiresANewAttempt(t *testing.T) {
	for _, op := range []string{grant.OpStagingBegin, grant.OpStagingStage} {
		t.Run(op, func(t *testing.T) {
			w := stagingWorld(t)
			a := stageAction(w.personal(), "cse_restart")
			begun := stagedResult(t, w.stagingCall(a), "begun")
			if op == grant.OpStagingStage {
				code, st := w.consent(begun.Oauth.AuthorizeUrl)
				a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = op, begun.Generation, st, code
			}
			m := w.newStagingManager(nil, nil)
			n := w.tokenRequests()
			result, err := m.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
			must(t, err)
			if result.Status != "dropped" || result.Code != "exchange_lost" || result.Oauth != nil {
				t.Fatalf("lost state: %s", result)
			}
			if w.tokenRequests() != n {
				t.Fatal("lost state sent a code")
			}
		})
	}
}

type stagingTransport func(*http.Request) (*http.Response, error)

func (f stagingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Cancellation and expiry can commit while the provider exchange is in flight; its answer cannot resurrect the attempt.
func TestStagingExchangeRacesEndAtTheStore(t *testing.T) {
	for _, retire := range []string{"drop", "destroy", "deadline"} {
		t.Run(retire, func(t *testing.T) {
			clock := testkit.NewClock(time.Now())
			w := stagingWorldClock(t, clock.Now)
			entered, resume := make(chan struct{}), make(chan struct{})
			base := outbound.Client(outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool})
			client := *base
			client.Transport = stagingTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Hostname() == fakes.HostOAuth {
					close(entered)
					select {
					case <-resume:
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				}
				return base.Transport.RoundTrip(r)
			})
			m := w.newStagingManager(&client, clock.Now)
			ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
			defer cancel()
			a := stageAction(w.personal(), "cse_inflight")
			begun, err := m.ExecStaging(ctx, w.stagingUnsigned(a), a)
			must(t, err)
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			type answer struct {
				result *brokerv1.StagingResult
				err    error
			}
			done := make(chan answer, 1)
			go func() { r, err := m.ExecStaging(ctx, w.stagingUnsigned(a), a); done <- answer{r, err} }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("exchange never started")
			}
			switch retire {
			case "drop":
				drop := nextStageAction(a, grant.OpStagingDrop)
				_, err = m.ExecStaging(ctx, w.stagingUnsigned(drop), drop)
				must(t, err)
			case "destroy":
				must(t, w.st.Update(func(tx *store.Tx) error {
					_, err := tx.RetireUpTo(a.Staging.Connection, "default", a.Staging.Generation)
					return err
				}))
				must(t, w.st.DestroyRetired(ctx))
			case "deadline":
				clock.Advance(10 * time.Minute)
				must(t, w.st.ExpireStaged(ctx))
			}
			close(resume)
			select {
			case got := <-done:
				must(t, got.err)
				if got.result.Status == "staged" || got.result.Account != nil {
					t.Fatalf("retired exchange revived: %s", got.result)
				}
			case <-ctx.Done():
				t.Fatal("exchange did not end")
			}
			if _, err := w.st.Credential(ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("retired exchange became live: %v", err)
			}
		})
	}
}

func TestStagingChecksTheAccountOwnerAtBothCommits(t *testing.T) {
	for _, when := range []string{"stage", "activate"} {
		t.Run(when, func(t *testing.T) {
			w := stagingWorld(t)
			con := w.personal()
			a := stageAction(con, "cse_ownership")
			begun := stagedResult(t, w.stagingCall(a), "begun")
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			if when == "activate" {
				stagedResult(t, w.stagingCall(a), "staged")
			}
			other, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"})
			must(t, err)
			_, err = w.token(other.ID, fakes.GitHubToken)
			must(t, err)
			action := a
			if when == "activate" {
				action = nextStageAction(a, grant.OpStagingActivate)
			}
			got := stagedResult(t, w.stagingCall(action), "dropped")
			if got.Code != "already_connected" || got.Account != nil {
				t.Fatalf("other owner: %s", got)
			}
		})
	}
}

// A service's error or identity answer cannot turn token, code or client-secret text into gateway metadata.
func TestStagingFailuresAreBoundedAndSecretFree(t *testing.T) {
	for _, failure := range []string{"client", "service", "probe", "identity echoes client secret"} {
		t.Run(failure, func(t *testing.T) {
			w := stagingWorld(t)
			a := stageAction(w.personal(), "cse_failure")
			begun := stagedResult(t, w.stagingCall(a), "begun")
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			family, class := "oauth_failed", "configuration"
			switch failure {
			case "client":
				w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: 400, Body: `{"error":"invalid_client","error_description":"` + canary.New("provider_message") + `"}`})
			case "service":
				class = "unavailable"
				w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: 503, Body: canary.New("provider_message")})
			case "probe":
				family, class = "probe_failed", "rejected"
				w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 401, Body: canary.New("probe_message")})
			case "identity echoes client secret":
				family, class = "probe_failed", "rejected"
				w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 200, Body: `{"id":42,"login":"` + fakes.GitHubClient.Secret + `"}`})
			}
			got := stagedResult(t, w.stagingCall(a), "dropped")
			if got.Code != family || got.FailureClass != class || got.Account != nil {
				t.Fatalf("bounded failure: %s", got)
			}
			n := w.tokenRequests()
			again := stagedResult(t, w.stagingCall(a), "dropped")
			if again.Code != family || w.tokenRequests() != n {
				t.Fatal("failed callback was exchanged again")
			}
		})
	}
}

func TestStagingRefreshKeepsPrivateIdentityWithTheCredential(t *testing.T) {
	w := stagingWorld(t)
	con := w.personal()
	a := stageAction(con, "cse_renew")
	w.env.OAuth.AccessTTL = 30 * time.Second
	w.stage(a)
	activate := nextStageAction(a, grant.OpStagingActivate)
	activated := stagedResult(t, w.stagingCall(activate), "activated")
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	again := stagedResult(t, w.stagingCall(activate), "activated")
	if !proto.Equal(again.Account, activated.Account) {
		t.Fatal("renewal discarded encrypted identity metadata")
	}
}

func TestStagingUnavailableOnOrdinaryBrokers(t *testing.T) {
	w := newWorld(t)
	if w.exec.StagingProtocol() != 0 {
		t.Fatal("ordinary broker advertised staging")
	}
	con := w.connection("github", false)
	a := stageAction(con, "cse_ordinary")
	got := w.stagingCall(a)
	if got.Refusal != grant.RefusalStagingUnsupported {
		t.Fatalf("ordinary broker: %s", got)
	}
	if len(w.env.Requests("")) != 0 {
		t.Fatal("unsupported staging sent a request")
	}
	managed := stagingWorld(t)
	if managed.exec.StagingProtocol() != 1 {
		t.Fatal("pool store did not advertise its implemented staging protocol")
	}
}

func TestStagingRestartCanFinishAndReadALostActivation(t *testing.T) {
	w := stagingWorld(t)
	a := stageAction(w.personal(), "cse_restart_staged")
	staged := w.stage(a)
	activate := nextStageAction(a, grant.OpStagingActivate)
	m := w.newStagingManager(nil, nil)
	result, err := m.ExecStaging(w.ctx, w.stagingUnsigned(activate), activate)
	must(t, err)
	if result.Status != "activated" || !proto.Equal(result.Account, staged.Account) {
		t.Fatalf("restart after stage: %s", result)
	}
	m = w.newStagingManager(nil, nil)
	again, err := m.ExecStaging(w.ctx, w.stagingUnsigned(activate), activate)
	must(t, err)
	if !proto.Equal(result, again) {
		t.Fatal("restart lost committed activation")
	}
}

// A fresh record is clipped during activation; its result must still say it is limited after the original record changed.
func TestStagingReportsLimitsAfterClippingANewConnection(t *testing.T) {
	w := stagingWorld(t)
	old := w.personal()
	first := stageAction(old, "cse_limited_old")
	w.stage(first)
	stagedResult(t, w.stagingCall(nextStageAction(first, grant.OpStagingActivate)), "activated")
	rec, _, err := w.state.Record(old)
	must(t, err)
	narrow := rec.Ceiling
	narrow.Rate.RPS = 1
	_, err = w.state.LocalEditConnection(w.ctx, old, state.LocalEdit{Ceiling: &narrow})
	must(t, err)
	must(t, w.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireUpTo(old, "default", first.Staging.Generation)
		return err
	}))
	must(t, w.st.DestroyRetired(w.ctx))
	a := stageAction(w.personal(), "cse_limited_new")
	staged := w.stage(a)
	if !staged.Limited {
		t.Fatal("staging ignored the account's narrower limit")
	}
	activate := nextStageAction(a, grant.OpStagingActivate)
	result := stagedResult(t, w.stagingCall(activate), "activated")
	if !result.Limited {
		t.Fatal("activation erased the clipping indication")
	}
	again := stagedResult(t, w.stagingCall(activate), "activated")
	if !again.Limited {
		t.Fatal("activation retry erased the clipping indication")
	}
}

func TestActivationBeforeStagingRefusesWithoutConsumingTheAttempt(t *testing.T) {
	w := stagingWorld(t)
	a := stageAction(w.personal(), "cse_early_activation")
	begun := stagedResult(t, w.stagingCall(a), "begun")
	a.Staging.Generation = begun.Generation
	before := len(w.env.Requests(""))
	early := w.stagingCall(nextStageAction(a, grant.OpStagingActivate))
	if early.Status != brokerv1.ExecResult_REFUSED || early.Refusal != grant.RefusalRequestMismatch {
		t.Fatalf("premature activation: %s", early)
	}
	if len(w.env.Requests("")) != before {
		t.Fatal("premature activation sent something")
	}
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	a.Op, a.OauthCode, a.OauthState = grant.OpStagingStage, code, st
	stagedResult(t, w.stagingCall(a), "staged")
	stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
}
