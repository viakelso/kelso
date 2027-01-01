package pool

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

func endingPeer(t *testing.T, issued, refresh bool) (*rig, *peer, *brokerv1.StoreRef, *fakes.Env) {
	t.Helper()
	r := newRig(t)
	c := r.start()
	ref := c.inUse(workspaceA)
	env := fakes.Start(t)
	c.p.c.HTTP = env.Client()
	r.http = c.p.c.HTTP
	n := c.signIn(workspaceA)
	st := c.store(workspaceA)
	if err := st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		rec.Fence["default"] = []brokerlocal.FenceEntry{{Scheme: "https", Host: fakes.HostGitHubAPI, PathPrefix: "/"}}
		return tx.PutRecord(rec)
	}); err != nil {
		t.Fatal(err)
	}
	access := canary.New("ending-access")
	env.Tokens.Add(access, fakes.Grant{Service: fakes.ServiceGitHub, Client: fakes.GitHubClient.ID, Account: fakes.GitHubLogin, Expires: time.Now().Add(time.Hour)})
	tokens := oauth.Tokens{Access: []byte(access), IssuedHere: issued}
	if refresh {
		tokens.Refresh = []byte(canary.Refresh("ending-refresh"))
	}
	secret, err := oauth.EncodeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	if _, err = st.CommitRotated(context.Background(), store.Credential{Connection: con, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret(secret), Generation: n, App: &store.App{Client: fakes.GitHubClient.ID}}, 1); err != nil {
		t.Fatal(err)
	}
	apps := c.p.c.Register.Apps(c.p.keys)
	if _, err := apps.SetSecret(t.Context(), "github", fakes.GitHubClient.ID, "", []string{"https://api.github.com"}, []byte(fakes.GitHubClient.Secret)); err != nil {
		t.Fatal(err)
	}
	if err := apps.Allow("github", fakes.GitHubClient.ID, app, true); err != nil {
		t.Fatal(err)
	}
	return r, c, ref, env
}

func endingOrder(c *peer, ref *brokerv1.StoreRef, purpose brokerv1.RemoveStore_Purpose) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref, Purpose: purpose}}})
}

func TestRemovalEndsOnlyEligibleGitHubTokens(t *testing.T) {
	for _, tc := range []struct {
		name            string
		issued, refresh bool
		purpose         brokerv1.RemoveStore_Purpose
		fault           *fakes.Fault
		result          brokerv1.AccessEnding_Result
		requests        int
	}{
		{"ended", true, false, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, nil, brokerv1.AccessEnding_RESULT_ENDED, 1},
		{"older token", false, false, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, nil, brokerv1.AccessEnding_RESULT_NOT_ENDED, 0},
		{"refresh pair", true, true, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, nil, brokerv1.AccessEnding_RESULT_NOT_ENDED, 0},
		{"missing purpose", true, false, brokerv1.RemoveStore_PURPOSE_REMOVE_ONLY, nil, brokerv1.AccessEnding_RESULT_NOT_ENDED, 0},
		{"unknown purpose", true, false, brokerv1.RemoveStore_Purpose(900), nil, brokerv1.AccessEnding_RESULT_NOT_ENDED, 0},
		{"refused", true, false, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, &fakes.Fault{Status: http.StatusForbidden}, brokerv1.AccessEnding_RESULT_NOT_ENDED, 1},
		{"lost answer", true, false, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, &fakes.Fault{LoseAnswer: true}, brokerv1.AccessEnding_RESULT_NOT_KNOWN, 1},
		{"rate limited with no retry budget", true, false, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, &fakes.Fault{Status: 403, Header: &http.Header{"Retry-After": {"60"}}}, brokerv1.AccessEnding_RESULT_NOT_KNOWN, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c, ref, env := endingPeer(t, tc.issued, tc.refresh)
			zero := time.Duration(0)
			c.p.c.EndingFor = &zero
			if tc.fault != nil {
				env.Inject(fakes.HostGitHubAPI, *tc.fault)
			}
			newer := canary.New("newer-independent-access")
			env.Tokens.Add(newer, fakes.Grant{Service: fakes.ServiceGitHub, Client: fakes.GitHubClient.ID, Account: fakes.GitHubLogin, Expires: time.Now().Add(time.Hour)})
			endingOrder(c, ref, tc.purpose)
			gone := c.next().GetRemoved()
			if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != tc.result {
				t.Fatalf("wrong ending outcome: %v", gone)
			}
			reqs := env.Requests(fakes.HostGitHubAPI)
			if len(reqs) != tc.requests {
				t.Fatalf("%d requests, want %d", len(reqs), tc.requests)
			}
			if len(reqs) > 0 {
				var body map[string]string
				if reqs[0].Method != http.MethodDelete || reqs[0].Path != "/applications/"+fakes.GitHubClient.ID+"/token" || json.Unmarshal(reqs[0].Body, &body) != nil || len(body) != 1 || body["access_token"] == "" {
					t.Fatal("request was not confined to the single-token endpoint")
				}
			}
			if _, ok := env.Tokens.Lookup(fakes.ServiceGitHub, newer); !ok {
				t.Fatal("ending the old token affected a newer authorization")
			}
			canary.AssertAbsent(t, "ending result", []byte(gone.String()))
		})
	}
}

// Another sign-in for the same connection may have left a second token that works. Ending the live one is then not the end of
// the connection's access.
func TestAnotherSignInKeepsTheEndingFromBeingCertain(t *testing.T) {
	policy := func(_ *store.Tx, r brokerlocal.ConnectionRecord, _ bool) (brokerlocal.ConnectionRecord, error) {
		return r, nil
	}
	for name, tc := range map[string]struct {
		stage, drop, activate bool
		reconnect             bool
	}{
		"begun":                      {},
		"begun for a reconnect":      {reconnect: true},
		"staged":                     {stage: true},
		"staged, then dropped":       {stage: true, drop: true},
		"replaced the earlier token": {stage: true, activate: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, c, ref, env := endingPeer(t, true, false)
			zero := time.Duration(0)
			c.p.c.EndingFor = &zero
			st := c.store(workspaceA)
			second := canary.New("second-access")
			env.Tokens.Add(second, fakes.Grant{Service: fakes.ServiceGitHub, Client: fakes.GitHubClient.ID, Account: fakes.GitHubLogin, Expires: time.Now().Add(time.Hour)})
			deadline := time.Now().Add(time.Minute).UnixMilli()
			binding := store.StageBinding{Session: "cse_second", Connection: con, Slot: "default", Owner: "usr_a"}
			if tc.reconnect {
				binding.Connection, binding.Reconnect = "con_proposed", con
			}
			var out store.StageOutcome
			if err := st.Update(func(tx *store.Tx) error {
				rec, _, err := tx.Record(con)
				if err != nil {
					return err
				}
				rec.Scope, rec.Owner = brokerlocal.ScopePersonal, "usr_a"
				if err := tx.PutRecord(rec); err != nil {
					return err
				}
				out, err = tx.BeginStage(binding, deadline)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if tc.stage {
				secret, err := oauth.EncodeTokens(oauth.Tokens{Access: []byte(second), IssuedHere: true})
				if err != nil {
					t.Fatal(err)
				}
				// The live credential of the rig is at version 2.
				sealed, err := st.Seal(t.Context(), store.Credential{Connection: con, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret(secret), Generation: out.Generation, App: &store.App{Client: fakes.GitHubClient.ID}}, 3)
				if err != nil {
					t.Fatal(err)
				}
				if err := st.Update(func(tx *store.Tx) error {
					var err error
					if out, err = tx.PutStaged(binding, out.Generation, sealed, deadline, store.StageAccount{Connector: "github", ID: "1"}, policy); err != nil {
						return err
					}
					if tc.drop {
						out, err = tx.DropStage(binding, out.Generation)
					}
					if tc.activate {
						out, err = tx.ActivateStaged(binding, out.Generation, sealed, 2, true, policy)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if want := map[bool]string{true: "activated"}[tc.activate]; want != "" && out.Status != want {
					t.Fatalf("the second sign-in is %s (%s)", out.Status, out.Code)
				}
			}
			endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
			gone := c.next().GetRemoved()
			if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != brokerv1.AccessEnding_RESULT_NOT_KNOWN {
				t.Fatalf("ending with another sign-in: %v", gone)
			}
			if n := len(env.Requests(fakes.HostGitHubAPI)); n != 1 {
				t.Fatalf("%d requests, want the live token's one", n)
			}
		})
	}
}

// A lost answer may have ended the old token; replay is safe, but a later refusal cannot make that past known.
func TestEndingRetryAndDeadlineSurviveBrokerAndGatewayStops(t *testing.T) {
	r, c, ref, env := endingPeer(t, true, false)
	window := time.Hour
	r.endingFor, c.p.c.EndingFor = &window, &window
	env.Inject(fakes.HostGitHubAPI, fakes.Fault{LoseAnswer: true})
	endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
	if c.next().GetRefusal() == nil {
		t.Fatal("ending was acknowledged before destruction")
	}
	st := c.store(workspaceA)
	first, err := st.EndingState()
	if err != nil {
		t.Fatal(err)
	}
	if st.Available() || len(env.Requests(fakes.HostGitHubAPI)) != 1 {
		t.Fatal("ending did not fence the store or make its first attempt")
	}
	c.connect() // A gateway restart, with its next epoch, cannot restart the ending.
	if c.next().GetRefusal() == nil {
		t.Fatal("pending removal was acknowledged at reconnection")
	}
	c.stop()
	c = r.start()
	if c.next().GetRefusal() == nil {
		t.Fatal("pending removal was acknowledged after broker restart")
	}
	mark, err := c.store(workspaceA).EndingState()
	if err != nil || mark.Until != first.Until {
		t.Fatal("restart changed the deadline")
	}
	// The timer retries without another gateway order, and the fake now refuses the already-ended token.
	gone := c.next().GetRemoved()
	if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != brokerv1.AccessEnding_RESULT_NOT_KNOWN {
		t.Fatalf("lost answer became a known outcome: %v", gone)
	}
	if len(env.Requests(fakes.HostGitHubAPI)) != 2 {
		t.Fatal("the independent token was not retried")
	}
}

func TestEndingTimeOverDestroysWithoutANewRequest(t *testing.T) {
	r, c, ref, env := endingPeer(t, true, false)
	window := time.Hour
	r.endingFor, c.p.c.EndingFor = &window, &window
	env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: http.StatusServiceUnavailable})
	endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
	if c.next().GetRefusal() == nil {
		t.Fatal("ending did not wait")
	}
	first, err := c.store(workspaceA).EndingState()
	if err != nil {
		t.Fatal(err)
	}
	c.stop()
	r.now = func() time.Time { return time.UnixMilli(first.Until).Add(time.Second) }
	c = r.start()
	gone := c.next().GetRemoved()
	if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != brokerv1.AccessEnding_RESULT_NOT_KNOWN {
		t.Fatalf("expired ending: %v", gone)
	}
	if len(env.Requests(fakes.HostGitHubAPI)) != 1 {
		t.Fatal("expired ending sent a request")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "stores", workspaceA)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired store was not destroyed: %v", err)
	}
}

func TestLargeServiceOutcomesCannotHoldUpStoreConfirmation(t *testing.T) {
	e := Entry{Endings: &RemovalEndings{}}
	for range 5000 {
		e.Endings.Items = append(e.Endings.Items, ConnectionEnding{Connection: con, Service: strings.Repeat("a", 200), State: "not_ended"})
	}
	if got := endingFrames(e); got != nil {
		t.Fatal("optional outcomes would exceed the removal frame limit")
	}
}

// A provider's rate refusal retains the credential and its stated hush, rather than consuming the host's whole window.
func TestEndingWaitsForGitHubRateAdvice(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header http.Header
		body   string
		wait   int64
	}{
		{"403 retry after", 403, http.Header{"Retry-After": {"3"}}, "", 3},
		{"429 retry after", 429, http.Header{"Retry-After": {"4"}}, "", 4},
		{"primary reset", 403, http.Header{"X-Ratelimit-Remaining": {"0"}}, "", 8},
		{"secondary words", 403, nil, `{"message":"You have exceeded a secondary rate limit."}`, 60},
		{"permission", 403, nil, `{"message":"Resource not accessible by integration"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c, ref, env := endingPeer(t, true, false)
			var clock atomic.Int64
			now := time.Now().Truncate(time.Second)
			clock.Store(now.UnixMilli())
			c.p.c.Now = func() time.Time { return time.UnixMilli(clock.Load()) }
			window := time.Hour
			c.p.c.EndingFor = &window
			if tc.name == "primary reset" {
				tc.header.Set("X-RateLimit-Reset", strconv.FormatInt(now.Unix()+tc.wait, 10))
			}
			env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: tc.status, Header: &tc.header, Body: tc.body})
			endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
			first := c.next()
			if tc.wait == 0 {
				gone := first.GetRemoved()
				if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != brokerv1.AccessEnding_RESULT_NOT_ENDED {
					t.Fatal("permission refusal was not final")
				}
				return
			}
			if first.GetRefusal() == nil {
				t.Fatal("rate limit prematurely destroyed the credential")
			}
			mark, err := c.store(workspaceA).EndingState()
			if err != nil {
				t.Fatal(err)
			}
			if mark.Slots[0].Next != now.Add(time.Duration(tc.wait)*time.Second).UnixMilli() {
				t.Fatalf("provider retry time was ignored: wait=%dms", mark.Slots[0].Next-now.UnixMilli())
			}
			clock.Store(mark.Slots[0].Next - 1)
			endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
			if c.next().GetRefusal() == nil || len(env.Requests(fakes.HostGitHubAPI)) != 1 {
				t.Fatal("another request was sent before the provider's time")
			}
			clock.Store(mark.Slots[0].Next)
			endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
			gone := c.next().GetRemoved()
			if gone == nil || len(gone.Accesses) != 1 || gone.Accesses[0].Result != brokerv1.AccessEnding_RESULT_ENDED || len(env.Requests(fakes.HostGitHubAPI)) != 2 {
				t.Fatalf("rate retry did not complete: %v", gone)
			}
		})
	}
}

func TestProviderAdviceNeverExtendsTheEndingDeadline(t *testing.T) {
	_, c, ref, env := endingPeer(t, true, false)
	now := time.Now()
	c.p.c.Now = func() time.Time { return now }
	window := time.Minute
	c.p.c.EndingFor = &window
	env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 429, Header: &http.Header{"Retry-After": {"86400"}}})
	endingOrder(c, ref, brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION)
	if c.next().GetRefusal() == nil {
		t.Fatal("rate limit did not wait")
	}
	mark, err := c.store(workspaceA).EndingState()
	if err != nil {
		t.Fatal(err)
	}
	if mark.Slots[0].Next != mark.Until {
		t.Fatal("service advice moved the deadline")
	}
}
