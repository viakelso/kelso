package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

func beginPortProposal(t *testing.T, w *portWorld) {
	t.Helper()
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='started', action='begin', attempt=1 WHERE workspace_id=$1 AND id=$2`, string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	state := string(w.binding.Broker) + "." + string(w.binding.Connection) + "." + canary.New("connect-state")
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "begun", Connection: string(w.binding.Connection), Oauth: &brokerv1.CredentialResult{State: state, AuthorizeUrl: "https://auth.fakes.test/authorize?state=" + url.QueryEscape(state)}}
	if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}); err != nil {
		t.Fatal(err)
	}
}

// Cancelled, expired, refused and canonicalized-away attempts must not consume policy entries or masking locks.
func TestConnectPortUnusedProposalLeavesPolicyUnchanged(t *testing.T) {
	for _, ending := range []string{"cancel", "expiry", "refusal", "reconnect"} {
		t.Run(ending, func(t *testing.T) {
			w := newPortWorld(t)
			target := ""
			if ending == "reconnect" {
				c := w.create("live", gen.ShortcutReadOnly, nil)
				storetest.ConnectFor(t, w.db, string(w.wsp), c.Id, "u1", "42")
				target = c.Id
			}
			before, _ := w.policy.Active(w.ctx, w.wsp)
			beginPortProposal(t, w)
			op := grant.OpStagingDrop
			result := &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "dropped", Code: "cancelled", Connection: string(w.binding.Connection)}
			state, action := "cancelled", "drop"
			if ending == "expiry" {
				result.Status, result.Code = "expired", "expired"
			}
			if ending == "refusal" {
				result.Code, result.FailureClass = "probe_failed", "rejected"
			}
			if ending == "reconnect" {
				state, action, op = "completing", "activate", grant.OpStagingActivate
				result.Status, result.Code, result.Connection, result.Reconnected = "activated", "", target, true
				result.Account = &brokerv1.StagingAccount{Id: "42", Label: "Octocat"}
			}
			if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state=$1, action=$2, generation='1', accepted_user='u1', ended_at=CASE WHEN $1='completing' THEN NULL ELSE $3::timestamptz END WHERE workspace_id=$4 AND id=$5`, state, action, w.clock.Now(), string(w.wsp), w.binding.Session); err != nil {
				t.Fatal(err)
			}
			w.broker.result = result
			if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: op, Binding: w.binding, Generation: 1}); err != nil {
				t.Fatal(err)
			}
			after, _ := w.policy.Active(w.ctx, w.wsp)
			if before.Version != after.Version {
				t.Fatalf("an unused proposal changed policy: %d -> %d", before.Version, after.Version)
			}
		})
	}
}

type unavailableConnectPolicy struct {
	core.PolicyStore
	fail bool
}

func (p *unavailableConnectPolicy) EnsureConnection(ctx context.Context, wsp core.WorkspaceID, c core.ConnectionRef, shortcut string, locks []core.DefaultLock, by core.PrincipalID) (core.PolicyVersion, error) {
	if p.fail {
		return core.PolicyVersion{}, errors.New("policy write unavailable")
	}
	return p.PolicyStore.EnsureConnection(ctx, wsp, c, shortcut, locks, by)
}

// A durable activation is retried after a failed policy write; its account stays pending until its entry and the
// release manifest's default locks exist. Restart and the old completion deadline cannot prevent recovery.
func TestConnectPortActivationWaitsForPolicyAndDefaultLocks(t *testing.T) {
	w := newPortWorldFor(t, "google")
	beginPortProposal(t, w)
	if len(w.policy.DefaultLocks) != 0 {
		t.Fatal("begin wrote a policy entry")
	}
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', action='activate', generation='1', accepted_user='u1' WHERE workspace_id=$1 AND id=$2`, string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	policy := &unavailableConnectPolicy{PolicyStore: w.policy, fail: true}
	cfg := w.cfg
	cfg.Hub, cfg.Grants, cfg.Policy = w.broker, w.signer, policy
	a, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "activated", Connection: string(w.binding.Connection), Account: &brokerv1.StagingAccount{Id: "42", Label: "Account"}}
	request := managed.StagingAction{Op: grant.OpStagingActivate, Binding: w.binding, Generation: 1}
	if _, err = a.ConnectPort().Action(w.ctx, w.wsp, request); err == nil {
		t.Fatal("activation ignored the policy failure")
	}
	if c := w.connection(string(w.binding.Connection)); c.Status != "pending" || c.AccountID != nil {
		t.Fatal("account became ready before its policy")
	}
	policy.fail = false
	w.clock.Advance(11 * time.Minute)
	a, err = admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.ConnectPort().Action(w.ctx, w.wsp, request)
	if err != nil {
		t.Fatal(err)
	}
	label := w.connection(string(w.binding.Connection)).Label
	locks := w.policy.DefaultLocks[label]
	if len(locks) != 1 || locks[0].Scope["mailbox"] != "*" || len(locks[0].NeverPass) != 3 {
		t.Fatalf("missing default locks: %+v", locks)
	}
	w.q(func(q *store.Queries) error { return a.ConnectPort().Activated(w.ctx, q, w.wsp, w.binding, result) })
	if c := w.connection(string(w.binding.Connection)); c.Status != "active" || c.AccountID == nil {
		t.Fatal("policy recovery did not make the account ready")
	}
}

// A second attempt can reconnect to the first attempt's broker-canonical proposal before its policy write recovers.
// Publication must initialize that target, and the first attempt must then preserve its existing settings.
func TestConnectPortPendingCanonicalTargetNeedsPolicy(t *testing.T) {
	w := newPortWorldFor(t, "google")
	beginPortProposal(t, w)
	first := w.binding
	policy := &unavailableConnectPolicy{PolicyStore: w.policy, fail: true}
	cfg := w.cfg
	cfg.Hub, cfg.Grants, cfg.Policy = w.broker, w.signer, policy
	a, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	port := a.ConnectPort()
	completing := func(b managed.StagingBinding, generation string) {
		t.Helper()
		if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', action='activate', generation=$1, accepted_user='u1' WHERE workspace_id=$2 AND id=$3`, generation, string(w.wsp), b.Session); err != nil {
			t.Fatal(err)
		}
	}
	activated := func(b managed.StagingBinding, generation uint64, status string) managed.StagingAction {
		w.broker.result = &brokerv1.StagingResult{Session: b.Session, Generation: generation, Status: status, Connection: string(first.Connection), Reconnected: b.Connection != first.Connection, Account: &brokerv1.StagingAccount{Id: "42", Label: "Account"}}
		return managed.StagingAction{Op: grant.OpStagingActivate, Binding: b, Generation: generation}
	}
	completing(first, "1")
	if _, err = port.Action(w.ctx, w.wsp, activated(first, 1, "activated")); err == nil {
		t.Fatal("first activation ignored policy failure")
	}
	second := first
	second.Session, second.Connection = ids.New(ids.PrefixConnectSession), core.ConnectionID(ids.New(ids.PrefixConnection))
	w.q(func(q *store.Queries) error {
		if err := port.Prepare(w.ctx, q, w.wsp, &second); err != nil {
			return err
		}
		raw, err := json.Marshal(second)
		if err != nil {
			return err
		}
		return q.ConnectSessionInsert(w.ctx, store.ConnectSessionInsertParams{WorkspaceID: string(w.wsp), ID: second.Session, AppID: "app_product", UserID: string(w.owner), ExternalUser: "u1", Connector: second.Connector, Binding: raw, Deadline: w.clock.Now().Add(10 * time.Minute), CreatedAt: w.clock.Now(), Epoch: 7, Narrowings: 3, LinkHash: []byte{1}, PrivateEnc: []byte{1}, PrivateWdek: []byte{1}, PrivateKref: "test"})
	})
	w.binding = second
	beginPortProposal(t, w)
	// The test registry has only major 1. This stored attempt stands for one made when major 2 was available.
	second.Major = 2
	raw, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if err = storetest.Exec(t, w.db, `UPDATE connect_sessions SET binding=$1 WHERE workspace_id=$2 AND id=$3`, raw, string(w.wsp), second.Session); err != nil {
		t.Fatal(err)
	}
	if err = storetest.Exec(t, w.db, `UPDATE connections SET connector_major=2 WHERE workspace_id=$1 AND id=$2`, string(w.wsp), string(second.Connection)); err != nil {
		t.Fatal(err)
	}
	completing(second, "2")
	if _, err = port.Action(w.ctx, w.wsp, activated(second, 2, "activated")); err == nil {
		t.Fatal("canonical activation bypassed the failed policy write")
	}
	if c := w.connection(string(first.Connection)); c.Status != "pending" || c.AccountID != nil {
		t.Fatal("canonical account published before policy")
	}
	policy.fail = false
	result, err := port.Action(w.ctx, w.wsp, activated(second, 2, "activated"))
	if err != nil {
		t.Fatal(err)
	}
	label := w.connection(string(first.Connection)).Label
	locks := w.policy.DefaultLocks[label]
	if len(locks) != 1 || locks[0].Scope["mailbox"] != "*" || len(locks[0].NeverPass) != 3 {
		t.Fatal("canonical target has no default locks")
	}
	if _, ok := w.policy.DefaultLocks[w.connection(string(second.Connection)).Label]; ok {
		t.Fatal("unused second proposal got a policy entry")
	}
	w.q(func(q *store.Queries) error { return port.Activated(w.ctx, q, w.wsp, second, result) })
	if c := w.connection(string(first.Connection)); c.Status != "active" || c.AccountID == nil {
		t.Fatal("initialized canonical target was not published")
	}
	before, err := w.policy.Active(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	// An already published target keeps the owner's settings, even if a fresh policy write would now fail.
	policy.fail = true
	a, err = admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err = a.ConnectPort().Action(w.ctx, w.wsp, activated(first, 1, "activated"))
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error { return a.ConnectPort().Activated(w.ctx, q, w.wsp, first, result) })
	after, err := w.policy.Active(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if before.Version != after.Version {
		t.Fatal("first attempt rewrote the canonical account's policy")
	}
}

// A published canonical account keeps its settings even when its major is no longer in this gateway's registry.
// A cancelled attempt can still retrieve its durable activation receipt without requiring that old manifest.
func TestConnectPortPublishedCanonicalTargetMayUseAnotherMajor(t *testing.T) {
	w := newPortWorldFor(t, "google")
	beginPortProposal(t, w)
	target := w.binding
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', action='activate', generation='1', accepted_user='u1' WHERE workspace_id=$1 AND id=$2`, string(w.wsp), target.Session); err != nil {
		t.Fatal(err)
	}
	w.broker.result = &brokerv1.StagingResult{Session: target.Session, Generation: 1, Status: "activated", Connection: string(target.Connection), Account: &brokerv1.StagingAccount{Id: "42", Label: "Account"}}
	result, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingActivate, Binding: target, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, target, result) })
	// The canonical record can belong to another major without changing its account or policy identity.
	if err = storetest.Exec(t, w.db, `UPDATE connections SET connector_major=2 WHERE workspace_id=$1 AND id=$2`, string(w.wsp), string(target.Connection)); err != nil {
		t.Fatal(err)
	}
	next := target
	next.Session, next.Connection = ids.New(ids.PrefixConnectSession), core.ConnectionID(ids.New(ids.PrefixConnection))
	w.q(func(q *store.Queries) error {
		if err := w.port.Prepare(w.ctx, q, w.wsp, &next); err != nil {
			return err
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		return q.ConnectSessionInsert(w.ctx, store.ConnectSessionInsertParams{WorkspaceID: string(w.wsp), ID: next.Session, AppID: "app_product", UserID: string(w.owner), ExternalUser: "u1", Connector: next.Connector, Binding: raw, Deadline: w.clock.Now().Add(10 * time.Minute), CreatedAt: w.clock.Now(), Epoch: 7, Narrowings: 3, LinkHash: []byte{1}, PrivateEnc: []byte{1}, PrivateWdek: []byte{1}, PrivateKref: "test"})
	})
	w.binding = next
	beginPortProposal(t, w)
	if err = storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', action='activate', generation='2', accepted_user='u1' WHERE workspace_id=$1 AND id=$2`, string(w.wsp), next.Session); err != nil {
		t.Fatal(err)
	}
	before, err := w.policy.Active(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	w.broker.result = &brokerv1.StagingResult{Session: next.Session, Generation: 2, Status: "activated", Connection: string(target.Connection), Reconnected: true, Account: &brokerv1.StagingAccount{Id: "42", Label: "Account"}}
	result, err = w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingActivate, Binding: next, Generation: 2})
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, next, result) })
	if err = storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='cancelled', ended_at=$1, action='drop' WHERE workspace_id=$2 AND id=$3`, w.clock.Now(), string(w.wsp), next.Session); err != nil {
		t.Fatal(err)
	}
	w.broker.result.Status = "already_activated"
	if _, err = w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingDrop, Binding: next, Generation: 2}); err != nil {
		t.Fatal(err)
	}
	after, err := w.policy.Active(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if before.Version != after.Version {
		t.Fatal("another-major reconnect or cancel changed the published target's policy")
	}
	if c := w.connection(string(target.Connection)); c.Status != "active" || c.ConnectorMajor != 2 {
		t.Fatal("canonical target changed")
	}
}

// The provider's rule about agents goes with an offer exactly while the host hasn't stated that the app is marked for them.
func TestConnectPortOffersSayWhetherTheAppIsForAgents(t *testing.T) {
	w := newPortWorldFor(t, "google", "oauth_app")
	for _, forAgents := range []bool{false, true} {
		if err := storetest.Exec(t, w.db, `INSERT INTO broker_consents (workspace_id, broker_id, run, number, sign_ins) SELECT workspace_id, id, runs, 1, $3::jsonb FROM brokers WHERE workspace_id = $1 AND id = $2
			ON CONFLICT (workspace_id, broker_id) DO UPDATE SET sign_ins = excluded.sign_ins`, string(w.wsp), string(w.broker.brk),
			`{"offers":[{"connector":"google","major":1,"authorization":"oauth_app","app":"shared","forAgents":`+strconv.FormatBool(forAgents)+`}]}`); err != nil {
			t.Fatal(err)
		}
		got, err := w.port.Offers(w.ctx, w.wsp)
		if err != nil || len(got.List) != 1 || got.List[0].ForAgents != forAgents || (got.List[0].AgentRule == nil) != forAgents {
			t.Errorf("for agents %t: %+v, %v", forAgents, got, err)
		}
	}
}

// A product sees which accounts have to be connected again for the sake of agents: those from before the host's statement, once
// it is made, and no others.
func TestManagedConnectionsSayWhoHasToSignInAgain(t *testing.T) {
	w := newPortWorldFor(t, "google", "oauth_app")
	beginPortProposal(t, w)
	con := w.binding.Connection
	if err := storetest.Exec(t, w.db, `UPDATE connections SET status = 'active', account_id = '1234' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(con)); err != nil {
		t.Fatal(err)
	}
	signedIn, known := false, true
	cfg := w.cfg
	cfg.AgentRules = func(_ context.Context, _ core.WorkspaceID, cons ...core.ConnectionID) (map[core.ConnectionID]catalog.AgentRule, error) {
		return map[core.ConnectionID]catalog.AgentRule{cons[0]: {Server: &manifest.MCP{}, SignedIn: signedIn, Known: known}}, nil
	}
	a, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ stated, signedIn, known, want bool }{
		"from before":               {stated: true, known: true, want: true},
		"the host hasn't stated it": {known: true},
		"signed in since":           {stated: true, signedIn: true, known: true},
		"not known yet":             {stated: true},
	} {
		if err := storetest.Exec(t, w.db, `INSERT INTO broker_consents (workspace_id, broker_id, run, number, sign_ins) SELECT workspace_id, id, runs, 1, $3::jsonb FROM brokers WHERE workspace_id = $1 AND id = $2
			ON CONFLICT (workspace_id, broker_id) DO UPDATE SET sign_ins = excluded.sign_ins`, string(w.wsp), string(w.broker.brk),
			`{"offers":[{"connector":"google","major":1,"authorization":"oauth_app","app":"shared","forAgents":`+strconv.FormatBool(c.stated)+`}]}`); err != nil {
			t.Fatal(err)
		}
		signedIn, known = c.signedIn, c.known
		if got, err := a.ManagedConnection(w.ctx, w.wsp, con); err != nil || got.State != core.ManagedActive || got.AgentsNeedSignIn != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}
