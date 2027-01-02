package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
	"viakelso.com/kelso/conformance/testkit/canary"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

type stagedBroker struct {
	*fakeBroker
	result  *brokerv1.StagingResult
	refusal string
	lost    bool
	sealed  bool // it takes a secret that a browser sealed
}

func (b *stagedBroker) StagingProtocol(core.WorkspaceID, core.BrokerID) uint32 { return 1 }
func (b *stagedBroker) SealedStagingProtocol(core.WorkspaceID, core.BrokerID) uint32 {
	if b.sealed {
		return 1
	}
	return 0
}
func (b *stagedBroker) RetireGeneration(context.Context, *store.Queries, core.WorkspaceID, core.BrokerID, string, string, uint64) error {
	return nil
}
func (b *stagedBroker) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	g, err := grant.Verify(req.Exec.Grant, b.ks)
	if err != nil {
		return core.ExecResult{}, err
	}
	if err = grant.CheckClaims(g, grant.Expect{Audience: string(b.brk), Workspace: string(b.wsp), Now: b.now(), Boot: b.now().Add(-time.Hour)}); err != nil {
		return core.ExecResult{}, err
	}
	if _, err = stagingwire.Match(g, req.Exec.GetCredential()); err != nil {
		return core.ExecResult{}, err
	}
	b.grants = append(b.grants, g)
	b.actions = append(b.actions, req.Exec.GetCredential())
	if b.lost {
		b.lost = false
		return core.ExecResult{}, errors.New("lost answer")
	}
	if b.refusal != "" {
		return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: b.refusal}}, nil
	}
	return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Staging: b.result}}, nil
}

type checkedSigner struct {
	signer
	stopped     bool
	destructive bool
	by          core.Principal
}

func (s *checkedSigner) GrantSigner(ctx context.Context, _ core.WorkspaceID, by core.Principal) (grant.Signer, error) {
	s.by = by
	s.destructive = core.IsDestroying(ctx)
	if !s.destructive && s.stopped {
		return nil, errors.New("stopped")
	}
	if !s.destructive {
		if j := core.JudgeFrom(ctx); j != nil {
			if err := j.May(ctx); err != nil {
				return nil, err
			}
		}
	}
	return s.signer, nil
}

type portWorld struct {
	*world
	port    managed.ConnectPort
	broker  *stagedBroker
	signer  *checkedSigner
	binding managed.StagingBinding
}

func newPortWorld(t *testing.T) *portWorld { return newPortWorldFor(t, "github") }

func newPortWorldFor(t *testing.T, connector string, authorization ...string) *portWorld {
	t.Helper()
	w := newWorld(t)
	storetest.ManagingApp(t, w.db, "app_product")
	storetest.Manage(t, w.db, string(w.wsp), "app_product")
	cfg := w.cfg
	broker := &stagedBroker{fakeBroker: w.broker}
	sig := &checkedSigner{signer: cfg.Grants.(signer)}
	cfg.Hub = broker
	cfg.Grants = sig
	a, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := managed.StagingBinding{Session: ids.New(ids.PrefixConnectSession), Connection: core.ConnectionID(ids.New(ids.PrefixConnection)), Slot: "default", Owner: core.UserID(w.owner), Authorization: strings.Join(authorization, ""), Connector: connector, Major: 1, Scopes: []string{}}
	p := a.ConnectPort()
	w.q(func(q *store.Queries) error {
		if err := q.StoreStandingAdd(w.ctx, string(w.wsp), string(w.broker.brk), false); err != nil {
			return err
		}
		if _, err := p.Prepare(w.ctx, q, w.wsp, &b); err != nil {
			return err
		}
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		return q.ConnectSessionInsert(w.ctx, store.ConnectSessionInsertParams{WorkspaceID: string(w.wsp), ID: b.Session, AppID: "app_product", UserID: string(w.owner), ExternalUser: "u1", Connector: connector, Binding: raw, Deadline: w.clock.Now().Add(10 * time.Minute), CreatedAt: w.clock.Now(), Epoch: 7, Narrowings: 3, LinkHash: []byte{1}, PrivateEnc: []byte{1}, PrivateWdek: []byte{1}, PrivateKref: "test"})
	})
	if err = storetest.Exec(t, w.db, `UPDATE users SET external_id = 'u1' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.owner)); err != nil {
		t.Fatal(err)
	}
	return &portWorld{w, p, broker, sig, b}
}

// A broker report can arrive before acceptance. Pending proposals remain private, and a failed completion publishes nothing.
func TestConnectPortPublishesOnlyAcceptedAccounts(t *testing.T) {
	w := newPortWorld(t)
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state = 'started', action = 'begin' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	state := string(w.binding.Broker) + "." + string(w.binding.Connection) + "." + canary.New("connect-state")
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "begun", Connection: string(w.binding.Connection), Oauth: &brokerv1.CredentialResult{State: state, AuthorizeUrl: "https://auth.fakes.test/authorize?state=" + url.QueryEscape(state)}}
	if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}); err != nil {
		t.Fatal(err)
	}
	result := managed.StagingResult{Session: w.binding.Session, Generation: 1, Status: "activated", Connection: w.binding.Connection, Account: &managed.StagingAccount{ID: "42", Host: "api.github.com", Label: "Octocat"}}
	visible := func(want int) {
		t.Helper()
		w.q(func(q *store.Queries) error {
			rows, err := q.ManagedConnections(w.ctx, store.ManagedConnectionsParams{WorkspaceID: string(w.wsp), Lim: 100})
			if len(rows) != want {
				t.Errorf("visible accounts = %d, want %d", len(rows), want)
			}
			return err
		})
	}
	if err := storetest.Exec(t, w.db, `UPDATE connections SET account_id = '42' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	visible(0)
	rollback := errors.New("last commit failed")
	err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if err := w.port.Activated(w.ctx, q, w.wsp, w.binding, result); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	visible(0)
	// The broker can disable the record after its activation answer, before the gateway's completion transaction.
	rec := w.broker.records[string(w.binding.Connection)]
	active, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Status = brokerlocal.StatusDisabled
	disabled, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err = storetest.Exec(t, w.db, `UPDATE connections SET record = $1, record_digest = sha256($1) WHERE workspace_id = $2 AND id = $3`, disabled, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	if err = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, w.binding, result) }); err == nil {
		t.Fatal("disabled broker record was activated")
	}
	visible(0)
	if err = storetest.Exec(t, w.db, `UPDATE connections SET record = $1, record_digest = sha256($1) WHERE workspace_id = $2 AND id = $3`, active, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, w.binding, result) })
	visible(1)
	result.Connection = core.ConnectionID(ids.New(ids.PrefixConnection))
	if err = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, w.binding, result) }); err == nil {
		t.Fatal("accepted an unknown canonical connection")
	}
}

// Only the already-recorded cleanup action may use the destructive signer after live sign-in authority ends.
func TestConnectPortUnknownDropUsesOnlyItsStoredBinding(t *testing.T) {
	w := newPortWorld(t)
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state = 'cancelled', ended_at = $1, action = 'drop' WHERE workspace_id = $2 AND id = $3`, w.clock.Now(), string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(t, w.db, `UPDATE users SET status = 'deleted' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.owner)); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(t, w.db, `DELETE FROM connections WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	w.signer.stopped = true
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 5, Status: "dropped", Code: "cancelled", Connection: string(w.binding.Connection)}
	action := managed.StagingAction{Op: grant.OpStagingDrop, Binding: w.binding}
	got, err := w.port.Action(w.ctx, w.wsp, action)
	if err != nil || got.Status != "dropped" || got.Generation != 5 {
		t.Fatalf("cleanup = %s/%d, error %v", got.Status, got.Generation, err)
	}
	w.q(func(q *store.Queries) error {
		rows, e := q.StoreStandingGet(w.ctx, string(w.wsp))
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0].Highest != 5 {
			t.Fatal("resolved drop number was not remembered")
		}
		orders, e := q.CredentialOrders(w.ctx, string(w.wsp))
		if e != nil {
			return e
		}
		if len(orders) != 0 {
			t.Fatal("dropping a stage ordered its older live credential destroyed")
		}
		return nil
	})
	if !w.signer.destructive || w.signer.by.ManagedEpoch != 7 || w.signer.by.ManagedNarrowings != 3 || w.signer.by.App != "app_product" {
		t.Fatal("cleanup lost its original actor or destructive purpose")
	}
	if len(w.broker.actions) != 1 || w.broker.actions[0].Staging.Generation != 0 {
		t.Fatal("unknown-number drop was not used")
	}
	action.Op = grant.OpStagingBegin
	if _, err = w.port.Action(w.ctx, w.wsp, action); err == nil {
		t.Fatal("cancelled session began a fresh sign-in")
	}
	action.Op = grant.OpStagingDrop
	action.Binding.Scopes = []string{"another"}
	if _, err = w.port.Action(w.ctx, w.wsp, action); err == nil {
		t.Fatal("changed original scopes reached cleanup")
	}
	if len(w.broker.actions) != 1 {
		t.Fatal("refused actions reached the broker")
	}
}

// A claimed action must be checked again against the current owner and manager before any signed credential action leaves.
func TestConnectPortRechecksTheUserAndManager(t *testing.T) {
	for _, kind := range []string{"user removed", "manager changed", "destructive context"} {
		t.Run(kind, func(t *testing.T) {
			w := newPortWorld(t)
			if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state = 'started', action = 'begin' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), w.binding.Session); err != nil {
				t.Fatal(err)
			}
			ctx := w.ctx
			switch kind {
			case "user removed":
				if err := storetest.Exec(t, w.db, `UPDATE users SET status = 'deleted' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.owner)); err != nil {
					t.Fatal(err)
				}
			case "manager changed":
				if err := storetest.Exec(t, w.db, `UPDATE workspace_manager SET app_id = 'app_other' WHERE workspace_id = $1`, string(w.wsp)); err != nil {
					t.Fatal(err)
				}
			case "destructive context":
				ctx = core.WithDestroying(ctx)
			}
			if _, err := w.port.Action(ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}); err == nil {
				t.Fatal("ended authority reached sign-in")
			}
			if len(w.broker.actions) != 0 {
				t.Fatal("a refused sign-in reached the broker")
			}
		})
	}
}

// An accepted activation must recover the broker's durable decision after its deadline and a gateway restart.
// A new grant repeats the same binding and positive generation; it gives no new deadline to the broker.
func TestConnectPortRecoversAcceptedActivationAfterDeadline(t *testing.T) {
	for _, status := range []string{"activated", "expired"} {
		t.Run(status, func(t *testing.T) {
			w := newPortWorld(t)
			deadline := w.clock.Now().Add(5 * time.Minute).Truncate(time.Microsecond)
			if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', accepted_user='u1', generation='1', action='activate', deadline=$1 WHERE workspace_id=$2 AND id=$3`, deadline, string(w.wsp), w.binding.Session); err != nil {
				t.Fatal(err)
			}
			w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: status, Connection: string(w.binding.Connection)}
			if status == "activated" {
				w.broker.result.Account = &brokerv1.StagingAccount{Id: "42", Label: "Octocat"}
			}
			a := managed.StagingAction{Op: grant.OpStagingActivate, Binding: w.binding, Generation: 1}
			w.broker.lost = true
			if _, err := w.port.Action(w.ctx, w.wsp, a); err == nil {
				t.Fatal("the lost answer was reported as received")
			}
			w.clock.Advance(6 * time.Minute)
			cfg := w.cfg
			cfg.Hub, cfg.Grants = w.broker, w.signer
			restarted, err := admin.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := restarted.ConnectPort().Action(w.ctx, w.wsp, a)
			if err != nil {
				t.Fatal("accepted activation cannot recover its decision:", err)
			}
			if result.Status != status || result.Generation != 1 || result.Connection != w.binding.Connection {
				t.Fatalf("different decision: %+v", result)
			}
			if len(w.broker.actions) != 2 || !reflect.DeepEqual(w.broker.actions[0], w.broker.actions[1]) {
				t.Fatal("the retry changed its staging authority")
			}
			w.q(func(q *store.Queries) error {
				r, err := q.ConnectSessionGet(w.ctx, string(w.wsp), w.binding.Session)
				if !r.Deadline.Equal(deadline) {
					t.Error("the retry renewed the gateway deadline")
				}
				return err
			})
		})
	}
}

// A pool whose host lets new accounts only be read cuts what the gateway asks for, and the broker then compares with what it kept.
// The product is told all the same that the account may do less, when it is connected and in the list.
func TestConnectPortSaysThatTheHostAllowsLess(t *testing.T) {
	open := brokerlocal.DefaultCreationCap()
	brokerlocal.AllowChanges(&open)
	open.Files = brokerlocal.TierAllow
	sized := func(n uint64) *brokerlocal.Ceiling { c := open; c.MaxFileBytes = &n; return &c }
	for name, c := range map[string]struct {
		limit   *brokerlocal.Ceiling
		limited bool
	}{"read only": {nil, true}, "changes allowed": {&open, false},
		"files as large as the connector allows": {sized(manifest.DefaultMaxBytes), false}, "smaller files": {sized(1 << 20), true}} {
		t.Run(name, func(t *testing.T) {
			w := newPortWorld(t)
			w.broker.creationCap = c.limit
			if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state = 'started', action = 'begin' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), w.binding.Session); err != nil {
				t.Fatal(err)
			}
			state := string(w.binding.Broker) + "." + string(w.binding.Connection) + "." + canary.New("connect-state")
			w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "begun", Connection: string(w.binding.Connection), Oauth: &brokerv1.CredentialResult{State: state, AuthorizeUrl: "https://auth.fakes.test/authorize?state=" + url.QueryEscape(state)}}
			if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}); err != nil {
				t.Fatal(err)
			}
			if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='completing', accepted_user='u1', generation='1', action='activate' WHERE workspace_id=$1 AND id=$2`, string(w.wsp), w.binding.Session); err != nil {
				t.Fatal(err)
			}
			w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "activated", Connection: string(w.binding.Connection), Account: &brokerv1.StagingAccount{Id: "42", Label: "Octocat"}}
			got, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingActivate, Binding: w.binding, Generation: 1})
			if err != nil {
				t.Fatal(err)
			}
			if got.Limited != c.limited {
				t.Errorf("the session says limited %t, want %t", got.Limited, c.limited)
			}
			w.q(func(q *store.Queries) error { return w.port.Activated(w.ctx, q, w.wsp, w.binding, got) })
			if v := w.managed(w.binding.Connection); v.Limited != c.limited {
				t.Errorf("the list says limited %t, want %t", v.Limited, c.limited)
			}
		})
	}
}
