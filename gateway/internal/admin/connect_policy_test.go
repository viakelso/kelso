package admin_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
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
