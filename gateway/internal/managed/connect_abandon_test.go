package managed_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/managed"
)

// A settled attempt frees only its unused proposal, clears its unaccepted account, and leaves durable broker debt.
func TestConnectSettledProposalIsAbandoned(t *testing.T) {
	for _, ending := range []string{"cancel", "expiry", "refusal", "reconnect"} {
		t.Run(ending, func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			cookie, state := w.start(s)
			con := w.fix.Scalar(`SELECT binding ->> 'connection' FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID).(string)
			w.fix.Exec(`UPDATE connections SET account_id='unaccepted', account_label='unaccepted', account_context='unaccepted', account_id_steady=true, steady_account_id='unaccepted' WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), con)
			switch ending {
			case "cancel":
				if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID); err != nil {
					t.Fatal(err)
				}
				w.run(s.ID)
			case "expiry":
				w.clock.Advance(11 * time.Minute)
				if err := w.engine.Round(t.Context(), w.workspace.ID); err != nil {
					t.Fatal(err)
				}
			case "refusal":
				w.pool.answer = func(v *managed.StagingResult) {
					v.Status, v.Code, v.FailureClass = "dropped", "probe_failed", "rejected"
				}
				if err := w.engine.Callback(t.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("callback"), "", ""); err != nil {
					t.Fatal(err)
				}
				w.run(s.ID)
			case "reconnect":
				code := w.stage(s, cookie, state)
				canonical := w.fix.Scalar(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, owner_user_id, broker_group_id, status, origin) SELECT workspace_id, 'con_'||repeat('a',26), 'live', connector, connector_major, scope, owner_user_id, broker_group_id, 'active', origin FROM connections WHERE workspace_id=$1 AND id=$2 RETURNING id`, string(w.workspace.ID), con).(string)
				w.pool.answer = func(v *managed.StagingResult) {
					if v.Status == "activated" {
						v.Connection = core.ConnectionID(canonical)
						v.Reconnected = true
					}
				}
				if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
					t.Fatal(err)
				}
				w.run(s.ID)
				if got := w.fix.Scalar(`SELECT status FROM connections WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), canonical); got != "active" {
					t.Fatalf("canonical connection changed: %v", got)
				}
			}
			if got := w.fix.Scalar(`SELECT status || '/' || label FROM connections WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), con); got != "removed/"+con {
				t.Fatalf("unused proposal: %v", got)
			}
			if got := w.fix.Scalar(`SELECT account_id IS NULL AND account_label IS NULL AND account_context IS NULL AND account_id_steady IS NULL AND steady_account_id IS NULL AND stops=1 AND end_stop=0 FROM connections WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), con); got != true {
				t.Fatal("proposal metadata or keeper debt was not settled")
			}
			w.clock.Advance(8 * 24 * time.Hour)
			if err := w.engine.Round(t.Context(), w.workspace.ID); err != nil {
				t.Fatal(err)
			}
			if got := w.fix.Scalar(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID); got != int64(0) {
				t.Fatal("settled session was not pruned")
			}
			if got := w.fix.Scalar(`SELECT stops=1 AND end_stop=0 FROM connections WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), con); got != true {
				t.Fatal("pruning lost broker cleanup")
			}
		})
	}
}

// Start only prepares the gateway proposal. If no begin was claimed, cancellation and expiry need no broker round.
func TestConnectUnsentProposalIsAbandonedImmediately(t *testing.T) {
	for _, ending := range []string{"cancel", "expiry", "restore"} {
		t.Run(ending, func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			u, err := url.Parse(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			link := u.Path[strings.LastIndex(u.Path, "/")+1:]
			if err = w.engine.Start(t.Context(), w.workspace.ID, s.ID, link, browserCookie()); err != nil {
				t.Fatal(err)
			}
			switch ending {
			case "restore":
				if _, err = managed.EndConnectSessionsForRestore(t.Context(), w.st, []core.WorkspaceID{w.workspace.ID}); err == nil {
					err = w.engine.Round(t.Context(), w.workspace.ID)
				}
			case "expiry":
				w.clock.Advance(11 * time.Minute)
				err = w.engine.Round(t.Context(), w.workspace.ID)
			default:
				_, err = w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := w.fix.Scalar(`SELECT c.status='removed' AND c.label=c.id AND c.stops=0 AND c.end_stop IS NULL FROM connections c JOIN connect_sessions s ON c.workspace_id=s.workspace_id AND c.id=s.binding->>'connection' WHERE s.workspace_id=$1 AND s.id=$2`, string(w.workspace.ID), s.ID); got != true {
				t.Fatal("unsent proposal was not abandoned without broker debt")
			}
			if len(w.pool.calls) != 0 {
				t.Fatal("an unsent attempt contacted the broker")
			}
		})
	}
}

// A late activation after access ended is retired and its unpublished proposal follows ordinary abandonment.
func TestConnectLateActivationAbandonsOnlyUnacceptedProposal(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	w.pool.blocked = func(a managed.StagingAction) {
		if a.Op == "staging.activate" {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- w.engine.Run(t.Context(), w.workspace.ID, s.ID) }()
	<-entered
	if _, err := w.reg.Stop(t.Context(), w.by.App); err != nil {
		close(release)
		if runErr := <-done; runErr != nil {
			t.Log(runErr)
		}
		t.Fatal(err)
	}
	if err := w.engine.Round(t.Context(), w.workspace.ID); err != nil {
		close(release)
		if runErr := <-done; runErr != nil {
			t.Log(runErr)
		}
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.pool.retired != 1 {
		t.Fatal("late credential was not retired")
	}
	if got := w.fix.Scalar(`SELECT c.status='removed' AND c.label=c.id AND c.stops=1 AND c.end_stop=0 AND s.state='cancelled' AND s.action='' FROM connections c JOIN connect_sessions s ON c.workspace_id=s.workspace_id AND c.id=s.binding->>'connection' WHERE s.workspace_id=$1 AND s.id=$2`, string(w.workspace.ID), s.ID); got != true {
		t.Fatal("late activation left an unpublished proposal behind")
	}
}

// The broker's refusal of access that can't be renewed is final and keeps its own reason: as an error of kelso it would tell the
// product nothing, and the person could only run into it again.
func TestConnectKeepsTheReasonOfAccessWithoutRenewal(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	w.pool.answer = func(v *managed.StagingResult) {
		v.Status, v.Code, v.Account = "dropped", "refresh_required", nil
	}
	if err := w.engine.Callback(t.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("callback"), "", ""); err != nil {
		t.Fatal(err)
	}
	w.run(s.ID)
	if got := w.get(s.ID); got.State != "failed" || got.Reason != "refresh_required" || got.Connection != nil {
		t.Fatalf("ended %s %s", got.State, got.Reason)
	}
}
