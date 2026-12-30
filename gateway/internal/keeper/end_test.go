package keeper_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
)

// endWorld is a keeper whose items' services answer by fail.
type endWorld struct {
	k        *keeper.Keeper
	s        *items
	r        *renewer
	n        *notices
	clk      *clock.Fake
	away     bool // the broker
	gone     bool // it was revoked
	finished []core.ConnectionID
	audited  []map[string]any
	fail     map[string]error // by item; not_found from the connector counts as executed
}

func newEndWorld(t *testing.T, ids ...string) *endWorld {
	t.Helper()
	w := &endWorld{clk: clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)), n: &notices{}, fail: map[string]error{},
		s: &items{rows: map[string]*store.KeptItem{}}}
	acts := w.clk.Now().Add(100 * 24 * time.Hour)
	for _, id := range ids {
		it := item(id, acts.Add(-7*24*time.Hour), nil)
		it.ActsAt = &acts
		w.s.rows[key(*it)] = it
	}
	w.r = &renewer{s: w.s, released: map[string]string{}, outcome: func(rn pipeline.Renewal) (bool, error) {
		return true, w.fail[rn.Item]
	}}
	var err error
	w.k, err = keeper.New(keeper.Config{Items: w.s, Renewer: w.r, Lineage: lineage{}, Notifier: w.n, Clock: w.clk,
		Reachable: func(context.Context, core.WorkspaceID, core.ConnectionID) keeper.Reach {
			switch {
			case w.gone:
				return keeper.Gone
			case w.away:
				return keeper.Away
			}
			return keeper.Here
		},
		Audit: func(_ context.Context, e core.AuditEntry) error { w.audited = append(w.audited, e.Fields); return nil },
		Finished: func(_ context.Context, _ core.WorkspaceID, con core.ConnectionID) {
			w.finished = append(w.finished, con)
		}})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

var limits = keeper.Limits{Time: 10 * time.Second, Items: 50}

func (w *endWorld) end(t *testing.T, lim keeper.Limits) core.KeptEnded {
	t.Helper()
	res, err := w.k.End(t.Context(), wsp, []core.ConnectionID{"con_a"}, lim)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (w *endWorld) sweep(t *testing.T) {
	t.Helper()
	if _, err := w.k.Sweep(t.Context(), wsp); err != nil {
		t.Fatal(err)
	}
}

// left is what an answer says is left, sorted: "Q1 code" with a + while it is retried.
func left(r core.KeptEnded) string {
	var out []string
	for _, l := range r.Left {
		s := l.Item + " " + l.Code
		if l.Retrying {
			s += "+"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// Ending the items of a connection: each is ended at the service, as the keeper under its creator's root, though none is
// due to be renewed; what fails for good is named and dropped, what may still work is named and retried, and one of
// another connection isn't touched.
func TestEnd(t *testing.T) {
	w := newEndWorld(t, "Q1", "Q2", "QBUSY", "QFORBIDDEN", "QGONE", "QMINE")
	other := item("QOTHER", w.clk.Now().Add(time.Hour), nil)
	other.ConnectionID = "con_b"
	w.s.rows[key(*other)] = other
	w.fail["QBUSY"] = kelso.New(problem.Transient, "")
	w.fail["QFORBIDDEN"] = kelso.New(problem.SourceForbidden, "")
	w.fail["QGONE"] = &kelso.Error{Code: problem.NotFound, Err: &kit.CallError{Code: problem.NotFound}}
	w.r.released["QMINE"] = "rescheduled"
	res := w.end(t, limits)
	if res.Ended != 2 || left(res) != "QBUSY transient+, QFORBIDDEN source_forbidden, QMINE rescheduled" || !res.Retrying("con_a") || res.Retrying("con_b") {
		t.Fatalf("ended %d, left %s", res.Ended, left(res))
	}
	if l := res.Left[0]; l.Channel != "C1" || l.Op != "slack.draft.renew" || !l.ActsAt.Equal(w.clk.Now().Add(100*24*time.Hour)) {
		t.Errorf("what is left: %+v", l)
	}
	for _, rn := range w.r.got {
		if rn.Principal.ID != keeper.PrincipalID || rn.Principal.Root() != "usr_owner" {
			t.Errorf("%s ended by %+v", rn.Item, rn.Principal)
		}
	}
	if len(w.s.rows) != 2 || w.s.rows[key(*other)].EndingSince != nil {
		t.Errorf("rows left: %v", w.s.rows)
	}
	if len(w.audited) != 1 || w.audited[0]["deleted"] != 2 || w.audited[0]["left"] != 2 || w.audited[0]["connection"] != "con_a" {
		t.Errorf("audited %v", w.audited)
	}
	if len(w.n.got) != 0 {
		t.Errorf("a run whose answer names them sent notices: %v", w.n.got)
	}

	// The sweep goes on with the one that is retried, then says that the broker can be told.
	w.sweep(t)
	if len(w.finished) != 0 || len(w.r.ended) != 6 {
		t.Fatalf("retried at once: %v, finished %v", w.r.ended, w.finished)
	}
	delete(w.fail, "QBUSY")
	w.clk.Advance(time.Minute)
	w.sweep(t)
	if !slices.Equal(w.finished, []core.ConnectionID{"con_a"}) || len(w.s.rows) != 1 || len(w.n.got) != 0 {
		t.Fatalf("finished %v, rows %v, notices %v", w.finished, w.s.rows, w.n.got)
	}
}

// What keeps failing is given up some minutes after the first try, so that the broker is told in the end: then it is
// dropped, and somebody who can delete it at the service is told.
func TestEndGivesUp(t *testing.T) {
	w := newEndWorld(t, "Q1")
	w.fail["Q1"] = kelso.New(problem.Transient, "")
	if res := w.end(t, limits); left(res) != "Q1 transient+" {
		t.Fatal(left(res))
	}
	minutes := 0
	for ; len(w.finished) == 0 && minutes < 60; minutes++ {
		w.clk.Advance(time.Minute)
		w.sweep(t)
	}
	if minutes != 10 || len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left transient"}) {
		t.Errorf("after %d minutes: rows %v, notices %v", minutes, w.s.rows, w.n.got)
	}
}

// While the broker is away nothing is asked of it and nothing is given up, however long that lasts; when it is back,
// the items are ended, and a failure then has its full time again.
func TestEndBrokerAway(t *testing.T) {
	w := newEndWorld(t, "Q1", "Q2")
	w.away = true
	if res := w.end(t, limits); left(res) != "Q1 broker_unavailable+, Q2 broker_unavailable+" || len(w.r.ended) != 0 {
		t.Fatalf("%s; asked %v", left(res), w.r.ended)
	}
	w.clk.Advance(3 * 24 * time.Hour)
	w.sweep(t)
	if len(w.s.rows) != 2 || len(w.finished) != 0 || len(w.n.got) != 0 {
		t.Fatalf("given up while the broker is away: rows %v, notices %v", w.s.rows, w.n.got)
	}
	w.away, w.fail["Q2"] = false, kelso.New(problem.Transient, "")
	w.clk.Advance(time.Minute)
	w.sweep(t)
	if w.s.rows["con_a/slack.draft.renew/Q1"] != nil || w.s.rows["con_a/slack.draft.renew/Q2"] == nil || len(w.finished) != 0 {
		t.Fatalf("the broker is back: rows %v, finished %v", w.s.rows, w.finished)
	}
	// An item whose time came while the broker was away has posted: named, not tried for ever.
	w.away = true
	w.clk.Advance(100 * 24 * time.Hour)
	w.sweep(t)
	if len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q2 left acted"}) {
		t.Fatalf("past its time: rows %v, notices %v", w.s.rows, w.n.got)
	}
}

// While the broker stays away, nobody hears of an item until two days before the service acts on it: then its ending is
// given up and it is named, in time for a person to end it there. A revoked broker never comes back: named at once.
func TestEndBrokerStaysAway(t *testing.T) {
	w := newEndWorld(t, "Q1")
	w.away = true
	w.end(t, limits)
	w.clk.Advance((100*24 - 49) * time.Hour)
	w.sweep(t)
	if len(w.s.rows) != 1 || len(w.n.got) != 0 {
		t.Fatalf("49 hours before: rows %v, notices %v", w.s.rows, w.n.got)
	}
	w.clk.Advance(time.Hour)
	w.sweep(t)
	if len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left broker_unavailable"}) || len(w.finished) != 1 {
		t.Fatalf("48 hours before: rows %v, notices %v, finished %v", w.s.rows, w.n.got, w.finished)
	}

	w = newEndWorld(t, "Q1")
	w.gone = true
	if res := w.end(t, limits); left(res) != "Q1 broker_revoked" || len(w.s.rows) != 0 || len(w.r.ended) != 0 {
		t.Fatalf("a revoked broker: %s, rows %v", left(res), w.s.rows)
	}
}

// A run is bounded in number and time: what it doesn't reach is named as still tried, and the sweep ends it.
func TestEndLimits(t *testing.T) {
	var ids []string
	for i := range 7 {
		ids = append(ids, fmt.Sprintf("Q%d", i))
	}
	w := newEndWorld(t, ids...)
	res := w.end(t, keeper.Limits{Time: 10 * time.Second, Items: 3})
	if res.Ended != 3 || len(w.r.ended) != 3 || left(res) != "Q3 not_reached+, Q4 not_reached+, Q5 not_reached+, Q6 not_reached+" {
		t.Fatalf("ended %d, left %s", res.Ended, left(res))
	}
	w.sweep(t)
	if len(w.s.rows) != 0 || len(w.finished) != 1 {
		t.Fatalf("after the sweep: %v", w.s.rows)
	}

	w = newEndWorld(t, ids...)
	hang := make(chan struct{})
	defer close(hang)
	w.r.hang = hang
	start := time.Now()
	res = w.end(t, keeper.Limits{Time: 50 * time.Millisecond, Items: 50})
	if took := time.Since(start); took > 5*time.Second || res.Ended != 0 || len(w.r.ended) != 1 || !strings.HasPrefix(left(res), "Q0 timeout+, Q1 timeout+") {
		t.Fatalf("a service that doesn't answer: %v, asked %v, left %s", took, w.r.ended, left(res))
	}
}

// A failure every item of the connection would meet stops the run for it: the broker refuses the connection, the
// credential is no longer accepted, the service limits the rate. The first two are final at once.
func TestEndConnectionFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		left string
	}{
		"disabled at the broker":  {&kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCeilingDenied}, "Q1 ceiling_denied, Q2 ceiling_denied"},
		"no credential":           {&kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCredentialMissing}, "Q1 credential_missing, Q2 credential_missing"},
		"credential not accepted": {kelso.New(problem.UpstreamError, string(kit.ErrAuthInvalid)), "Q1 credential_refused, Q2 credential_refused"},
		"an older broker":         {kelso.New(problem.BrokerUpgradeNeeded, "op"), "Q1 broker_upgrade_needed, Q2 broker_upgrade_needed"},
		"rate limited": {&kelso.Error{Code: problem.RateLimited, RetryAfter: time.Minute},
			"Q1 rate_limited+, Q2 rate_limited+"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newEndWorld(t, "Q1", "Q2")
			w.fail["Q1"], w.fail["Q2"] = c.err, c.err
			res := w.end(t, limits)
			if left(res) != c.left || len(w.r.ended) != 1 {
				t.Errorf("left %s, asked %v", left(res), w.r.ended)
			}
			if final := !strings.Contains(c.left, "+"); final != (len(w.s.rows) == 0) {
				t.Errorf("rows %v", w.s.rows)
			}
		})
	}
}

// An item in a renewal's hands isn't ended before the renewal's claim is over: the renewal could be making a copy.
func TestEndDuringRenewal(t *testing.T) {
	w := newEndWorld(t, "Q1")
	it := w.s.rows["con_a/slack.draft.renew/Q1"]
	it.RenewAt = w.clk.Now().Add(-time.Minute)
	it.NextTry = w.clk.Now().Add(4 * time.Minute) // claimed a minute ago
	if res := w.end(t, limits); left(res) != "Q1 in_progress+" || len(w.r.got) != 0 {
		t.Fatalf("%s, %v", left(res), w.r.got)
	}
	w.clk.Advance(4 * time.Minute)
	w.sweep(t)
	if len(w.r.ended) != 1 || len(w.r.got) != 1 || len(w.s.rows) != 0 {
		t.Fatalf("after the claim: ended %v, runs %d", w.r.ended, len(w.r.got))
	}
}

// An item kelso asked for and never learned of: found, it is ended; absent, it may still come, so it is looked for once
// more before it counts as never made. It has no id a person could use.
func TestEndTentative(t *testing.T) {
	id := pipeline.TentativeItem("call_1")
	w := newEndWorld(t, id)
	w.fail[id] = &kelso.Error{Code: problem.NotFound, Err: &kit.CallError{Code: problem.NotFound}}
	w.s.rows["con_a/slack.draft.renew/"+id].Input = []byte(`{"channel":"C1"}`)
	if res := w.end(t, limits); left(res) != " unsure+" {
		t.Fatal(left(res))
	}
	w.clk.Advance(pipeline.TentativeWait)
	w.sweep(t)
	if len(w.s.rows) != 0 || len(w.finished) != 1 || len(w.n.got) != 0 {
		t.Fatalf("absent twice: rows %v, finished %v, notices %v", w.s.rows, w.finished, w.n.got)
	}
}
