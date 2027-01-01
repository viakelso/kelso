package keeper_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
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
	away     bool                // the broker
	gone     bool                // it was revoked
	finished []core.ConnectionID // the brokers told, by con
	deaf     bool                // the broker doesn't confirm
	wait     bool                // it doesn't answer at all
	tell     func(con core.ConnectionID)
	asked    int          // how often it was told
	here     keeper.Reach // while neither away nor gone
	audited  []map[string]any
	may      bool             // the workspace may be used
	deleting bool             // it is being deleted: it may not be used, and its items may be ended
	now      core.Begun       // the workspace's stops and narrowings so far
	fail     map[string]error // by item; not_found from the connector counts as executed
}

func newEndWorld(t *testing.T, ids ...string) *endWorld {
	t.Helper()
	w := &endWorld{clk: clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)), n: &notices{}, may: true, fail: map[string]error{},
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
	w.restart(t)
	return w
}

// restart is a new gateway on the same items.
func (w *endWorld) restart(t *testing.T) {
	t.Helper()
	var err error
	w.k, err = keeper.New(keeper.Config{Items: w.s, Renewer: w.r, Lineage: lineage{}, Notifier: w.n, Clock: w.clk,
		InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) { return w.now, w.may, nil }, MayKeep: core.AlwaysUsable,
		MayEnd: func(context.Context, core.WorkspaceID) (core.Begun, *kelso.Error, error) {
			if w.may || w.deleting {
				return w.now, nil, nil
			}
			return w.now, kelso.New(problem.WorkspaceDeleting, ""), nil
		},
		Reachable: func(context.Context, core.WorkspaceID, core.ConnectionID) keeper.Reach {
			switch {
			case w.gone:
				return keeper.Gone
			case w.away:
				return keeper.Away
			}
			return w.here
		},
		Audit: func(_ context.Context, _ *store.Queries, e core.AuditEntry) error {
			if w.s.audit == nil {
				w.audited = append(w.audited, e.Fields)
			}
			return nil
		},
		TellBroker: func(ctx context.Context, _ core.WorkspaceID, con core.ConnectionID) bool {
			w.asked++
			if w.tell != nil {
				w.tell(con)
			}
			if w.wait {
				<-ctx.Done()
			}
			if !w.deaf {
				w.finished, w.s.told = append(w.finished, con), append(w.s.told, con)
			}
			return !w.deaf
		},
		Connected: func(core.WorkspaceID) []core.BrokerID {
			if w.gone || w.away || w.here != keeper.Here {
				return nil
			}
			return []core.BrokerID{"brk_a"}
		}})
	if err != nil {
		t.Fatal(err)
	}
}

// limits are those of a request.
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
	if at := slices.IndexFunc(res.Left, func(l core.KeptLeft) bool { return l.Item == "QMINE" }); !res.Left[at].ActsAt.IsZero() {
		t.Errorf("a draft set to post sooner is named with the time it had before: %s", res.Left[at].ActsAt)
	}
	if l := res.Left[0]; l.Channel != "C1" || l.Op != "slack.draft.renew" || !l.ActsAt.Equal(w.clk.Now().Add(100*24*time.Hour)) {
		t.Errorf("what is left: %+v", l)
	}
	for _, rn := range w.r.got {
		if rn.Principal.ID != keeper.PrincipalID || rn.Principal.Root() != "usr_owner" {
			t.Errorf("%s ended by %+v", rn.Item, rn.Principal)
		}
	}
	if len(w.s.rows) != 4 || w.s.rows[key(*other)].EndingSince != nil {
		t.Errorf("rows left: %v", w.s.rows)
	}
	if len(w.audited) != 1 || w.audited[0]["deleted"] != 2 || w.audited[0]["left"] != 2 || w.audited[0]["connection"] != "con_a" {
		t.Errorf("audited %v", w.audited)
	}
	if len(w.n.got) != 0 {
		t.Errorf("a request sent notices: %v", w.n.got)
	}

	// The sweep tells of the two given up, goes on with the one that is retried, then says that the broker can be told.
	w.sweep(t)
	slices.Sort(w.n.got)
	if !slices.Equal(w.n.got, []string{"usr_owner: QFORBIDDEN left source_forbidden", "usr_owner: QMINE left rescheduled"}) || len(w.s.rows) != 2 {
		t.Fatalf("notices %v, rows %v", w.n.got, w.s.rows)
	}
	if len(w.finished) != 0 || len(w.r.ended) != 6 {
		t.Fatalf("retried at once: %v, finished %v", w.r.ended, w.finished)
	}
	delete(w.fail, "QBUSY")
	w.clk.Advance(time.Minute)
	w.sweep(t)
	if !slices.Equal(w.finished, []core.ConnectionID{"con_a"}) || len(w.s.rows) != 1 || len(w.n.got) != 2 {
		t.Fatalf("finished %v, rows %v, notices %v", w.finished, w.s.rows, w.n.got)
	}
}

// A stop or a narrower ceiling that comes while items are ended doesn't give them up: they are ended once the workspace may be
// used again. Each run carries the numbers it began under.
func TestAStopWhileItemsAreEnded(t *testing.T) {
	for name, refusal := range map[string]*kelso.Error{
		"stopped":                kelso.New(problem.AppStopped, ""),
		"suspended":              kelso.New(problem.WorkspaceSuspended, "by_app"),
		"stopped and started":    kelso.New(problem.Conflict, core.StoppedSince),
		"ceiling lowered":        kelso.New(problem.Conflict, core.NarrowedSince),
		"nobody can say":         core.CheckUnavailable(nil),
		"to be deleted, for now": kelso.New(problem.WorkspaceDeleting, "by_app"),
	} {
		t.Run(name, func(t *testing.T) {
			w := newEndWorld(t, "Q1")
			w.now = core.Begun{Stops: 4, Narrowings: 2}
			w.fail["Q1"] = refusal
			if res := w.end(t, limits); left(res) != "Q1 "+string(refusal.Code)+"+" {
				t.Fatalf("left %s", left(res))
			}
			w.now = core.Begun{Stops: 5, Narrowings: 3}
			delete(w.fail, "Q1")
			w.clk.Advance(time.Minute)
			w.sweep(t)
			var under []core.Begun
			for _, rn := range w.r.got {
				under = append(under, core.Begun{Stops: rn.Principal.ManagedEpoch, Narrowings: rn.Principal.ManagedNarrowings})
			}
			if len(w.s.rows) != 0 || !slices.Equal(under, []core.Begun{{Stops: 4, Narrowings: 2}, {Stops: 5, Narrowings: 3}}) {
				t.Fatalf("rows %v, ended by %+v", w.s.rows, w.r.got)
			}
		})
	}
	// The tries at the service are used up, and the last one only meets the stop: that wasn't a try. After the start the item is
	// ended, or the service has its full time again.
	const q1 = "con_a/slack.draft.renew/Q1"
	spent := func(fail error) *endWorld {
		w := newEndWorld(t, "Q1")
		since := w.clk.Now().Add(-20 * time.Minute)
		w.s.ending = []core.ConnectionID{"con_a"}
		w.s.rows[q1].EndingSince, w.s.rows[q1].Attempts, w.s.rows[q1].NextTry = &since, 2, w.clk.Now()
		w.fail["Q1"] = fail
		w.sweep(t)
		return w
	}
	for _, refusal := range []*kelso.Error{kelso.New(problem.AppStopped, ""), kelso.New(problem.WorkspaceSuspended, "by_app"),
		kelso.New(problem.WorkspaceDeleting, "by_app"), kelso.New(problem.Conflict, core.StoppedSince),
		kelso.New(problem.Conflict, core.NarrowedSince), core.CheckUnavailable(nil)} {
		for _, down := range []bool{false, true} {
			w := spent(refusal)
			if r := w.s.rows[q1]; r == nil || r.LeftCode != nil || len(w.finished) != 0 || len(w.n.got) != 0 {
				t.Errorf("%v: given up: %+v, broker told %v, notices %v", refusal, r, w.finished, w.n.got)
				continue
			}
			delete(w.fail, "Q1")
			if down {
				w.fail["Q1"] = kelso.New(problem.Transient, "")
			}
			w.clk.Advance(time.Minute)
			w.sweep(t)
			if r := w.s.rows[q1]; (r != nil) != down {
				t.Errorf("%v, after the start, service down %v: %+v", refusal, down, r)
			}
		}
	}
	// The refusal is one write. If the gateway ends there, it hasn't become a try: the next failure is the service's second.
	for _, broken := range []error{nil, errors.New("the gateway ended")} {
		w := newEndWorld(t, "Q1")
		since := w.clk.Now().Add(-20 * time.Minute)
		w.s.ending = []core.ConnectionID{"con_a"}
		w.s.rows[q1].EndingSince, w.s.rows[q1].Attempts, w.s.rows[q1].NextTry = &since, 1, w.clk.Now()
		w.fail["Q1"], w.s.broken = kelso.New(problem.AppStopped, ""), broken
		w.sweep(t)
		if r := w.s.rows[q1]; w.s.writes != 1 || r == nil || r.Attempts != map[bool]int32{true: 0, false: 1}[broken == nil] {
			t.Errorf("%v: %d writes, %+v", broken, w.s.writes, r)
		}
		w.s.broken, w.fail["Q1"] = nil, kelso.New(problem.Transient, "")
		w.clk.Advance(6 * time.Minute) // past the claim
		w.sweep(t)
		if r := w.s.rows[q1]; r == nil || r.LeftCode != nil || len(w.n.got) != 0 {
			t.Errorf("%v: given up after the second failure: %+v, notices %v", broken, r, w.n.got)
		}
	}
	// The service itself had its time.
	if w := spent(kelso.New(problem.Transient, "")); len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left transient"}) {
		t.Errorf("not given up: %v, notices %v", w.s.rows, w.n.got)
	}
	// The service's own conflict is about the one item, and it is named at once.
	w := newEndWorld(t, "Q1")
	w.fail["Q1"] = kelso.New(problem.Conflict, "")
	if res := w.end(t, limits); left(res) != "Q1 conflict" {
		t.Fatalf("left %s", left(res))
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
	if len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left broker_unavailable"}) || w.asked != 0 {
		t.Fatalf("48 hours before: rows %v, notices %v, told %v", w.s.rows, w.n.got, w.finished)
	}
	// The broker is still owed the stop when it comes back, though nothing is left to end.
	w.away = false
	w.clk.Advance(20 * 24 * time.Hour)
	w.sweep(t)
	if len(w.finished) != 1 {
		t.Fatal("the broker came back and wasn't told")
	}

	w = newEndWorld(t, "Q1")
	w.gone = true
	if res := w.end(t, limits); left(res) != "Q1 broker_revoked" || len(w.s.rows) != 1 || len(w.r.ended) != 0 {
		t.Fatalf("a revoked broker: %s, rows %v", left(res), w.s.rows)
	}
	w.sweep(t)
	if len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left broker_revoked"}) {
		t.Fatalf("a revoked broker: rows %v, notices %v", w.s.rows, w.n.got)
	}

	// When it acts isn't known: named some days after it should have been renewed, not kept for ever.
	w = newEndWorld(t, "Q1")
	it := w.s.rows["con_a/slack.draft.renew/Q1"]
	it.ActsAt = nil
	w.away = true
	w.end(t, limits)
	w.clk.Advance(it.RenewAt.Sub(w.clk.Now()) + 6*24*time.Hour)
	w.sweep(t)
	if len(w.n.got) != 0 {
		t.Fatalf("without a time, too soon: %v", w.n.got)
	}
	w.clk.Advance(24 * time.Hour)
	w.sweep(t)
	if len(w.s.rows) != 0 || !slices.Equal(w.n.got, []string{"usr_owner: Q1 left broker_unavailable"}) {
		t.Fatalf("without a time: rows %v, notices %v", w.s.rows, w.n.got)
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
			if final := !strings.Contains(c.left, "+"); final != (w.s.rows["con_a/slack.draft.renew/Q1"].LeftCode != nil) {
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

// What is given up stays recorded until its entry is written and somebody has been told, whatever fails or stops in
// between: the record is all that names a draft which will post by itself.
func TestGivenUpIsKeptUntilToldOf(t *testing.T) {
	sweep := keeper.Limits{Time: 10 * time.Second, Items: 50}
	refused := kelso.New(problem.SourceForbidden, "")
	notice := []string{"usr_owner: Q1 left source_forbidden"}

	t.Run("the entry fails", func(t *testing.T) {
		w := newEndWorld(t, "Q1")
		w.fail["Q1"], w.s.audit = refused, errors.New("no database")
		if res := w.end(t, sweep); left(res) != "Q1 source_forbidden+" || len(w.s.rows) != 1 || len(w.n.got) != 0 {
			t.Fatalf("%s, rows %v, notices %v", left(res), w.s.rows, w.n.got)
		}
		w.s.audit = nil
		w.clk.Advance(5 * time.Minute)
		w.sweep(t)
		if len(w.audited) != 1 || !slices.Equal(w.n.got, notice) || len(w.s.rows) != 0 || len(w.finished) != 1 {
			t.Fatalf("after: audited %v, notices %v, rows %v", w.audited, w.n.got, w.s.rows)
		}
	})
	t.Run("the notice fails", func(t *testing.T) {
		w := newEndWorld(t, "Q1")
		w.fail["Q1"], w.n.err = refused, errors.New("no route")
		w.end(t, sweep)
		if len(w.s.rows) != 1 || len(w.audited) != 1 {
			t.Fatalf("rows %v, audited %v", w.s.rows, w.audited)
		}
		w.sweep(t) // the broker doesn't wait for the notice
		if len(w.finished) != 1 || len(w.n.got) != 1 || len(w.s.rows) != 1 {
			t.Fatalf("told %v, notices %v", w.finished, w.n.got)
		}
		w.n.got, w.n.err = nil, nil
		w.clk.Advance(time.Minute)
		w.sweep(t)
		if !slices.Equal(w.n.got, notice) || len(w.s.rows) != 0 || len(w.audited) != 1 || len(w.r.ended) != 1 {
			t.Fatalf("after: notices %v, rows %v, audited %d times, asked %v", w.n.got, w.s.rows, len(w.audited), w.r.ended)
		}
	})
	t.Run("nobody can be told for a day", func(t *testing.T) {
		w := newEndWorld(t, "Q1")
		w.fail["Q1"], w.n.err = refused, errors.New("no route")
		w.end(t, sweep)
		for range 30 {
			w.clk.Advance(time.Hour)
			w.sweep(t)
		}
		if len(w.n.got) != 24 || len(w.s.rows) != 0 {
			t.Fatalf("tried %d times, rows %v", len(w.n.got), w.s.rows)
		}
	})
	// The answer to a request names it. That the answer was made doesn't show that anybody got it: the gateway can stop, or
	// the connection break, before it is sent. So a gateway that starts then still tells of it.
	t.Run("a request names it", func(t *testing.T) {
		w := newEndWorld(t, "Q1")
		w.fail["Q1"] = refused
		if res := w.end(t, keeper.RequestLimits); left(res) != "Q1 source_forbidden" || len(w.s.rows) != 1 || len(w.audited) != 1 {
			t.Fatalf("%s, rows %v, audited %v", left(res), w.s.rows, w.audited)
		}
		w.restart(t)
		w.sweep(t)
		if !slices.Equal(w.n.got, notice) || len(w.s.rows) != 0 || len(w.audited) != 1 {
			t.Fatalf("notices %v, rows %v, audited %v", w.n.got, w.s.rows, w.audited)
		}
	})
}

// Of several people, those a notice reached aren't told again while it is tried for the others.
func TestTellingTheRest(t *testing.T) {
	w := newEndWorld(t, "Q1")
	w.s.rows["con_a/slack.draft.renew/Q1"].Chain = []string{"app_tool"}
	w.s.owners = []core.UserID{"usr_one", "usr_two"}
	w.fail["Q1"] = kelso.New(problem.SourceForbidden, "")
	w.n.refuse = "usr_two"
	w.end(t, limits)
	w.sweep(t)
	if len(w.s.rows) != 1 {
		t.Fatal("dropped though one of them wasn't told")
	}
	w.n.got, w.n.refuse = nil, ""
	w.clk.Advance(time.Minute)
	w.sweep(t)
	if !slices.Equal(w.n.got, []string{"usr_two: Q1 left source_forbidden"}) || len(w.s.rows) != 0 {
		t.Fatalf("notices %v, rows %v", w.n.got, w.s.rows)
	}
}

// Time in which nobody tried isn't a try: a gateway that was down for longer than an ending is retried gives nothing up
// after one failure that may pass.
func TestEndAfterAPause(t *testing.T) {
	w := newEndWorld(t, "Q1")
	if err := w.s.End(t.Context(), wsp, []core.ConnectionID{"con_a"}, w.clk.Now(), w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	w.fail["Q1"] = kelso.New(problem.Transient, "")
	w.clk.Advance(11 * time.Minute)
	for try := 1; try <= 3; try++ {
		if len(w.n.got) != 0 {
			t.Fatalf("given up before try %d", try)
		}
		w.sweep(t)
		w.clk.Advance(time.Minute)
	}
	if len(w.r.ended) != 3 || len(w.n.got) != 1 {
		t.Fatalf("%d tries, notices %v", len(w.r.ended), w.n.got)
	}
}

// A gateway without the broker's tunnel leaves the items to the one that has it: it neither starts their time anew nor
// gives one up that acts soon, and doesn't tell the broker.
func TestEndElsewhere(t *testing.T) {
	w := newEndWorld(t, "Q1")
	soon := w.clk.Now().Add(40 * time.Hour)
	w.s.rows["con_a/slack.draft.renew/Q1"].ActsAt = &soon
	w.here = keeper.Elsewhere
	since := w.clk.Now()
	if res := w.end(t, limits); left(res) != "Q1 not_reached+" {
		t.Fatal(left(res))
	}
	w.clk.Advance(5 * time.Minute)
	w.sweep(t)
	if r := w.s.rows["con_a/slack.draft.renew/Q1"]; r == nil || !r.EndingSince.Equal(since) || len(w.r.ended) != 0 || len(w.n.got) != 0 {
		t.Fatalf("row %+v, asked %v, notices %v", r, w.r.ended, w.n.got)
	}
	w.s.rows = map[string]*store.KeptItem{}
	w.sweep(t)
	if w.asked != 0 {
		t.Fatal("told a broker that is connected elsewhere")
	}
	w.here = keeper.Here
	w.sweep(t)
	if len(w.finished) != 1 {
		t.Fatal("the gateway that has the broker didn't tell it")
	}
}

// In a workspace that may not be used no service is asked, however long that lasts, and nobody is told. What can't be ended
// anyway is still given up, so its broker is told at once. Afterwards the items are ended, and people hear of the rest.
func TestEndOfASuspendedWorkspace(t *testing.T) {
	w := newEndWorld(t, "Q1")
	w.may = false
	w.end(t, keeper.Limits{Time: 10 * time.Second, Items: 50})
	for range 20 {
		w.clk.Advance(time.Minute)
		w.sweep(t)
	}
	if len(w.r.ended) != 0 || w.asked != 0 || len(w.s.rows) != 1 {
		t.Fatalf("suspended: asked the service for %v, the broker %d times, %d rows", w.r.ended, w.asked, len(w.s.rows))
	}
	w.may = true
	w.sweep(t)
	if len(w.r.ended) != 1 || len(w.finished) != 1 || len(w.s.rows) != 0 || len(w.n.got) != 0 {
		t.Fatalf("afterwards: asked for %v, told %v, %d rows, notices %v", w.r.ended, w.finished, len(w.s.rows), w.n.got)
	}

	w = newEndWorld(t, "Q1")
	w.may, w.gone = false, true
	w.end(t, keeper.Limits{Time: 10 * time.Second, Items: 50})
	if len(w.audited) != 1 || len(w.n.got) != 0 || len(w.s.rows) != 1 {
		t.Fatalf("suspended, the broker revoked: %d entries, notices %v, %d rows", len(w.audited), w.n.got, len(w.s.rows))
	}
	w.may = true
	w.clk.Advance(10 * time.Minute)
	w.sweep(t)
	if len(w.audited) != 1 || len(w.n.got) != 1 || len(w.s.rows) != 0 {
		t.Fatalf("afterwards: %d entries, notices %v, %d rows", len(w.audited), w.n.got, len(w.s.rows))
	}
}

// A workspace is suspended and then deleted. Its drafts are ended all the same, before the credential goes. Nobody is told of
// one that can't be: the log and the audit entry name it.
func TestEndOfADeletedWorkspace(t *testing.T) {
	w := newEndWorld(t, "Q1", "QSTUCK")
	w.may, w.fail["QSTUCK"] = false, kelso.New(problem.SourceForbidden, "")
	if res := w.end(t, limits); len(w.r.ended) != 0 || left(res) != "Q1 workspace_deleting+, QSTUCK workspace_deleting+" {
		t.Fatalf("resting: asked for %v, left %s", w.r.ended, left(res))
	}
	w.deleting = true
	w.clk.Advance(time.Minute)
	w.sweep(t)
	if !slices.Contains(w.r.ended, "Q1") || len(w.s.rows) != 1 || !slices.Equal(w.finished, []core.ConnectionID{"con_a"}) {
		t.Fatalf("deleting: ended %v, %d rows, broker told %v", w.r.ended, len(w.s.rows), w.finished)
	}
	if len(w.audited) != 1 || w.audited[0]["left"] != 1 || len(w.n.got) != 0 {
		t.Fatalf("entries %v, notices %v", w.audited, w.n.got)
	}
}

// The last run before a workspace's credentials go gives up what it can't end, and names it. What a run's limits or another
// gateway keep from being tried is no such item: it is still to be ended.
func TestTheLastRun(t *testing.T) {
	for name, set := range map[string]func(w *endWorld){
		"broker_unavailable": func(w *endWorld) { w.away = true },
		"not_reached":        func(w *endWorld) { w.here = keeper.Elsewhere },
		"transient":          func(w *endWorld) { w.fail["Q1"] = kelso.New(problem.Transient, "") },
	} {
		w := newEndWorld(t, "Q1")
		w.may, w.deleting = false, true
		set(w)
		w.end(t, limits) // marks it
		if open, err := w.k.EndAll(t.Context(), wsp, false); err != nil || open != 1 || len(w.audited) != 0 {
			t.Errorf("%s: %d open, %v, entries %v", name, open, err, w.audited)
		}
		w.clk.Advance(time.Hour)
		if open, err := w.k.EndAll(t.Context(), wsp, true); err != nil || open != 0 || len(w.audited) != 1 || w.audited[0]["left"] != 1 {
			t.Errorf("%s, the last run: %d open, %v, entries %v", name, open, err, w.audited)
		}
	}

	w := newEndWorld(t, "Q0", "Q1", "Q2")
	if res := w.end(t, keeper.Limits{Time: 10 * time.Second, Items: 2, Last: true}); res.Ended != 2 || left(res) != "Q2 not_reached+" {
		t.Errorf("beyond its limit: ended %d, left %s", res.Ended, left(res))
	}
	w = newEndWorld(t, "Q1")
	w.s.rows["con_a/slack.draft.renew/Q1"].NextTry = w.clk.Now().Add(time.Minute)
	w.s.rows["con_a/slack.draft.renew/Q1"].RenewAt = w.clk.Now().Add(-time.Minute)
	if res := w.end(t, keeper.Limits{Time: 10 * time.Second, Items: 2, Last: true}); left(res) != "Q1 in_progress+" {
		t.Errorf("in another gateway's hands: left %s", left(res))
	}
}

// Slow connections use up a pass. The next one goes on after them, so the others have their turn too: those with items to
// end, and those whose brokers are owed a stop.
func TestSweepIsFair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newEndWorld(t)
		var cons []core.ConnectionID
		for i := range 6 {
			con := core.ConnectionID(fmt.Sprintf("con_%d", i))
			it := item(fmt.Sprintf("Q%d", i), w.clk.Now().Add(time.Hour), nil)
			it.ConnectionID = string(con)
			w.s.rows[key(*it)] = it
			cons = append(cons, con)
		}
		w.s.ending = cons
		w.r.outcome = func(pipeline.Renewal) (bool, error) {
			time.Sleep(16 * time.Second)
			return true, kelso.New(problem.Transient, "")
		}
		for range 3 { // two connections fit into a pass
			w.clk.Advance(2 * time.Minute)
			w.sweep(t)
		}
		if got := slices.Compact(slices.Sorted(slices.Values(w.r.ended))); len(got) != len(cons) {
			t.Errorf("only %v had their turn", w.r.ended)
		}

		w = newEndWorld(t)
		w.s.ending, w.deaf = cons, true
		asked := map[core.ConnectionID]bool{}
		w.tell = func(con core.ConnectionID) { asked[con] = true; time.Sleep(9 * time.Second) } // it refuses, slowly
		for range 2 {                                                                           // four fit into a pass
			w.clk.Advance(2 * time.Minute)
			w.sweep(t)
		}
		if len(asked) != len(cons) {
			t.Errorf("only %v were told", asked)
		}
	})
}

// A broker that is connected and never answers costs a pass one wait, not one for each of its connections.
func TestSilentBrokerIsAskedOnceAPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newEndWorld(t)
		w.s.ending, w.deaf = []core.ConnectionID{"con_a", "con_b", "con_c"}, true
		w.wait = true
		for pass := 1; pass <= 3; pass++ {
			w.clk.Advance(10 * time.Second)
			if w.sweep(t); w.asked != pass {
				t.Fatalf("asked %d times in %d passes", w.asked, pass)
			}
		}
	})
}

func TestReachOf(t *testing.T) {
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	for name, c := range map[string]struct {
		b    store.Broker
		want keeper.Reach
	}{
		"never connected":                   {store.Broker{Status: "active"}, keeper.Away},
		"heard of just now":                 {store.Broker{Status: "active", LastSeen: ago(30 * time.Second)}, keeper.Elsewhere},
		"its last tunnel closed":            {store.Broker{Status: "active", LastSeen: ago(30 * time.Second), DisconnectedAt: ago(10 * time.Second)}, keeper.Away},
		"an older tunnel closed":            {store.Broker{Status: "active", LastSeen: ago(10 * time.Second), DisconnectedAt: ago(30 * time.Second)}, keeper.Elsewhere},
		"silent, its gateway stopped short": {store.Broker{Status: "active", LastSeen: ago(3 * time.Minute)}, keeper.Away},
		"revoked":                           {store.Broker{Status: "revoked", LastSeen: ago(time.Second)}, keeper.Gone},
	} {
		if got := keeper.ReachOf(c.b, now); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// A broker that doesn't confirm a stop is told again, ever later, until it does.
func TestTheBrokerIsToldUntilItConfirms(t *testing.T) {
	w := newEndWorld(t, "Q1")
	w.deaf = true
	w.end(t, limits)
	asked := func(minutes, want int) {
		t.Helper()
		for range minutes {
			w.sweep(t)
			w.clk.Advance(time.Minute)
		}
		if w.asked != want {
			t.Fatalf("asked %d times, want %d", w.asked, want)
		}
	}
	asked(1, 1)
	asked(7, 4) // after 1, 2 and 4 minutes more
	w.deaf = false
	asked(8, 5)
	asked(60, 5)
}

// Whoever wants the credential gone at once has every item given up: no service is asked, no broker waited for, and each is named.
func TestEndThatGivesUp(t *testing.T) {
	w := newEndWorld(t, "Q1", "Q2")
	lim := limits
	lim.GiveUp = core.KeptDisconnected
	if res := w.end(t, lim); left(res) != "Q1 disconnected, Q2 disconnected" || res.Ended != 0 || len(w.r.ended) != 0 {
		t.Errorf("%s, %d ended", left(res), res.Ended)
	}
	w.sweep(t)
	if len(w.r.ended) != 0 || len(w.s.rows) != 0 {
		t.Errorf("tried later: %v", w.s.rows)
	}
}
