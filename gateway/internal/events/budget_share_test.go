package events

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// heldConnections adds the test broker and n connections of the test connector that the test broker holds (BudgetShare reports only
// count for the holder).
func (w *world) heldConnections(n int) []core.ConnectionID {
	w.t.Helper()
	group := ids.New(ids.PrefixBrokerGroup)
	brk := string(w.tunnel.Broker)
	out := make([]core.ConnectionID, n)
	w.q(func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: group,
			Name: "held", Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: w.clock.Now()}); err != nil {
			return err
		}
		if _, err := q.BrokerInsert(w.ctx, store.BrokerInsertParams{WorkspaceID: string(w.wsp), ID: brk, GroupID: group,
			IdentityPub: []byte{1}, SealingPub: []byte{2}, SealingPubSig: []byte{3}, Status: "active", Assurance: "none",
			Version: "v1.2.3", Sas: "apple-banana-cherry", HostClaims: json.RawMessage(`{}`),
			JoinTokenID: ids.New(ids.PrefixJoinToken), JoinGid: []byte{4}, Now: w.clock.Now()}); err != nil {
			return err
		}
		for i := range out {
			out[i] = core.ConnectionID(ids.New(ids.PrefixConnection))
			if _, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: string(out[i]),
				Label: "held" + strconv.Itoa(i), Connector: "gitlab", ConnectorMajor: 1, Scope: "shared",
				BrokerGroupID: &group, BrokerID: &brk, Config: json.RawMessage(`{}`), Status: "active", Health: "ok",
				Origin: "tunnel", Now: w.clock.Now()}); err != nil {
				return err
			}
		}
		return nil
	})
	return out
}

func (w *world) ensure(con core.ConnectionID, project, capS int) error {
	_, err := w.sourceFor(con, project, capS)
	return err
}

func (w *world) sourceFor(con core.ConnectionID, project, capS int) (core.Source, error) {
	var src core.Source
	err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		src, err = w.sources.Ensure(w.ctx, q, w.wsp, core.SourceRequest{Connection: con, Kind: testKind,
			Args: []byte("project " + strconv.Itoa(project)), Root: core.PrincipalID(w.owner), CapS: capS})
		return err
	})
	return src, err
}

// Admission counts every source that draws on the shared app budget: the connections a broker reports sharing one
// (BudgetShare) are admitted against one budget, a refusal names poll_budget_shared and the tightest cap that
// would fit, and the connection that leaves the share is admitted against its own budget again.
func TestAdmissionCountsTheSharedBudget(t *testing.T) {
	w := newWorld(t)
	cons := w.heldConnections(2)
	a, b := cons[0], cons[1]
	key := strings.Repeat("5e", 32)
	for _, c := range cons {
		if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(c), Share: key}); err != nil {
			t.Fatal(err)
		}
	}
	// The budget (0.056 polls a second) fits three sources at the 60 s cap (each polled every 54 s): two on a
	// and one on b take it all, and a fourth anywhere doesn't fit at any cap.
	for i := range 2 {
		if err := w.ensure(a, i, 60); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.ensure(b, 10, 60); err != nil {
		t.Fatal(err)
	}
	err := w.ensure(b, 11, 60)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.LimitExceeded || ke.Detail != problem.LimitPollBudgetShared {
		t.Fatalf("a fourth source on the shared budget: %v", err)
	}
	if ke.FitCapS != 0 {
		t.Fatalf("nothing fits a full budget, yet the refusal offers a %d s cap", ke.FitCapS)
	}

	// b leaves the share: its own budget has room again.
	if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(b)}); err != nil {
		t.Fatal(err)
	}
	if err := w.ensure(b, 11, 60); err != nil {
		t.Fatalf("b's own budget: %v", err)
	}
}

// A refusal names the tightest cap that fits what the shared budget has left, and the source is admitted at it: a
// looser cap slows the source (max_s follows the cap's room), so the owner can trade latency for room.
func TestAdmissionOffersTheCapThatFits(t *testing.T) {
	w := newWorld(t)
	cons := w.heldConnections(2)
	a, b := cons[0], cons[1]
	key := strings.Repeat("5e", 32)
	for _, c := range cons {
		if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(c), Share: key}); err != nil {
			t.Fatal(err)
		}
	}
	// a: two sources at 60 s (1/54 each) and one at 300 s (1/294): 0.0156 of the 0.056 is left, less than b's
	// 60 s source needs; at 71 s it is polled every 65 s (71 − 0.5 − 5), 1/65 fits; at 70 s (every 64 s) not.
	for i, c := range []int{60, 60, 300} {
		if err := w.ensure(a, i, c); err != nil {
			t.Fatal(err)
		}
	}
	err := w.ensure(b, 10, 60)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Detail != problem.LimitPollBudgetShared || ke.FitCapS != 71 {
		t.Fatalf("refusal %v, fit cap %d", err, ke.FitCapS)
	}
	if err := w.ensure(b, 10, 70); detailOf(err) != problem.LimitPollBudgetShared {
		t.Fatalf("70 s, tighter than the offered cap: %v", err)
	}
	src, err := w.sourceFor(b, 10, ke.FitCapS)
	if err != nil {
		t.Fatalf("the offered %d s cap: %v", ke.FitCapS, err)
	}
	if src.CapS != 71 || src.MaxS != 65 {
		t.Fatalf("admitted at cap %d, max_s %d", src.CapS, src.MaxS)
	}
}

// A connection's own budget refuses with poll_budget: no sharing to explain.
func TestAdmissionOwnBudgetRefusal(t *testing.T) {
	w := newWorld(t)
	con := w.heldConnections(1)[0]
	for i := range 3 {
		if err := w.ensure(con, i, 60); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.ensure(con, 3, 60); detailOf(err) != problem.LimitPollBudget {
		t.Fatalf("own budget: %v", err)
	}
}

// BudgetShare reports: only the connection's holder sets one; "" clears it; a key that isn't 64 hex digits is
// refused.
func TestIntakeBudgetShare(t *testing.T) {
	w := newWorld(t)
	con := w.heldConnections(1)[0]
	key := strings.Repeat("0a", 32)
	if err := w.intake.BudgetShare(w.ctx, w.wsp, "brk_other", &brokerv1.BudgetShare{ConnectionId: string(con), Share: key}); err == nil {
		t.Fatal("another broker set the connection's share")
	}
	for _, bad := range []string{"A0APP", strings.Repeat("0A", 32), strings.Repeat("0a", 31)} {
		if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(con), Share: bad}); err == nil {
			t.Fatalf("share %q accepted", bad)
		}
	}
	shareOf := func() []store.ConnectionBudgetShareOfRow {
		var rows []store.ConnectionBudgetShareOfRow
		w.q(func(q *store.Queries) error {
			var err error
			rows, err = q.ConnectionBudgetShareOf(w.ctx, string(w.wsp), string(con))
			return err
		})
		return rows
	}
	if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(con), Share: key}); err != nil {
		t.Fatal(err)
	}
	if rows := shareOf(); len(rows) != 1 || rows[0].Share != key || rows[0].Connections != 1 {
		t.Fatalf("share = %+v", rows)
	}
	if err := w.intake.BudgetShare(w.ctx, w.wsp, "brk_other", &brokerv1.BudgetShare{ConnectionId: string(con)}); err != nil {
		t.Fatal(err)
	}
	if rows := shareOf(); len(rows) != 1 {
		t.Fatal("another broker cleared the share")
	}
	if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(con)}); err != nil {
		t.Fatal(err)
	}
	if rows := shareOf(); len(rows) != 0 {
		t.Fatalf("cleared share = %+v", rows)
	}
}

// A looser cap than the events' own slows the source: max_s follows the cap's room past the kind's max_s, so an
// owner can trade latency for budget.
func TestCadenceLooserCapRelaxesMaxS(t *testing.T) {
	w := newWorld(t)
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	own := int(k.Cap().Seconds())
	_, at, err := cadence(k, own)
	if err != nil {
		t.Fatal(err)
	}
	_, looser, err := cadence(k, 900)
	if err != nil {
		t.Fatal(err)
	}
	if looser <= at || looser != 894 { // 900 − 0.5 − 5, whole seconds
		t.Fatalf("max_s %d at the kind's %d s cap, %d at 900 s", at, own, looser)
	}
}

// max_latency_s: an owner accepts a looser latency than the events' cap (between it and 900 s); the watch's source
// polls at that cap, and an update keeps it unless the patch changes it.
func TestWatchMaxLatency(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	create := func(project, maxLat int) (core.Watch, error) {
		return w.watches.Create(w.ctx, p, core.WatchRequest{Connection: string(w.con), Kind: testKind,
			Args: map[string]any{"project": project}, Events: []string{"issue.commented"}, Subscription: sub,
			MaxLatencyS: maxLat})
	}
	for _, bad := range []int{30, 901} { // tighter than the events' 60 s cap, past the 900 s bound
		if _, err := create(1, bad); codeOf(err) != problem.InvalidInput {
			t.Fatalf("max_latency_s %d: %v", bad, err)
		}
	}
	wt, err := create(1, 300)
	if err != nil {
		t.Fatal(err)
	}
	if wt.CapS != 300 || wt.MaxLatencyS != 300 || w.source(wt.Source).CapS != 300 {
		t.Fatalf("watch cap %d, max latency %d, source cap %d", wt.CapS, wt.MaxLatencyS, w.source(wt.Source).CapS)
	}
	up, err := w.watches.Update(w.ctx, p, wt.ID, core.WatchPatch{Events: []string{"issue.commented", "issue.updated"}})
	if err != nil || up.MaxLatencyS != 300 || up.CapS != 300 {
		t.Fatalf("update kept %+v, %v", up, err)
	}
	none := 0
	up, err = w.watches.Update(w.ctx, p, wt.ID, core.WatchPatch{MaxLatencyS: &none})
	if err != nil || up.MaxLatencyS != 0 || up.CapS != 60 {
		t.Fatalf("cleared: cap %d, max latency %d, %v", up.CapS, up.MaxLatencyS, err)
	}
}

// A stored max_latency_s that the events' cap has since reached (a manifest loosened a cap, or other events) gives
// way to the events' cap: re-evaluation and an update that doesn't name it keep the watch, where an owner asking for
// that latency now is refused.
func TestStoredMaxLatencyGivesWay(t *testing.T) {
	w := newWorld(t)
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	evs := []string{"issue.commented"} // a 60 s cap
	if _, _, _, err := watchCap(k, evs, 45, false); codeOf(err) != problem.InvalidInput {
		t.Fatalf("asked 45 s under the events' 60 s cap: %v", err)
	}
	_, capS, maxLat, err := watchCap(k, evs, 45, true)
	if err != nil || capS != 60 || maxLat != 0 {
		t.Fatalf("kept 45 s: cap %d, max latency %d, %v", capS, maxLat, err)
	}
	_, capS, maxLat, err = watchCap(k, evs, 300, true)
	if err != nil || capS != 300 || maxLat != 300 {
		t.Fatalf("kept 300 s: cap %d, max latency %d, %v", capS, maxLat, err)
	}
}

// Concurrent admissions on the connections of one shared budget take the last room one at a time (the lock on the
// share): six connections, each admitting a source at once into a budget that fits three, admit exactly three.
func TestAdmissionSharedBudgetConcurrent(t *testing.T) {
	w := newWorld(t)
	cons := w.heldConnections(6)
	key := strings.Repeat("c3", 32)
	for _, c := range cons {
		if err := w.intake.BudgetShare(w.ctx, w.wsp, w.tunnel.Broker, &brokerv1.BudgetShare{ConnectionId: string(c), Share: key}); err != nil {
			t.Fatal(err)
		}
	}
	errs := make([]error, len(cons))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, c := range cons {
		wg.Go(func() {
			<-start
			errs[i] = w.ensure(c, i, 60)
		})
	}
	close(start)
	wg.Wait()
	admitted := 0
	for i, err := range errs {
		switch {
		case err == nil:
			admitted++
		case detailOf(err) != problem.LimitPollBudgetShared:
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if admitted != 3 {
		t.Fatalf("admitted %d sources into a shared budget that fits 3", admitted)
	}
}
