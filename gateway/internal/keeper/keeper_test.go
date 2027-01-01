package keeper_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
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
)

const wsp = core.WorkspaceID("wsp_test")

// items is keeper.Items in memory.
type items struct {
	mu     sync.Mutex
	rows   map[string]*store.KeptItem
	steal  bool                // another gateway claims every item first
	owners []core.UserID       // Recipients of an item whose root is no user: the connection's owner, or the workspace's
	ending []core.ConnectionID // the connections that end, beside those End marked
	told   []core.ConnectionID // the connections whose brokers confirmed their stop
	audit  error               // of the transaction of Leave
	broken error               // of EndWaits and EndRefused, which then write nothing
	writes int                 // of Failed, EndWaits and EndRefused
}

func (s *items) ends(con string) bool { return slices.Contains(s.ending, core.ConnectionID(con)) }

func key(it store.KeptItem) string { return it.ConnectionID + "/" + it.Op + "/" + it.Item }

func (s *items) Due(_ context.Context, _ core.WorkspaceID, now time.Time, lim int32) ([]store.KeptItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.KeptItem
	for _, r := range s.rows {
		if !r.NextTry.After(now) && r.EndingSince == nil && !s.ends(r.ConnectionID) {
			out = append(out, *r)
		}
	}
	slices.SortFunc(out, func(a, b store.KeptItem) int { return a.NextTry.Compare(b.NextTry) })
	if len(out) > int(lim) {
		out = out[:lim]
	}
	return out, nil
}

func (s *items) Claim(_ context.Context, _ core.WorkspaceID, it store.KeptItem, until time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rows[key(it)]
	if r == nil || !r.NextTry.Equal(it.NextTry) || s.steal {
		return false, nil
	}
	r.NextTry = until
	return true, nil
}

func (s *items) Failed(_ context.Context, _ core.WorkspaceID, it store.KeptItem, code string, next time.Time, notified *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	r := s.rows[key(it)]
	if r == nil || r.LeftCode != nil || (r.EndingSince == nil) != (it.EndingSince == nil) {
		return nil
	}
	r.Attempts++
	r.LastError, r.NextTry = &code, next
	if notified != nil {
		r.NotifiedAt = notified
	}
	return nil
}

func (s *items) Drop(_ context.Context, _ core.WorkspaceID, it store.KeptItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, key(it))
	return nil
}

func (s *items) Recipients(_ context.Context, _ core.WorkspaceID, con core.ConnectionID, root core.PrincipalID) ([]core.UserID, error) {
	if con != "con_a" {
		return nil, errors.New("unknown connection")
	}
	if strings.HasPrefix(string(root), "usr_") {
		return []core.UserID{core.UserID(root)}, nil
	}
	return s.owners, nil
}

func (s *items) End(_ context.Context, _ core.WorkspaceID, cons []core.ConnectionID, now, lease time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range cons {
		if !s.ends(string(c)) {
			s.ending = append(s.ending, c)
		}
	}
	for _, r := range s.rows {
		if !slices.Contains(cons, core.ConnectionID(r.ConnectionID)) || r.EndingSince != nil {
			continue
		}
		if r.RenewAt.After(now) || !r.NextTry.After(now) || r.NextTry.After(lease) {
			r.NextTry = now
		}
		r.EndingSince, r.Attempts, r.LastError = &now, 0, nil
	}
	return nil
}

func (s *items) EndWaits(_ context.Context, _ core.WorkspaceID, con core.ConnectionID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	if s.broken != nil {
		return s.broken
	}
	for _, r := range s.rows {
		if core.ConnectionID(r.ConnectionID) == con && r.EndingSince != nil && r.LeftCode == nil {
			r.EndingSince, r.Attempts = &now, 0
		}
	}
	return nil
}

func (s *items) EndRefused(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, now, next time.Time) error {
	if err := s.EndWaits(ctx, wsp, core.ConnectionID(it.ConnectionID), now); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rows[key(it)]; r != nil && r.EndingSince != nil && r.LeftCode == nil {
		r.LastError, r.NextTry = &code, next
	}
	return nil
}

func (s *items) Ending(context.Context, core.WorkspaceID) ([]core.ConnectionID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.ConnectionID
	for _, r := range s.rows {
		if con := core.ConnectionID(r.ConnectionID); s.ends(r.ConnectionID) && !slices.Contains(out, con) {
			out = append(out, con)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s *items) Owed(_ context.Context, _ core.WorkspaceID, _ time.Time, _ []core.BrokerID, after core.ConnectionID, lim int32) ([]keeper.Owing, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.DeleteFunc(slices.Clone(s.ending), func(c core.ConnectionID) bool { return slices.Contains(s.told, c) })
	for _, r := range s.rows {
		if r.LeftCode == nil {
			out = slices.DeleteFunc(out, func(c core.ConnectionID) bool { return string(c) == r.ConnectionID })
		}
	}
	return s.page(out, after, lim), nil
}

func (s *items) page(cons []core.ConnectionID, after core.ConnectionID, lim int32) (out []keeper.Owing) {
	slices.Sort(cons)
	for _, c := range cons {
		if c > after && len(out) < int(lim) {
			out = append(out, keeper.Owing{Connection: c, Broker: "brk_a"})
		}
	}
	return out
}

func (s *items) Leave(ctx context.Context, _ core.WorkspaceID, given []keeper.Given, until time.Time, record func(context.Context, *store.Queries, []keeper.Given) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var won []keeper.Given
	for _, g := range given {
		if r := s.rows[key(g.Item)]; r != nil && r.LeftCode == nil && r.NextTry.Equal(g.Item.NextTry) {
			won = append(won, g)
		}
	}
	if err := cmp.Or(record(ctx, nil, won), s.audit); err != nil {
		return err
	}
	for _, g := range won {
		r := s.rows[key(g.Item)]
		r.LeftCode, r.ActsAt, r.Attempts, r.LastError, r.NextTry = &g.Left.Code, nil, 0, nil, until
		if !g.Left.ActsAt.IsZero() {
			r.ActsAt = &g.Left.ActsAt
		}
	}
	return nil
}

func (s *items) Told(_ context.Context, _ core.WorkspaceID, it store.KeptItem, users []string, next time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rows[key(it)]; r != nil && r.LeftCode != nil {
		r.Told, r.NextTry, r.Attempts = users, next, r.Attempts+1
	}
	return nil
}

func (s *items) Done(_ context.Context, _ core.WorkspaceID, it store.KeptItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rows[key(it)]; r != nil && r.LeftCode != nil {
		delete(s.rows, key(it))
	}
	return nil
}

func (s *items) Of(_ context.Context, _ core.WorkspaceID, cons []core.ConnectionID) ([]store.KeptItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.KeptItem
	for _, r := range s.rows {
		if slices.Contains(cons, core.ConnectionID(r.ConnectionID)) {
			out = append(out, *r)
		}
	}
	slices.SortFunc(out, func(a, b store.KeptItem) int { return strings.Compare(a.Item, b.Item) })
	return out, nil
}

// renewer stands in for the pipeline: it records each renewal and answers with outcome(item).
type renewer struct {
	mu       sync.Mutex
	got      []pipeline.Renewal
	outcome  func(rn pipeline.Renewal) (bool, error)
	ending   func(rn pipeline.Renewal) (bool, error) // of End; nil: outcome
	released map[string]string                       // item → the reason its renewal releases it
	ended    []string                                // the items End was asked for
	hang     chan struct{}                           // End doesn't answer before it is closed or the caller gives up
	s        *items
}

func (r *renewer) Renew(_ context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	return r.run(rn, r.outcome)
}

func (r *renewer) run(rn pipeline.Renewal, outcome func(pipeline.Renewal) (bool, error)) (pipeline.RenewResult, error) {
	r.mu.Lock()
	r.got = append(r.got, rn)
	r.mu.Unlock()
	ran, err := outcome(rn)
	var in struct{ ID string }
	_ = json.Unmarshal(rn.Input, &in)
	r.s.mu.Lock()
	switch { // as the pipeline: the renewed item goes; one found gone goes by the id its input names
	case err == nil && r.released[in.ID] != "" && slices.Contains(r.ended, rn.Item): // the keeper drops it once it was told of
	case err == nil:
		delete(r.s.rows, string(rn.Connection)+"/"+rn.Op+"/"+rn.Item)
	case ran && pipeline.Gone(err) && in.ID != "":
		delete(r.s.rows, string(rn.Connection)+"/"+rn.Op+"/"+in.ID)
	}
	r.s.mu.Unlock()
	return pipeline.RenewResult{Executed: ran, Released: r.released[in.ID]}, err
}

func (r *renewer) End(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	r.mu.Lock()
	r.ended = append(r.ended, rn.Item)
	r.mu.Unlock()
	if r.hang != nil {
		select {
		case <-r.hang:
		case <-ctx.Done():
			return pipeline.RenewResult{}, ctx.Err()
		}
	}
	if r.ending != nil {
		return r.run(rn, r.ending)
	}
	return r.Renew(ctx, rn)
}

type lineage struct{ alive map[core.FamilyID]bool }

func (l lineage) CheckLineage(_ context.Context, w core.WorkspaceID, f core.FamilyID, d core.Descriptor) (core.Principal, error) {
	if !l.alive[f] || d.Op == nil || d.Op.ID != "slack.draft.renew" || d.Connection.ID != "con_a" {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "family revoked")
	}
	return core.Principal{Workspace: w, ID: "agt_creator", Kind: "agent", Family: f,
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner", "agt_creator"}}}, nil
}

type notices struct {
	mu  sync.Mutex
	got []string // user: item code attempts
	err error

	refuse core.UserID // no notice reaches them
}

func (n *notices) Keep(_ context.Context, _ core.WorkspaceID, u core.UserID, k core.KeepNotice) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if u == n.refuse {
		return errors.New("no route")
	}
	if k.Left != nil {
		for _, l := range k.Left {
			n.got = append(n.got, string(u)+": "+l.Item+" left "+l.Code)
		}
		return n.err
	}
	if k.Ended {
		n.got = append(n.got, string(u)+": "+k.Item+" ended")
		return n.err
	}
	if k.Withdrawn && !k.Released {
		n.got = append(n.got, string(u)+": "+k.Item+" not ended, acts "+k.ActsAt.Format(time.DateOnly)+" "+k.Code)
		return n.err
	}
	if k.Released {
		n.got = append(n.got, string(u)+": "+k.Item+" released")
		return n.err
	}
	n.got = append(n.got, string(u)+": "+k.Item+" "+k.Code+" "+string(rune('0'+k.Attempts)))
	return n.err
}

func item(id string, at time.Time, family *string) *store.KeptItem {
	return &store.KeptItem{WorkspaceID: string(wsp), ConnectionID: "con_a", Op: "slack.draft.renew", Item: id,
		Input: json.RawMessage(`{"channel":"C1","id":"` + id + `"}`), RenewAt: at, NextTry: at, CallID: "call_1",
		Chain: []string{"usr_owner", "agt_creator"}, FamilyID: family}
}

// The keeper (09 Items kelso keeps alive): each pass renews the items due, as the creator while its lineage holds (and
// may renew), else as the keeper principal rooted at the creator's chain root; the creator's chain and family go with
// every renewal. A failed renewal is retried later, ever later up to an hour apart and never stopped, and the creator's
// root user is notified at the first failure and then at most daily. An item found gone is not retried. Items not due,
// or claimed by another gateway, are left alone.
func TestKeeperSweep(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	now := clk.Now()
	fam := "fam_alive"
	dead := "fam_dead"
	s := &items{rows: map[string]*store.KeptItem{}}
	for _, it := range []*store.KeptItem{item("QALIVE", now.Add(-time.Minute), &fam),
		item("QDEAD", now.Add(-time.Hour), &dead), item("QWEB", now, nil), item("QLATER", now.Add(time.Hour), &fam),
		item("QGONE", now.Add(-2*time.Minute), &fam), item("QFAIL", now.Add(-3*time.Minute), &fam),
		item("QREFUSED", now.Add(-4*time.Minute), &fam)} {
		it.Consumer = "app_maker"
		s.rows[key(*it)] = it
	}
	r := &renewer{s: s, outcome: func(rn pipeline.Renewal) (bool, error) {
		switch {
		case string(rn.Input) == `{"channel":"C1","id":"QGONE"}`:
			return true, &kelso.Error{Code: problem.NotFound, Detail: "no draft",
				Err: &kit.CallError{Code: problem.NotFound, Reason: "no draft"}} // as opruntime.ErrorFor
		case string(rn.Input) == `{"channel":"C1","id":"QREFUSED"}`:
			return true, kelso.New(problem.NotFound, "op") // the gateway's refusal: no news about the draft
		case string(rn.Input) == `{"channel":"C1","id":"QFAIL"}`:
			return true, kelso.New(problem.UpstreamError, "slack is down")
		}
		return true, nil
	}}
	n := &notices{}
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{alive: map[core.FamilyID]bool{"fam_alive": true}},
		Notifier: n, Clock: clk, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	done, err := k.Sweep(ctx, wsp)
	if err != nil || done != 3 {
		t.Fatalf("sweep: %d renewed, %v", done, err)
	}
	by := map[string]pipeline.Renewal{}
	for _, rn := range r.got {
		var in struct{ ID string }
		_ = json.Unmarshal(rn.Input, &in)
		by[in.ID] = rn
		if rn.Item != in.ID || rn.Connection != "con_a" || rn.Op != "slack.draft.renew" || !slices.Equal(rn.Chain, []string{"usr_owner", "agt_creator"}) {
			t.Errorf("%s: renewal %+v", in.ID, rn)
		}
	}
	if len(r.got) != 6 || by["QLATER"].Op != "" {
		t.Fatalf("renewed %d: %v", len(r.got), by)
	}
	if p := by["QALIVE"].Principal; p.ID != "agt_creator" || p.Family != "fam_alive" {
		t.Errorf("a live creator renews: %+v", p)
	}
	for _, id := range []string{"QDEAD", "QWEB"} {
		p := by[id].Principal
		if p.ID != keeper.PrincipalID || p.Kind != "service" || p.Workspace != wsp ||
			!slices.Equal(p.Chain.IDs, []core.PrincipalID{"usr_owner", keeper.PrincipalID}) || p.Chain.Hash == ([32]byte{}) ||
			len(p.Scopes) != 0 || p.Family != "" {
			t.Errorf("%s: the keeper renews: %+v", id, p)
		}
		if c := p.Consumer(); c != "app_maker" || by[id].Consumer != c {
			t.Errorf("%s: renewed for %q, kept for %q", id, c, by[id].Consumer)
		}
	}
	if *by["QDEAD"].Family != dead {
		t.Errorf("the creator's family goes with the renewal: %v", by["QDEAD"].Family)
	}
	// QFAIL failed: retried a minute on, the owner told once; QGONE is gone.
	f := s.rows["con_a/slack.draft.renew/QFAIL"]
	if f == nil || f.Attempts != 1 || *f.LastError != string(problem.UpstreamError) || !f.NextTry.Equal(now.Add(time.Minute)) ||
		f.NotifiedAt == nil || !f.NotifiedAt.Equal(now) {
		t.Fatalf("failed item %+v", f)
	}
	if s.rows["con_a/slack.draft.renew/QGONE"] != nil {
		t.Fatal("a gone item is kept")
	}
	// QREFUSED's not_found is the gateway's (a declared read the token doesn't allow), not Slack's: kept, retried.
	if f := s.rows["con_a/slack.draft.renew/QREFUSED"]; f == nil || f.Attempts != 1 || !f.NextTry.Equal(now.Add(time.Minute)) {
		t.Fatalf("a refused renewal %+v", f)
	}
	if !slices.Equal(n.got, []string{"usr_owner: QREFUSED not_found 1", "usr_owner: QFAIL upstream_error 1"}) {
		t.Fatalf("notices %v", n.got)
	}

	// It keeps failing: retried ever later, at most an hour apart, never given up; told again a day later.
	r.got = nil
	var gaps []time.Duration
	for range 40 {
		before := f.NextTry
		clk.Set(f.NextTry)
		if _, err := k.Sweep(ctx, wsp); err != nil {
			t.Fatal(err)
		}
		gaps = append(gaps, f.NextTry.Sub(before))
	}
	if !slices.IsSorted(gaps) || gaps[0] != 2*time.Minute || gaps[len(gaps)-1] != time.Hour || f.Attempts != 41 {
		t.Fatalf("retry gaps %v, attempts %d", gaps, f.Attempts)
	}
	if told := slices.DeleteFunc(slices.Clone(n.got), func(s string) bool { return !strings.Contains(s, "QFAIL") }); len(told) != 2 {
		t.Fatalf("notices %v", n.got)
	}
	if !f.NotifiedAt.After(now.Add(24*time.Hour)) || f.NotifiedAt.After(now.Add(26*time.Hour)) {
		t.Fatalf("told again at %v", f.NotifiedAt)
	}
	// It succeeds at last: both renewed and gone from the failing ones.
	r.outcome = func(pipeline.Renewal) (bool, error) { return true, nil }
	clk.Set(f.NextTry)
	if done, err := k.Sweep(ctx, wsp); err != nil || done != 2 || s.rows["con_a/slack.draft.renew/QFAIL"] != nil {
		t.Fatalf("recovered: %d %v", done, err)
	}
}

// While a workspace rests its items are still renewed, for a scheduled draft that isn't moved on posts by itself. Nobody
// there is told of a failure, the host's log is. Where kelso can't tell, or the workspace ends for good, nothing is sent.
func TestKeeperOfASuspendedWorkspace(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	s := &items{rows: map[string]*store.KeptItem{}}
	it := item("Q1", clk.Now(), nil)
	acts := clk.Now().Add(48 * time.Hour)
	it.ActsAt = &acts
	s.rows[key(*it)] = it
	fails := error(nil)
	r := &renewer{s: s, outcome: func(pipeline.Renewal) (bool, error) { return fails == nil, fails }}
	n, log := &notices{}, &bytes.Buffer{}
	may, keep, broken := false, false, error(nil)
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{}, Notifier: n, Clock: clk, Log: slog.New(slog.NewTextHandler(log, nil)),
		InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) { return core.Begun{}, may, broken },
		MayEnd: func(context.Context, core.WorkspaceID) (core.Begun, *kelso.Error, error) {
			if may {
				return core.Begun{}, nil, broken
			}
			return core.Begun{}, kelso.New(problem.WorkspaceSuspended, ""), broken
		},
		MayKeep: func(context.Context, core.WorkspaceID) (bool, error) { return keep, broken }})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := k.Sweep(t.Context(), wsp); n != 0 || err != nil || len(r.got) != 0 || s.rows[key(*it)] == nil {
		t.Fatalf("ending for good: %d %v, %d renewals", n, err, len(r.got))
	}
	may, keep, broken = true, true, errors.New("no answer")
	if n, err := k.Sweep(t.Context(), wsp); n != 0 || !errors.Is(err, broken) || len(r.got) != 0 {
		t.Fatalf("unknown: %d %v, %d renewals", n, err, len(r.got))
	}
	may, broken = false, nil
	fails = kelso.New(problem.BrokerUnavailable, "")
	if _, err := k.Sweep(t.Context(), wsp); err != nil || len(r.got) != 1 || len(n.got) != 0 || it.NotifiedAt != nil {
		t.Fatalf("suspended, failing: %v, %d renewals, notices %v", err, len(r.got), n.got)
	}
	for _, part := range []string{"level=ERROR", "workspace=" + string(wsp), "in_use=false", "acts_at=2026-12-16T09:00:00Z"} {
		if !strings.Contains(log.String(), part) {
			t.Errorf("the log lacks %s: %s", part, log)
		}
	}
	// Once the workspace is used again its owner hears of a failure that lasts.
	may = true
	clk.Set(it.NextTry)
	if _, err := k.Sweep(t.Context(), wsp); err != nil || len(n.got) != 1 {
		t.Fatalf("in use, failing: %v, notices %v", err, n.got)
	}
	may, fails = false, nil
	clk.Set(it.NextTry)
	if n, err := k.Sweep(t.Context(), wsp); n != 1 || err != nil {
		t.Fatalf("suspended: %d %v", n, err)
	}
	// One that the service says was moved to an earlier time is let go, and only the log says so.
	s.rows[key(*it)] = it
	it.NextTry = clk.Now()
	r.released = map[string]string{"Q1": "rescheduled"}
	told := len(n.got)
	log.Reset()
	if _, err := k.Sweep(t.Context(), wsp); err != nil || len(n.got) != told {
		t.Fatalf("suspended, released: %v, notices %v", err, n.got)
	}
	for _, part := range []string{"released", "level=WARN", "workspace=" + string(wsp), "acts_at=2026-12-16T09:00:00Z"} {
		if !strings.Contains(log.String(), part) {
			t.Errorf("the log lacks %s: %s", part, log)
		}
	}
}

// A notification that can't be delivered doesn't stop the keeper, and an item another gateway claimed meanwhile
// is left to it.
func TestKeeperClaimAndNotifyFailure(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	s := &items{rows: map[string]*store.KeptItem{}}
	it := item("Q1", clk.Now(), nil)
	s.rows[key(*it)] = it
	r := &renewer{s: s, outcome: func(pipeline.Renewal) (bool, error) {
		return false, kelso.New(problem.BrokerUnavailable, "")
	}}
	n := &notices{err: errors.New("no destination")}
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{}, Notifier: n, Clock: clk, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sweep(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	if it.Attempts != 1 || len(n.got) != 1 || it.NotifiedAt == nil {
		t.Fatalf("item %+v, notices %v", it, n.got)
	}
	// Claimed by another gateway between the read and the claim: not renewed here.
	clk.Set(it.NextTry)
	s.steal = true
	if _, err := k.Sweep(ctx, wsp); err != nil || len(r.got) != 1 || it.Attempts != 1 {
		t.Fatalf("a claimed item: renewals %d, attempts %d, %v", len(r.got), it.Attempts, err)
	}
}

// A renewal that releases its item (the service says it is no longer kelso's to keep: a draft rescheduled sooner in
// Slack) ends it, and the owner is told once. An item whose chain root is an app or a service has no user of its
// own: its notices go to the connection's owner, or to the workspace's owners.
func TestKeeperReleasedAndOwners(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	now := clk.Now()
	s := &items{rows: map[string]*store.KeptItem{}, owners: []core.UserID{"usr_a", "usr_b"}}
	rel, app, svc := item("QREL", now, nil), item("QAPP", now, nil), item("QSVC", now, nil)
	app.Chain = []string{"app_tool", "agt_x"}
	svc.Chain = []string{"svc_runner"}
	for _, it := range []*store.KeptItem{rel, app, svc} {
		s.rows[key(*it)] = it
	}
	r := &renewer{s: s, released: map[string]string{"QREL": "rescheduled sooner"}, outcome: func(rn pipeline.Renewal) (bool, error) {
		if strings.Contains(string(rn.Input), "QREL") {
			return true, nil
		}
		return true, kelso.New(problem.UpstreamError, "slack is down")
	}}
	n := &notices{}
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{}, Notifier: n, Clock: clk, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	if done, err := k.Sweep(ctx, wsp); err != nil || done != 0 {
		t.Fatalf("sweep: %d %v", done, err)
	}
	slices.Sort(n.got)
	want := []string{"usr_a: QAPP upstream_error 1", "usr_a: QSVC upstream_error 1", "usr_b: QAPP upstream_error 1",
		"usr_b: QSVC upstream_error 1", "usr_owner: QREL released"}
	if !slices.Equal(n.got, want) {
		t.Fatalf("notices %v, want %v", n.got, want)
	}
	if s.rows[key(*rel)] != nil || s.rows[key(*app)] == nil {
		t.Fatalf("rows %v", s.rows)
	}
}

// An item whose connection may not be used for it any more is ended at the service as the keeper, with the input that its
// renewal left, and its owner is told. One that can't be ended is named with the time it acts and tried again; consent given
// again meanwhile keeps it. Nothing is ended for another failure, or where the workspace lets nothing be ended.
func TestKeeperEndsWhatItMayNotRenew(t *testing.T) {
	ctx := t.Context()
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	now := clk.Now()
	acts := now.Add(7 * 24 * time.Hour)
	s := &items{rows: map[string]*store.KeptItem{}}
	fam := "fam_alive"
	for _, id := range []string{"QEND", "QGONE", "QSTUCK", "QMOVED", "QDOWN", pipeline.TentativeItem("call_1")} {
		it := item(id, now, &fam)
		it.ActsAt, it.Consumer = &acts, "app_maker"
		if pipeline.IsTentative(id) {
			it.Input = json.RawMessage(`{"channel":"C1","pending_at":"2027-04-12T09:00:00Z"}`) // nobody knows its id
		}
		s.rows[key(*it)] = it
	}
	row := func(id string) *store.KeptItem { return s.rows["con_a/slack.draft.renew/"+id] }
	withdrawn, stuck, resting := true, true, true
	pended := json.RawMessage(`{"channel":"C1","id":"QEND","pending_at":"2027-04-12T09:00:00Z"}`)
	gone := &kelso.Error{Code: problem.NotFound, Err: &kit.CallError{Code: problem.NotFound, Reason: "no draft"}}
	r := &renewer{s: s, released: map[string]string{"QMOVED": "rescheduled sooner"}}
	r.outcome = func(rn pipeline.Renewal) (bool, error) {
		switch {
		case rn.Item == "QDOWN":
			return true, kelso.New(problem.UpstreamError, "slack is down")
		case !withdrawn:
			return true, nil
		case rn.Item == "QEND":
			s.mu.Lock()
			row("QEND").Input = pended
			s.mu.Unlock()
		}
		return true, kelso.New(problem.UseNotPermitted, "")
	}
	r.ending = func(rn pipeline.Renewal) (bool, error) {
		if p := rn.Principal; p.ID != keeper.PrincipalID || p.Consumer() != "app_maker" || p.ManagedEpoch != 7 {
			t.Errorf("%s: ended by %+v", rn.Item, p)
		}
		switch {
		case rn.Item == "QEND" && string(rn.Input) != string(pended):
			t.Errorf("ended with %s", rn.Input)
		case rn.Item == "QSTUCK" && stuck:
			return true, kelso.New(problem.UpstreamError, "slack is down")
		case rn.Item == "QGONE", pipeline.IsTentative(rn.Item):
			return true, gone
		}
		return true, nil
	}
	n := &notices{}
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{alive: map[core.FamilyID]bool{core.FamilyID(fam): true}}, Notifier: n, Clock: clk,
		InUse: core.AlwaysInUse, MayKeep: core.AlwaysUsable,
		MayEnd: func(context.Context, core.WorkspaceID) (core.Begun, *kelso.Error, error) {
			if resting {
				return core.Begun{}, kelso.New(problem.WorkspaceSuspended, ""), nil
			}
			return core.Begun{Stops: 7}, nil, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	sweep := func(want ...string) {
		t.Helper()
		n.got = nil
		if done, err := k.Sweep(ctx, wsp); err != nil || done != 0 {
			t.Fatalf("sweep: %d %v", done, err)
		}
		slices.Sort(n.got)
		if !slices.Equal(n.got, want) {
			t.Fatalf("notices %v, want %v", n.got, want)
		}
	}
	tent := pipeline.TentativeItem("call_1")
	sweep("usr_owner: QDOWN upstream_error 1", "usr_owner: QEND use_not_permitted 1", "usr_owner: QGONE use_not_permitted 1",
		"usr_owner: QMOVED use_not_permitted 1", "usr_owner: QSTUCK use_not_permitted 1", "usr_owner: "+tent+" use_not_permitted 1")
	if len(r.ended) != 0 || len(s.rows) != 6 {
		t.Fatalf("ended %v while nothing may be", r.ended)
	}

	resting = false
	clk.Set(now.Add(25 * time.Hour))
	sweep("usr_owner: QDOWN upstream_error 2", "usr_owner: QEND ended", "usr_owner: QMOVED released",
		"usr_owner: QSTUCK not ended, acts 2026-12-21 upstream_error")
	if slices.Contains(r.ended, "QDOWN") || row("QEND") != nil || row("QGONE") != nil || row("QMOVED") != nil {
		t.Fatalf("ended %v, left %v", r.ended, s.rows)
	}
	if f := row("QSTUCK"); f == nil || f.Attempts != 2 || !f.NextTry.After(clk.Now()) {
		t.Fatalf("one that couldn't be ended: %+v", f)
	}
	if f := row(tent); f == nil || *f.LastError != "absent" {
		t.Fatalf("a tentative one after one absence: %+v", f)
	}

	// Somebody consents again: it is renewed, not ended.
	withdrawn, stuck, r.ended = false, false, nil
	delete(s.rows, "con_a/slack.draft.renew/QDOWN")
	delete(s.rows, "con_a/slack.draft.renew/"+tent)
	clk.Set(row("QSTUCK").NextTry)
	if done, err := k.Sweep(ctx, wsp); err != nil || done != 1 || len(r.ended) != 0 || row("QSTUCK") != nil {
		t.Fatalf("after consent: %d %v, ended %v", done, err, r.ended)
	}
}

// A tentative record (pipeline.TentativeItem: a draft kelso asked for whose answer it never recorded) is renewed like
// any item, which keeps the draft when the renewal finds it. Found absent, it is looked for again
// pipeline.TentativeWait later, nobody told; absent a second time running, it is dropped: the draft was never made.
// Any other failure is retried and notified as a renewal's.
func TestKeeperTentative(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	now := clk.Now()
	s := &items{rows: map[string]*store.KeptItem{}}
	tent := func(call string, at time.Time) *store.KeptItem {
		it := item(pipeline.TentativeItem(core.CallID(call)), at, nil)
		it.Input = json.RawMessage(`{"channel":"C1","pending_at":"2027-04-12T09:00:00Z","posts_at":"2027-04-12T09:00:00Z","digest":"d"}`)
		return it
	}
	for _, it := range []*store.KeptItem{tent("call_never", now), tent("call_late", now), tent("call_down", now)} {
		s.rows[key(*it)] = it
	}
	gone := &kelso.Error{Code: problem.NotFound, Err: &kit.CallError{Code: problem.NotFound, Reason: "no draft"}}
	found := false
	r := &renewer{s: s, outcome: func(rn pipeline.Renewal) (bool, error) {
		switch rn.Item {
		case pipeline.TentativeItem("call_late"):
			if found {
				return true, nil
			}
			return true, gone
		case pipeline.TentativeItem("call_down"):
			return true, kelso.New(problem.UpstreamError, "slack is down")
		}
		return true, gone
	}}
	n := &notices{}
	k, err := keeper.New(keeper.Config{Items: s, Renewer: r, Lineage: lineage{}, Notifier: n, Clock: clk, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	if done, err := k.Sweep(ctx, wsp); err != nil || done != 0 {
		t.Fatalf("first sweep: %d %v", done, err)
	}
	for _, call := range []string{"call_never", "call_late"} {
		f := s.rows["con_a/slack.draft.renew/"+pipeline.TentativeItem(core.CallID(call))]
		if f == nil || f.LastError == nil || *f.LastError != "absent" || !f.NextTry.Equal(now.Add(pipeline.TentativeWait)) || f.NotifiedAt != nil {
			t.Fatalf("%s after one absence: %+v", call, f)
		}
	}
	down := s.rows["con_a/slack.draft.renew/"+pipeline.TentativeItem("call_down")]
	if down == nil || *down.LastError != string(problem.UpstreamError) || !down.NextTry.Equal(now.Add(time.Minute)) || down.NotifiedAt == nil {
		t.Fatalf("a failing tentative renewal: %+v", down)
	}
	if want := []string{"usr_owner: " + pipeline.TentativeItem("call_down") + " upstream_error 1"}; !slices.Equal(n.got, want) {
		t.Fatalf("notices %v, want %v", n.got, want)
	}
	// Minutes later: call_never is absent again and dropped; call_late's draft has shown up and is renewed.
	found = true
	clk.Set(now.Add(pipeline.TentativeWait))
	if done, err := k.Sweep(ctx, wsp); err != nil || done != 1 {
		t.Fatalf("second sweep: %d %v", done, err)
	}
	for _, call := range []string{"call_never", "call_late"} {
		if f := s.rows["con_a/slack.draft.renew/"+pipeline.TentativeItem(core.CallID(call))]; f != nil {
			t.Fatalf("%s after the second sweep: %+v", call, f)
		}
	}
	if len(n.got) != 1 {
		t.Fatalf("notices %v", n.got)
	}
}
