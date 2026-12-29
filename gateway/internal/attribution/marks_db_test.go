package attribution_test

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/manifest"
)

type dbWorld struct {
	ctx   context.Context
	st    *store.Store
	wsp   core.WorkspaceID
	con   core.ConnectionID
	owner core.PrincipalID
	clock *testkit.Clock
}

func newDBWorld(t *testing.T) *dbWorld {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &dbWorld{ctx: ctx, st: st, wsp: res.WorkspaceID, con: core.ConnectionID(ids.New(ids.PrefixConnection)),
		owner: core.PrincipalID(res.OwnerID), clock: clock}
	group := ids.New(ids.PrefixBrokerGroup)
	seed := fmt.Sprintf(`-- +goose Up
INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', '%[2]s', 'default');
INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
VALUES ('%[1]s', '%[3]s', 'gitlab', 'gitlab', 1, '%[2]s', 'active', 'tunnel');
`, w.wsp, group, w.con)
	if err := testkit.Seed(ctx, db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(seed)}}); err != nil {
		t.Fatal(err)
	}
	return w
}

var gitlabish = &manifest.Manifest{ID: "gitlab", Watches: map[string]manifest.WatchSpec{
	"gitlab.issue.changed": {Subject: &manifest.WatchSubject{ID: "i",
		Args: map[string]string{"project": "/project_id", "iid": "/iid"},
		Ops:  []string{"gitlab.issue.close", "gitlab.issue.note.create"}}},
}}

// TestLogRecordsAndFindsWrites: a write by an agent of the owner is recorded with its via; the owner's own write
// in a web session and a read record nothing; marks are found only for the writer's root, the item and the time
// range, and are swept after Retention.
func TestLogRecordsAndFindsWrites(t *testing.T) {
	w := newDBWorld(t)
	l := attribution.NewLog(attribution.NewIndex(gitlabish), w.clock)
	agent := core.Principal{Workspace: w.wsp, ID: "agt_1", Kind: "agent", App: "app_board",
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner, "agt_1"}}}
	web := core.Principal{Workspace: w.wsp, ID: w.owner, Kind: "user", WebSession: "wss_1",
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}}
	desc := func(p core.Principal, op, kind string) core.Descriptor {
		return core.Descriptor{Workspace: w.wsp, Principal: p,
			Connection: core.ConnectionRef{ID: w.con, Connector: "gitlab"},
			Op:         &core.OpRef{ID: op, Version: 1, Kind: kind},
			Args:       map[string]any{"project": float64(42), "iid": float64(118), "body": "hello"},
			Targets:    map[string][]string{"project": {"42"}}}
	}
	record := func(call core.CallID, d core.Descriptor) {
		t.Helper()
		if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { return l.RecordWrite(w.ctx, q, call, d) }); err != nil {
			t.Fatal(err)
		}
	}
	record("call_1", desc(agent, "gitlab.issue.note.create", "write"))
	record("call_1", desc(agent, "gitlab.issue.note.create", "write")) // a retry records once
	record("call_2", desc(web, "gitlab.issue.close", "write"))
	record("call_3", desc(agent, "gitlab.issue.get", "read"))
	key := attribution.Key(w.con, "gitlab.issue", map[string]string{"project": "42", "iid": "118"})
	now := w.clock.Now()
	find := func(root core.PrincipalID, keys [][32]byte, from, to time.Time) []attribution.Mark {
		t.Helper()
		var out []attribution.Mark
		if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			var err error
			out, err = l.Marks(w.ctx, q, w.wsp, w.con, root, keys, from, to)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ms := find(w.owner, [][32]byte{key}, now.Add(-time.Minute), now.Add(time.Minute))
	if len(ms) != 1 || ms[0].Via != (attribution.Via{Kind: "agent", App: "app_board"}) || ms[0].Client != "agt_1" ||
		ms[0].Key != key || ms[0].Call != "call_1" {
		t.Fatalf("marks = %+v", ms)
	}
	if ms := find("usr_other", [][32]byte{key}, now.Add(-time.Minute), now.Add(time.Minute)); len(ms) != 0 {
		t.Fatalf("another root sees %+v", ms)
	}
	if ms := find(w.owner, [][32]byte{{9}}, now.Add(-time.Minute), now.Add(time.Minute)); len(ms) != 0 {
		t.Fatalf("another item: %+v", ms)
	}
	if ms := find(w.owner, [][32]byte{key}, now.Add(time.Second), now.Add(time.Minute)); len(ms) != 0 {
		t.Fatalf("outside the range: %+v", ms)
	}
	if ms := find(w.owner, nil, now.Add(-time.Minute), now.Add(time.Minute)); ms != nil {
		t.Fatalf("no keys: %+v", ms)
	}
	w.clock.Advance(attribution.Retention)
	if ms := find(w.owner, [][32]byte{key}, now.Add(-time.Minute), now.Add(time.Minute)); len(ms) != 0 {
		t.Fatalf("an expired mark is found: %+v", ms)
	}
	var swept int64
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		swept, err = l.Sweep(w.ctx, q, w.wsp)
		return err
	}); err != nil || swept != 1 {
		t.Fatalf("swept %d, %v", swept, err)
	}
}

// TestMarksPages: Marks reads every page of the query, not only the first: more marks than a page, at equal times
// too, all come back once.
func TestMarksPages(t *testing.T) {
	w := newDBWorld(t)
	l := attribution.NewLog(attribution.NewIndex(gitlabish), w.clock)
	agent := core.Principal{Workspace: w.wsp, ID: "agt_1", Kind: "agent", Chain: core.Chain{IDs: []core.PrincipalID{w.owner, "agt_1"}}}
	const n = 1234
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		for i := range n {
			if i%3 == 0 {
				w.clock.Advance(time.Millisecond)
			}
			d := core.Descriptor{Workspace: w.wsp, Principal: agent, Connection: core.ConnectionRef{ID: w.con, Connector: "gitlab"},
				Op: &core.OpRef{ID: "gitlab.issue.close", Version: 1, Kind: "write"}, Args: map[string]any{"project": 42, "iid": 118}}
			if err := l.RecordWrite(w.ctx, q, core.CallID(fmt.Sprintf("call_%05d", i)), d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	key := attribution.Key(w.con, "gitlab.issue", map[string]string{"project": "42", "iid": "118"})
	var ms []attribution.Mark
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		ms, err = l.Marks(w.ctx, q, w.wsp, w.con, w.owner, [][32]byte{key}, w.clock.Now().Add(-time.Hour), w.clock.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, m := range ms {
		seen[m.Call] = true
		if i > 0 && m.At.After(ms[i-1].At) {
			t.Fatalf("not newest first at %d", i)
		}
	}
	if len(ms) != n || len(seen) != n {
		t.Fatalf("%d marks, %d distinct; want %d", len(ms), len(seen), n)
	}
}
