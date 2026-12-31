package store_test

import (
	"context"
	"log/slog"
	"maps"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
)

// Calls add up for each day and caller, and a row that is locked elsewhere holds up its own count only, for a short time.
func TestMCPUsage(t *testing.T) {
	db, st, _ := openBoth(t)
	ctx := context.Background()
	f := team.New(t, db)
	wsp := f.Workspace("one")
	in := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), fn); err != nil {
			t.Fatal(err)
		}
	}
	f.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'default')`, wsp)
	for _, con := range []string{"con_a", "con_b"} {
		f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, broker_group_id, origin)
			VALUES ($1, $2, $2, 'demo', 1, 'shared', 'bgr_a', 'tunnel')`, wsp, con)
	}
	add := func(con, day, consumer string, weight int64) {
		t.Helper()
		in(func(q *store.Queries) error {
			return q.MCPUsageAdd(ctx, store.MCPUsageAddParams{WorkspaceID: wsp, ConnectionID: con, Server: "mail", Day: day,
				Consumer: consumer, Weight: weight})
		})
	}
	add("con_a", "2027-01-01", "programs", 10)
	add("con_a", "2027-01-01", "programs", 1)
	add("con_a", "2027-01-01", "app_01", 1)
	add("con_b", "2027-01-01", "programs", 2)

	// Another gateway holds con_a's row for longer than a count waits.
	locked, free := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
			err := q.MCPUsageAdd(ctx, store.MCPUsageAddParams{WorkspaceID: wsp, ConnectionID: "con_a", Server: "mail",
				Day: "2027-01-01", Consumer: "programs", Weight: 100})
			close(locked)
			<-free
			return err
		}); err != nil {
			t.Error(err)
		}
	})
	<-locked
	log := opruntime.NewUsageLog(st.WithWorkspace, slog.New(slog.DiscardHandler))
	run, stop := context.WithCancel(ctx)
	end := sync.OnceFunc(func() { stop(); close(free); wg.Wait() })
	defer end() // a failed test lets go of the row too
	wg.Go(func() { log.Run(run) })
	for _, con := range []string{"con_a", "con_b"} {
		log.Count(store.MCPUsageAddParams{WorkspaceID: wsp, ConnectionID: con, Server: "mail", Day: "2027-01-01", Consumer: "programs", Weight: 1000})
	}
	for start := time.Now(); f.Count(`SELECT count(*) FROM mcp_usage WHERE workspace_id = $1 AND used = 1002`, wsp) == 0; {
		if time.Since(start) > 20*time.Second {
			t.Fatal("a locked row holds up the other counts")
		}
		time.Sleep(20 * time.Millisecond)
	}
	end()
	got := map[string]int64{}
	in(func(q *store.Queries) error {
		rows, err := q.MCPUsageSince(ctx, wsp, "2027-01-01")
		for _, r := range rows {
			got[r.ConnectionID+" "+r.Day+" "+r.Consumer] = r.Used
		}
		return err
	})
	if want := map[string]int64{"con_a 2027-01-01 programs": 111, "con_a 2027-01-01 app_01": 1, "con_b 2027-01-01 programs": 1002}; !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
}
