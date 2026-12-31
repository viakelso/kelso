package store_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Calls add up for each day and caller, and old days go with the first call of a new one, only the connection's own.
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
	add := func(con, day, keep, consumer string, weight int64) {
		t.Helper()
		in(func(q *store.Queries) error {
			return q.MCPUsageAdd(ctx, store.MCPUsageAddParams{WorkspaceID: wsp, ConnectionID: con, Server: "mail", Day: day, KeepFrom: keep,
				Consumer: consumer, Weight: weight})
		})
	}
	add("con_a", "2027-01-01", "2026-12-01", "programs", 10)
	add("con_a", "2027-01-01", "2026-12-01", "programs", 1)
	add("con_a", "2027-01-01", "2026-12-01", "app_01", 1)
	add("con_b", "2027-01-01", "2026-12-01", "programs", 2)
	add("con_a", "2027-02-10", "2027-01-06", "programs", 3)
	got := map[string]int64{}
	in(func(q *store.Queries) error {
		rows, err := q.MCPUsageSince(ctx, wsp, "2027-01-01")
		for _, r := range rows {
			got[r.ConnectionID+" "+r.Day+" "+r.Consumer] = r.Used
		}
		return err
	})
	if len(got) != 2 || got["con_b 2027-01-01 programs"] != 2 || got["con_a 2027-02-10 programs"] != 3 {
		t.Errorf("after the prune: %v", got)
	}
}
