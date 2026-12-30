package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A lease counts from Hold until its time is over or it is given up, by the database's clock.
func TestLease(t *testing.T) {
	db, _ := open(t, 1)
	idn, fix := openIdentity(t, db), team.New(t, db)
	leases := fix.Ident("gateway_leases")
	a, b := idn.NewLease(), idn.NewLease()
	hold := func(l *store.Lease) string {
		t.Helper()
		id, err := l.Hold(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	sees := func(l *store.Lease, id string, want bool) {
		t.Helper()
		live, err := l.Live(t.Context())
		if err != nil || live[id] != want {
			t.Fatalf("live: %t, want %t: %v", live[id], want, err)
		}
	}
	claims := func(id string, want bool) { // as the claiming statement asks, with the workspace role
		t.Helper()
		var live bool
		if err := db.App.QueryRow(t.Context(), `SELECT kelso_lease_live($1)`, id).Scan(&live); err != nil || live != want {
			t.Fatalf("may claim: %t, want %t: %v", live, want, err)
		}
	}
	ida, idb := hold(a), hold(b)
	if ida == idb {
		t.Fatal("two gateways with one id")
	}
	sees(b, ida, true)
	claims(ida, true)
	claims("nobody", false)
	if n := fix.Count(`SELECT count(*) FROM `+leases+` WHERE until BETWEEN clock_timestamp() + $1::interval - interval '10 s' AND
		clock_timestamp() + $1::interval`, store.LeaseTime.String()); n != 2 {
		t.Fatalf("%d leases last for LeaseTime", n)
	}
	fix.Exec(`UPDATE ` + leases + ` SET until = clock_timestamp()`)
	sees(b, ida, false)
	claims(ida, false)
	sees(a, ida, true) // the one that asks runs
	if hold(a) != ida {
		t.Fatal("another id after the renewal")
	}
	claims(ida, true) // the other one's has still run out
	claims(idb, false)
	sees(b, ida, true)

	// A lease that runs out while a transaction waits is over for that transaction.
	tx, err := db.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	var before, after bool
	if err := tx.QueryRow(t.Context(), `SELECT kelso_lease_live($1)`, ida).Scan(&before); err != nil {
		t.Fatal(err)
	}
	fix.Exec(`UPDATE ` + leases + ` SET until = clock_timestamp()`)
	if err := tx.QueryRow(t.Context(), `SELECT kelso_lease_live($1)`, ida).Scan(&after); err != nil || !before || after {
		t.Fatalf("live %t, then %t: %v", before, after, err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Keep renews without being asked, removes what is long over, and gives the lease up at the end.
	fix.Exec(`UPDATE ` + leases + ` SET until = clock_timestamp() - interval '2 days'`)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { a.Keep(ctx, func(err error) { t.Error(err) }); close(done) }()
	for end := time.Now().Add(10 * time.Second); fix.Count(`SELECT count(*) FROM `+leases+` WHERE until > clock_timestamp()`) != 1; {
		if time.Now().After(end) {
			t.Fatal("Keep holds no lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if n := fix.Count(`SELECT count(*) FROM ` + leases); n != 0 {
		t.Fatalf("%d leases are left", n)
	}
}

// The search for notifications finds a workspace as long as the dispatch would do something there, and no other.
func TestNotifyWork(t *testing.T) {
	db, s := open(t, 1)
	a, b := storetest.TwoWorkspaces(t, db, s, nil)
	fix, now := team.New(t, db), time.Now()
	for _, w := range []storetest.Workspace{a, b} {
		fix.Exec(`INSERT INTO notify_settings (workspace_id, user_id, kind, dest_enc, dest_wdek, dest_kref, created_at, updated_at)
			VALUES ($1, $2, 'ntfy', '\x00', '\x00', 'k', now(), now())`, string(w.ID), string(w.Owner))
		fix.Exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, op, tier, dh, summary,
			policy_version, approvers, expires_at) VALUES ($1, 'apr_a', 'call_a', $2, $2, ARRAY[$2], '\x00', 'fam_a', 'kelso.settings.team@1', 'op', '\x00', 's',
			'\x00', '{}', now() + interval '1 hour')`, string(w.ID), string(w.Owner))
	}
	for _, c := range []struct {
		what, settings, approval string
		found                    bool
	}{
		{"nobody was told", "", "", true},
		{"told", "notified_ids = '{apr_a}'", "", false},
		{"told of another", "notified_ids = '{apr_b}'", "", true},
		{"told, now decided", "notified_ids = '{apr_a}'", "status = 'denied'", true},
		{"told, now expired", "notified_ids = '{apr_a}'", "expires_at = now() - interval '1 minute'", true},
		{"decided", "", "status = 'denied'", false},
		{"expired", "", "expires_at = now() - interval '1 minute'", false},
		{"a reminder is due", "notified_ids = '{apr_a}', reminder_due = now() - interval '1 minute'", "", true},
		{"a reminder is to come", "notified_ids = '{apr_a}', reminder_due = now() + interval '1 minute'", "", false},
		{"turned off", "enabled = false", "", false},
		{"the destination fails", "failing = true", "", false},
		{"another gateway sends", "lease_until = now() + interval '1 minute'", "", false},
		{"another gateway ended while it sent", "lease_until = now() - interval '1 minute'", "", true},
		{"a pause after a failure", "retry_at = now() + interval '1 minute'", "", false},
		{"the pause is over", "retry_at = now() - interval '1 minute'", "", true},
	} {
		fix.Exec(`UPDATE notify_settings SET enabled = true, failing = false, notified_ids = '{}', reminder_due = NULL, lease_until = NULL, retry_at = NULL`)
		fix.Exec(`UPDATE approvals SET status = 'pending', expires_at = now() + interval '1 hour'`)
		if c.settings != "" {
			fix.Exec(`UPDATE notify_settings SET `+c.settings+` WHERE workspace_id = $1`, string(a.ID))
		}
		if c.approval != "" {
			fix.Exec(`UPDATE approvals SET `+c.approval+` WHERE workspace_id = $1`, string(a.ID))
		}
		got, err := s.NotifyWork(t.Context(), []ids.WorkspaceID{a.ID, b.ID}, now)
		if err != nil || slices.Contains(got, a.ID) != c.found || !slices.Contains(got, b.ID) {
			t.Errorf("%s: found %v, want %t for %s and always %s: %v", c.what, got, c.found, a.ID, b.ID, err)
		}
	}
	if got, err := s.NotifyWork(t.Context(), []ids.WorkspaceID{a.ID}, now); err != nil || slices.Contains(got, b.ID) {
		t.Errorf("found %v, asked only for %s: %v", got, a.ID, err)
	}
}
