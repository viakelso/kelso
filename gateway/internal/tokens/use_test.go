package tokens_test

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// exec runs a statement in the workspace's tables as the owner of the database.
func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Admin.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

// usedBefore moves an access's last use that far back, recorded with a lag of so many seconds.
func (e *env) usedBefore(access core.FamilyID, ago time.Duration, lag int) {
	e.t.Helper()
	e.exec(`UPDATE token_families SET last_used_at = clock_timestamp() - make_interval(secs => $2), use_lag_s = $3 WHERE id = $1`,
		string(access), ago.Seconds(), lag)
}

// lastUse is how long ago the access was last used, and the lag it was recorded with.
func (e *env) lastUse(access core.FamilyID) (ago time.Duration, lag int) {
	e.t.Helper()
	var s float64
	if err := e.db.Admin.QueryRow(e.ctx, `SELECT extract(epoch FROM clock_timestamp() - last_used_at)::float8, use_lag_s
		FROM token_families WHERE id = $1`, string(access)).Scan(&s, &lag); err != nil {
		e.t.Fatal(err)
	}
	return time.Duration(s * float64(time.Second)), lag
}

const (
	day    = 24 * time.Hour
	daySec = 86400
)

// Work counts for the access it was done under: with a token exchanged for /mcp too, and that of an app's or an agent's
// helpers. It counts for nobody when a person's sign-in lent the agent: else the sign-in never ended. The migration says the
// same of the families that were there before it.
func TestWhoseUse(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	want := map[core.FamilyID]core.FamilyID{p.Family: p.Family}
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	want[mcp.Family] = p.Family

	a, ak := e.agent(p, "lent")
	lentTok := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken
	lent := e.mustVerify(lentTok, ak)
	b, bk := e.agent(lent, "lent-helper")
	want[lent.Family] = ""
	want[e.mustVerify(e.mustExchange(lentTok, b, bk, exch{scope: "ops:read"}).AccessToken, bk).Family] = ""

	// An app's access is the same but for its app_id, and the family of its agent the same as a lent one but for its parent.
	_, _, app := e.device(allScope)
	e.exec(`UPDATE token_families SET app_id = 'app_x' WHERE id = $1`, string(app.Family))
	apps := core.FamilyID(ids.New(ids.PrefixFamily))
	e.exec(`INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, depth, expires_at)
		SELECT workspace_id, $1, principal_id, $2, root_principal_id, level, depth, expires_at FROM token_families WHERE id = $3`,
		string(apps), string(app.Family), string(lent.Family))
	want[app.Family], want[apps] = app.Family, app.Family

	own, ok := e.agent(e.web(e.owner), "own-login")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), own.ID, core.AgentLoginRequest{TTL: 8 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ownTok, err := e.refreshAt(ok, l.RefreshTokens["/v1"])
	if err != nil {
		t.Fatal(err)
	}
	agent := e.mustVerify(ownTok.AccessToken, ok)
	want[agent.Family] = agent.Family
	h, hk := e.agent(agent, "own-helper")
	e.keyOf[ownTok.AccessToken] = ok
	want[e.mustVerify(e.mustExchange(ownTok.AccessToken, h, hk, exch{scope: "ops:read"}).AccessToken, hk).Family] = agent.Family

	tk := tokenstest.NewES256()
	e.signedIn(e.owner, tk)
	top := e.mustVerify(e.topToken(tk).AccessToken, tk)
	want[top.Family] = "" // it can't be renewed and has an end of its own

	check := func(when string) {
		t.Helper()
		for fam, access := range want {
			var got string
			var used, root bool
			if err := e.db.Admin.QueryRow(e.ctx, `SELECT coalesce(counts_for, ''), last_used_at IS NOT NULL, parent_family_id IS NULL
				FROM token_families WHERE id = $1`, string(fam)).Scan(&got, &used, &root); err != nil {
				t.Fatal(err)
			}
			if got != string(access) || used != (root && access != "") {
				t.Errorf("%s: %s counts for %q, want %q; has a last use: %v", when, fam, got, access, used)
			}
		}
	}
	check("made now")

	src, err := fs.ReadFile(migrations.FS, "0027_access_last_use.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, fill, _ := strings.Cut(string(src), "-- The families from before")
	fill, _, ok2 := strings.Cut(fill, "-- +goose Down")
	if !ok2 {
		t.Fatal("the migration has no part for the families from before")
	}
	e.exec(`UPDATE token_families SET counts_for = NULL, last_used_at = NULL, use_lag_s = NULL,
		created_at = clock_timestamp() - interval '20 days'`)
	e.exec(`UPDATE refresh_tokens SET created_at = clock_timestamp() - CASE family_id WHEN $1 THEN interval '3 days'
		WHEN $2 THEN interval '1 day' ELSE interval '10 days' END`, string(mcp.Family), string(lent.Family))
	e.exec("--" + fill)
	check("made before")
	// The newest renewal under the access, but none of the agent it lent.
	if ago, lag := e.lastUse(p.Family); ago.Round(time.Hour) != 3*day || lag != daySec {
		t.Errorf("last used %s ago, lag %d", ago, lag)
	}
}

// A use is recorded once within its lag. The smaller of the stored lag and that of now decides: else a use would be lost
// that was recorded under a tight limit, before it was loosened. A gateway's own clock, here a century ahead, has no part.
func TestUseIsRecordedOnceWithinItsLag(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	for _, c := range []struct {
		name     string
		ago      time.Duration
		lag      int
		recorded bool
	}{
		{"within the lag", 23 * time.Hour, daySec, false},
		{"after it", 25 * time.Hour, daySec, true},
		{"within that of now, after a tight one", 23 * time.Hour, 2880, true},
		{"after that of now, within a longer one", 25 * time.Hour, 2 * daySec, true},
	} {
		e.usedBefore(p.Access, c.ago, c.lag)
		now := e.mustVerify(dev.AccessToken, dk)
		if now.UseDue != c.recorded {
			t.Errorf("%s: due %v", c.name, now.UseDue)
		}
		if ago, _ := e.lastUse(p.Access); ago < c.ago {
			t.Errorf("%s: a request that did nothing yet was recorded", c.name)
		}
		// Of two requests at once, the second is as sure as the first that a use is due.
		now.UseDue = true
		e.svc.Used(e.ctx, now)
		ago, lag := e.lastUse(p.Access)
		if recorded := ago < time.Hour; recorded != c.recorded || recorded && lag != daySec {
			t.Errorf("%s: last used %s ago with lag %d", c.name, ago, lag)
		}
	}
}

// Renewing and exchanging isn't use: a client does it on a timer.
func TestRenewingIsNoUse(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	e.usedBefore(p.Access, 5*day, daySec)
	r, err := e.refreshAt(dk, dev.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.resourceExchange(r.AccessToken, dk, r.AccessToken, issuer+"/mcp", ""); err != nil {
		t.Fatal(err)
	}
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Errorf("last used %s ago", ago)
	}
}

// An access that ended records no use, also when the use waited for the end to be committed.
func TestAnEndedAccessRecordsNoUse(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	p.UseDue = true
	e.usedBefore(p.Access, 5*day, daySec)
	tx, err := e.db.Admin.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	if _, err := tx.Exec(e.ctx, `UPDATE token_families SET revoked_at = now() WHERE id = $1`, string(p.Access)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); e.svc.Used(e.ctx, p) }()
	for waits := false; !waits; time.Sleep(5 * time.Millisecond) {
		select {
		case <-done:
			t.Fatal("a use didn't wait for the end")
		default:
		}
		if err := e.db.Admin.QueryRow(e.ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waits); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Error("recorded after it was revoked")
	}

	_, _, q := e.device(allScope)
	q.UseDue = true
	e.usedBefore(q.Access, 5*day, daySec)
	e.exec(`UPDATE token_families SET not_after = clock_timestamp() - interval '1 second' WHERE id = $1`, string(q.Access))
	e.svc.Used(e.ctx, q)
	if ago, _ := e.lastUse(q.Access); ago < 5*day {
		t.Error("recorded after its chosen end")
	}
}

// A round of an active watch is a use of the access it belongs to, for each access that shares the source. That of a lent
// agent is nobody's, and neither a paused watch nor one that no broker works on is use.
func TestAWatchKeepsItsAccessInUse(t *testing.T) {
	e := setup(t)
	w := string(e.wsp)
	_, _, p := e.device(allScope)
	_, _, same := e.device(allScope)
	_, _, paused := e.device(allScope)
	_, _, idle := e.device(allScope)
	lender, _, lp := e.device(allScope)
	a, ak := e.agent(lp, "lent")
	lent := e.mustVerify(e.mustExchange(lender.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken, ak)

	e.exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, w)
	e.exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, 'con_a', 'a', 'github', 1, 'bgr_a', 'active', 'tunnel')`, w)
	e.exec(`INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref) VALUES ($1, 'sub_a', $2, 'c', '\x00', 'k')`,
		w, string(e.owner))
	for id, s := range map[string]struct{ status, exp string }{"src_a": {"active", "1 hour"}, "src_failing": {"failing", "1 hour"},
		"src_over": {"active", "-1 hour"}} {
		e.exec(`INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp, status)
			VALUES ($1, $2, 'con_a', 'k', '\x00', convert_to($2, 'UTF8'), $3, 60, 60, 60, clock_timestamp() + $4::text::interval, $5)`,
			w, id, string(e.owner), s.exp, s.status)
	}
	watch := func(by core.Principal, source, status string) {
		t.Helper()
		var why *string
		if status == "paused" {
			s := "user"
			why = &s
		}
		e.exec(`INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s,
			owner_principal_id, chain, root_principal_id, client, principal, status, paused_reason)
			VALUES ($1, $2, 'con_a', 'k', '{}', '{e}', 'sub_a', $3, 60, $4, ARRAY[$4], $4, 'c', jsonb_build_object('family', $5::text), $6, $7)`,
			w, ids.New(ids.PrefixWatch), source, string(e.owner), string(by.Family), status, why)
	}
	watch(p, "src_a", "active")
	watch(same, "src_a", "active")
	watch(lent, "src_a", "active")
	watch(paused, "src_a", "paused")
	watch(idle, "src_failing", "active")
	watch(idle, "src_over", "active")
	all := []core.Principal{p, same, lp, paused, idle}
	for _, x := range all {
		e.usedBefore(x.Access, 5*day, daySec)
	}
	if err := e.svc.UsedByWatches(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	for i, used := range []bool{true, true, false, false, false} {
		if ago, _ := e.lastUse(all[i].Access); (ago < time.Hour) != used {
			t.Errorf("access %d: last used %s ago, want used %v", i, ago, used)
		}
	}
}
