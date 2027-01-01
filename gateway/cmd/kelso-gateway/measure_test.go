package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
)

// TestMeasureBackgroundWork measures the searches and first rounds of the background work (16 Background work with many
// workspaces). It fails for no time, however long, and runs only when asked for; 10,000 workspaces take about half an hour:
//
//	KELSO_MEASURE_WORKSPACES  how many quiet workspaces
//	KELSO_MEASURE_CPU         the cpu.stat of the database's control group, for the processor time it used; optional
func TestMeasureBackgroundWork(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("KELSO_MEASURE_WORKSPACES"))
	if n == 0 {
		t.Skip("a measurement: set KELSO_MEASURE_WORKSPACES")
	}
	const busy, gateways, window = 100, 3, 40 * time.Second
	quiet := slog.New(slog.DiscardHandler)
	home, _, _ := newSides(t)
	ctx, m := t.Context(), &measuring{side: home, t: t, fix: team.New(t, home.db)}
	began := time.Now()
	m.fill(n)
	t.Logf("%d workspaces made in %s", n, time.Since(began).Round(time.Second))
	all := []*gateway{home.gateway}
	for len(all) < gateways {
		g, err := assemble(ctx, serveFlags{dir: os.Getenv("KELSO_STATE_DIR"), listen: "127.0.0.1:0", unboundSessions: true, auditRetentionDays: 400}, quiet)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.close)
		all = append(all, g)
	}
	for _, g := range all {
		go g.lease.Keep(ctx, func(err error) {
			if ctx.Err() == nil {
				t.Errorf("lease: %v", err)
			}
		})
	}

	m.start("first start, one gateway", all[:1], nil, 0)
	m.searches("quiet", "", all)
	m.makeBusy(busy, all[0])
	m.searches(fmt.Sprintf("with %d busy", busy), "", all)
	m.start(fmt.Sprintf("one gateway, then %d busy", busy), all[:1], m.wsps[:busy], window)
	m.start(fmt.Sprintf("%d gateways, then %d busy", gateways, busy), all, m.wsps[:busy], window)
	m.manageAll()
	m.searches("all managed", "approvals", all) // the one that reads the managed workspaces
}

type measuring struct {
	*side
	t    *testing.T
	fix  *team.T
	wsps []core.WorkspaceID
}

// fill makes n workspaces as the product does, each with an owner who signed in, a connection, notifications, and a past.
func (m *measuring) fill(n int) {
	m.wsps = make([]core.WorkspaceID, n)
	next := make(chan int)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for i := range next {
				id, err := m.st.CreateWorkspace(m.t.Context(), m.idn, store.WorkspaceParams{Name: "w", Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
					return errors.Join(m.keys.Backend(ctx, wsp), m.keys.Provision(ctx, q, wsp))
				}})
				if err != nil {
					m.t.Error(err)
					continue
				}
				m.wsps[i] = id
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	if m.t.Failed() {
		m.t.FailNow()
	}
	for part := range slices.Chunk(m.wsps, 500) {
		for _, stmt := range []string{
			`INSERT INTO ` + m.fix.Ident("accounts") + ` (id, display_name) SELECT 'acc_' || substr(w, 5), 'o' FROM unnest($1::text[]) w`,
			`INSERT INTO users (workspace_id, id, handle, display_name, account_id) SELECT w, 'usr_' || substr(w, 5), 'owner', 'o', 'acc_' || substr(w, 5) FROM unnest($1::text[]) w`,
			`INSERT INTO role_bindings (workspace_id, id, user_id, role_id) SELECT workspace_id, 'rbd_' || substr(workspace_id, 5), 'usr_' || substr(workspace_id, 5), id
				FROM roles WHERE name = 'owner' AND workspace_id = ANY ($1)`,
			`INSERT INTO ` + m.fix.Ident("memberships") + ` (account_id, workspace_id, user_id) SELECT 'acc_' || substr(w, 5), w, 'usr_' || substr(w, 5) FROM unnest($1::text[]) w`,
			`INSERT INTO broker_groups (workspace_id, id, name) SELECT w, 'bgr_a', 'a' FROM unnest($1::text[]) w`,
			`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
				SELECT w, 'con_a', 'a', 'github', 1, 'bgr_a', 'active', 'tunnel' FROM unnest($1::text[]) w`,
			`INSERT INTO devices (workspace_id, id, user_id) SELECT w, 'dev_a', 'usr_' || substr(w, 5) FROM unnest($1::text[]) w`,
			`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, not_after)
				SELECT w, 'fam_a', 'dev_a', 'usr_' || substr(w, 5), 'standard', now() + interval '90 days' FROM unnest($1::text[]) w`,
			`INSERT INTO notify_settings (workspace_id, user_id, kind, dest_enc, dest_wdek, dest_kref, created_at, updated_at)
				SELECT w, 'usr_' || substr(w, 5), 'webhook', '\x00', '\x00', 'k', now(), now() FROM unnest($1::text[]) w`,
			// Below the numbers the log gives, so it goes on as if they weren't there.
			`INSERT INTO audit_entries (workspace_id, id, kind, seq, prev_hash, sequenced_at, body, entry, salt, commit_hash, leaf_hash, created_at)
				SELECT w, 'aud_old' || i, 'call', -i, sha256('a'), now(), convert_to(repeat('x', 400), 'UTF8'), jsonb_build_object('event', 'call.done', 'x', repeat('x', 300)), sha256('b'),
					sha256('c'), sha256('d'), now() - i * interval '1 hour' FROM unnest($1::text[]) w, generate_series(1, 50) i`,
			`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh, summary,
				policy_version, approvers, expires_at, status) SELECT w, 'apr_old' || i, 'call_' || i, 'dev_a', 'usr_' || substr(w, 5), ARRAY['dev_a'], '\x00', 'fam_a', 'con_a', 'x.y@1', 'op', '\x00', 's',
				'\x00', '{}', now() - interval '1 day', 'executed' FROM unnest($1::text[]) w, generate_series(1, 20) i`,
		} {
			m.fix.Exec(stmt, part)
		}
	}
	m.fix.Exec(`ANALYZE`)
}

// makeBusy gives the first n workspaces an approval that is executed, a call that runs, and a request its user was told of.
func (m *measuring) makeBusy(n int, by *gateway) {
	holder, err := by.lease.Hold(m.t.Context())
	if err != nil {
		m.t.Fatal(err)
	}
	m.fix.Exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh, summary,
		policy_version, approvers, expires_at, status, executor) SELECT w, 'apr_' || s, 'call_' || s, 'dev_a', 'usr_' || substr(w, 5), ARRAY['dev_a'], '\x00', 'fam_a', 'con_a', 'x.y@1', 'op', '\x00', 's',
		'\x00', '{}', now() + interval '1 day', s, CASE s WHEN 'executing' THEN $2 END FROM unnest($1::text[]) w, unnest('{executing,pending}'::text[]) s`, m.wsps[:n], holder)
	m.fix.Exec(`UPDATE notify_settings SET notified_ids = '{apr_pending}' WHERE workspace_id = ANY ($1)`, m.wsps[:n])
	m.fix.Exec(`INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id, chain, op, tier, outcome, rules, grants, started_at)
		SELECT w, 'aud_run', $2, 'call', 'call_r', 'con_a', 'x', 'brk_a', ARRAY['dev_a'], 'x.y@1', 'op', 'allow', '{}', '{x}', now() FROM unnest($1::text[]) w`, m.wsps[:n], holder)
}

func (m *measuring) manageAll() {
	m.fix.Exec(`INSERT INTO ` + m.fix.Ident("managing_apps") + ` (id, name, status, automation, mint_taint_floor, steering, scopes, connectors,
		operations, raw_http, raw_graphql, mcp_tools, loosest_read, loosest_write, loosest_outward, loosest_high_risk, users_per_hour,
		destructions_per_hour, without_grace, created_at, changed_at)
		VALUES ('app_a', 'Board', 'active', 'interactive', 'none', 'off', '{}', '{}', '{}', false, false, false, 'allow', 'allow', 'ask', 'ask', -1, -1, false, now(), now())`)
	m.fix.Exec(`INSERT INTO `+m.fix.Ident("managed_workspaces")+` (workspace_id, app_id, external_id, state, created_at, changed_at,
		policy_read, policy_write, policy_outward, policy_high_risk) SELECT w, 'app_a', w, 'active', now(), now(), 'allow', 'allow', 'ask', 'ask' FROM unnest($1::text[]) w`, m.wsps)
}

// searches times each search, or the one whose name begins with only, by itself: on one gateway, and on all at the same moment.
func (m *measuring) searches(what, only string, on []*gateway) {
	type search struct {
		name string
		find []func(context.Context, []core.WorkspaceID) ([]core.WorkspaceID, error)
	}
	list := []search{{name: "directory"}}
	for i, g := range on {
		list[0].find = append(list[0].find, func(ctx context.Context, _ []core.WorkspaceID) ([]core.WorkspaceID, error) {
			return g.idn.Workspaces(ctx)
		})
		k := 1
		for _, j := range g.backgroundJobs(g.audit) {
			if j.Find == nil {
				continue
			}
			if i == 0 {
				list = append(list, search{name: fmt.Sprintf("%s (every %s, at most %s)", j.Name, j.FindEvery, max(j.Timeout, time.Minute))})
			}
			list[k].find = append(list[k].find, j.Find)
			k++
		}
	}
	const rounds = 5
	m.t.Logf("== searches, %s; median and longest of %d, database processor time of one", what, rounds)
	for _, s := range list {
		if !strings.HasPrefix(s.name, only) {
			continue
		}
		for _, at := range []int{1, len(on)} {
			var took []time.Duration
			var mu sync.Mutex
			found := 0
			cpu := m.cpu()
			for range rounds {
				var wg sync.WaitGroup
				for _, find := range s.find[:at] {
					wg.Go(func() {
						began := time.Now()
						got, err := find(m.t.Context(), m.wsps)
						mu.Lock()
						defer mu.Unlock()
						if err != nil {
							m.t.Errorf("%s: %v", s.name, err)
						}
						took, found = append(took, time.Since(began)), len(got)
					})
				}
				wg.Wait()
			}
			cpu = (m.cpu() - cpu) / time.Duration(rounds*at)
			slices.Sort(took)
			m.t.Logf("%-52s gateways %d: %8s %8s  cpu %8s  found %d", s.name, at, ms(took[len(took)/2]), ms(took[len(took)-1]), ms(cpu), found)
		}
	}
}

// lane is what one job did in one gateway.
type lane struct {
	rounds, finds, failed int
	time, longest         time.Duration
	found                 time.Duration // the longest search
	served                map[core.WorkspaceID]bool
	done                  time.Duration // when every workspace had had its first round
}

// start runs the whole runner of each gateway until every job served every workspace, and then for window while each of busy
// gets an entry of its log every two seconds.
func (m *measuring) start(what string, on []*gateway, busy []core.WorkspaceID, window time.Duration) {
	m.t.Logf("== %s", what)
	ctx, stop := context.WithCancel(m.t.Context())
	var wg sync.WaitGroup
	var mu sync.Mutex
	lanes, home, began := map[string]*lane{}, map[string]bool{}, time.Now()
	var order []string
	cpu := m.cpu()
	for i, g := range on {
		list := g.backgroundJobs(g.audit)
		for k, j := range list {
			key := fmt.Sprintf("%s/%d", j.Name, i)
			l := &lane{served: map[core.WorkspaceID]bool{}}
			lanes[key], home[key] = l, j.Home
			order = append(order, key)
			run, find := j.Run, j.Find
			list[k].Run = func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
				at := time.Now()
				next, err := run(ctx, wsp)
				mu.Lock()
				defer mu.Unlock()
				took := time.Since(at)
				l.rounds, l.time, l.longest = l.rounds+1, l.time+took, max(l.longest, took)
				if err != nil && ctx.Err() == nil {
					if l.failed++; l.failed == 1 {
						m.t.Logf("%s failed: %v", key, err)
					}
				}
				if l.served[wsp] = true; l.done == 0 && (home[key] || len(l.served) >= len(m.wsps)) {
					l.done = time.Since(began)
				}
				return next, err
			}
			if find != nil {
				list[k].Find = func(ctx context.Context, all []core.WorkspaceID) ([]core.WorkspaceID, error) {
					at := time.Now()
					got, err := find(ctx, all)
					mu.Lock()
					defer mu.Unlock()
					l.finds, l.found = l.finds+1, max(l.found, time.Since(at))
					return got, err
				}
			}
		}
		r, err := jobs.New(jobs.Config{Home: g.cfg.Workspace, Directory: g.idn, Exists: g.st.WorkspaceExists, Log: slog.New(slog.DiscardHandler)}, list...)
		if err != nil {
			m.t.Fatal(err)
		}
		g.jobs = r
		wg.Go(func() { r.Run(ctx) })
	}
	report := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		took := time.Since(began)
		used := m.cpu() - cpu
		m.t.Logf("%s after %s: database processor time %s (%.0f %% of one)", what, took.Round(time.Second), used.Round(time.Millisecond), 100*used.Seconds()/took.Seconds())
		for _, key := range order {
			if l := lanes[key]; l.rounds+l.finds > 0 && strings.HasSuffix(key, "/0") {
				m.t.Logf("  %-24s rounds %6d, mean %8s, longest %8s, failed %d; first rounds done %6s; searches %3d, longest %8s", key, l.rounds,
					ms(l.time/time.Duration(max(l.rounds, 1))), ms(l.longest), l.failed, l.done.Round(100*time.Millisecond), l.finds, ms(l.found))
			}
		}
	}
	for end := time.Now().Add(12 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		mu.Lock()
		missing := 0
		for _, l := range lanes {
			if l.done == 0 {
				missing++
			}
		}
		mu.Unlock()
		if missing == 0 || time.Now().After(end) {
			m.t.Logf("%d jobs haven't served every workspace", missing)
			break
		}
	}
	report("the first rounds")
	if window > 0 {
		mu.Lock()
		for _, l := range lanes {
			*l = lane{served: l.served, done: l.done}
		}
		began, cpu = time.Now(), m.cpu()
		mu.Unlock()
		var since time.Time
		if err := m.st.WithWorkspace(ctx, busy[0], func(*store.Queries) error { since = time.Now(); return nil }); err != nil {
			m.t.Fatal(err)
		}
		tick := time.NewTicker(2 * time.Second / time.Duration(len(busy)))
		n := 0
		for time.Since(since) < window {
			<-tick.C
			g, wsp := on[n%len(on)], busy[n%len(busy)]
			n++
			if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				return g.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: "measure.tick", Time: time.Now()})
			}); err != nil {
				m.t.Fatal(err)
			}
		}
		tick.Stop()
		report(fmt.Sprintf("%d entries", n))
		time.Sleep(3 * time.Second)
		late := m.fix.Scalar(`SELECT concat(count(*) FILTER (WHERE seq IS NULL), ' without a number, the others numbered after ms: median ',
			round(1000 * percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM sequenced_at - created_at))), ', longest ',
			round(1000 * max(extract(epoch FROM sequenced_at - created_at)))) FROM audit_entries WHERE created_at > $1 AND entry->>'event' = 'measure.tick'`, since)
		m.t.Logf("  entries: %v", late)
	}
	stop()
	wg.Wait()
}

// cpu is the processor time the database has used so far.
func (m *measuring) cpu() time.Duration {
	b, _ := os.ReadFile(os.Getenv("KELSO_MEASURE_CPU")) //nolint:gosec // G703: whoever measures names it
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			us, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return time.Duration(us) * time.Microsecond
		}
	}
	return 0
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }
