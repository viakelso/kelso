package managed_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
)

// kept is a policy store that keeps the last permissions of each workspace, or fails.
type kept struct {
	st     *store.Store
	mu     sync.Mutex
	set    map[core.WorkspaceID]policy.CategoryPermissions
	fail   error
	before func() // runs once, before the next change
}

func (k *kept) SetCategories(ctx context.Context, wsp core.WorkspaceID, _ core.PrincipalID, to policy.CategoryPermissions,
	follow func(ctx context.Context, q *store.Queries) error) error {
	k.mu.Lock()
	before, fail := k.before, k.fail
	k.before = nil
	k.mu.Unlock()
	if before != nil {
		before()
	}
	if fail != nil {
		return fail
	}
	return k.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := follow(ctx, q); err != nil {
			return err
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		k.set[wsp] = to
		return nil
	})
}

type making struct {
	use
	ws   *managed.Workspaces
	pol  *kept
	st   *store.Store
	by   core.ManagingCaller
	fail error // of a new workspace's keys
	// failFor says whose keys fail; nil: everybody's
	failFor func(core.WorkspaceID) bool
	orders
}

func newMaking(t *testing.T) *making {
	u := newUse(t)
	st, err := store.Open(t.Context(), u.db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	_, app := u.keyed(managed.SetManage, "m1") // its ceiling: allow, allow, allow, ask
	m := &making{use: u, st: st, pol: &kept{st: st, set: map[core.WorkspaceID]policy.CategoryPermissions{}},
		by: core.ManagingCaller{App: app.ID, Kid: "m1"}}
	m.ws = managed.NewWorkspaces(u.reg, st, func(_ context.Context, _ *store.Queries, wsp ids.WorkspaceID) error {
		if m.failFor != nil && !m.failFor(wsp) {
			return nil
		}
		return m.fail
	}, m.pol, &m.orders)
	return m
}

func (m *making) create(external string, c managed.Choice) (managed.Workspace, bool) {
	m.Helper()
	w, created, history, err := m.ws.Create(m.Context(), m.by, external, c)
	if err != nil || history == "" {
		m.Fatalf("create %s: %q %v", external, history, err)
	}
	return w, created
}

func perms(s string) managed.Loosest {
	f := strings.Fields(s)
	return managed.Loosest{Read: core.Outcome(f[0]), Write: core.Outcome(f[1]), Outward: core.Outcome(f[2]), HighRisk: core.Outcome(f[3])}
}

// external_id decides alone: a repeat, also at the same time and with another policy, answers the workspace that is there.
func TestCreateOnce(t *testing.T) {
	m := newMaking(t)
	w, created := m.create("customer-1", managed.Choice{})
	if !created || w.State != "creating" || w.ExternalID != "customer-1" || w.Policy != perms("allow allow ask ask") {
		t.Fatalf("%+v %v", w, created)
	}
	if again, created := m.create("customer-1", managed.Choice{Shortcut: "full-access"}); created || again.ID != w.ID || again.Policy != w.Policy {
		t.Fatalf("a repeat: %+v %v", again, created)
	}
	var wg sync.WaitGroup
	made := make([]core.WorkspaceID, 6)
	for i := range made {
		wg.Go(func() {
			if w, _, _, err := m.ws.Create(t.Context(), m.by, "customer-2", managed.Choice{}); err != nil {
				t.Error(err)
			} else {
				made[i] = w.ID
			}
		})
	}
	wg.Wait()
	for _, id := range made {
		if id != made[0] || id == w.ID {
			t.Fatalf("at once: %v", made)
		}
	}
	if n := m.fix.Count(`SELECT count(*) FROM workspaces`); n != 2 {
		t.Errorf("%d workspaces", n)
	}
	if n := m.fix.Count(`SELECT count(*) FROM workspace_manager WHERE app_id = $1`, string(m.by.App)); n != 2 {
		t.Errorf("%d of the app", n)
	}
	// The log knows it by kelso's id alone.
	outbox := m.fix.Scalar(`SELECT string_agg(entry::text, ' ') FROM ` + m.fix.Ident("audit_outbox")).(string)
	if !strings.Contains(outbox, managed.EventWorkspaceCreated) || !strings.Contains(outbox, string(w.ID)) || strings.Contains(outbox, "customer-1") {
		t.Errorf("logged: %s", outbox)
	}
	for _, bad := range []string{"", "a@example.com", ".a", strings.Repeat("a", 129)} {
		_, _, _, err := m.ws.Create(t.Context(), m.by, bad, managed.Choice{})
		want(t, err, problem.InvalidInput)
	}
}

// What the app leaves out is the default, or the ceiling where that is stricter. What it says is refused when it is looser.
func TestPolicyWithinTheCeiling(t *testing.T) {
	m := newMaking(t)
	limit := func(s string) {
		t.Helper()
		if _, err := m.reg.SetCeiling(t.Context(), m.by.App, func(c *managed.Ceiling) { c.Loosest = perms(s) }); err != nil {
			t.Fatal(err)
		}
	}
	limit("allow ask ask deny")
	refused := func(err error, name string) {
		t.Helper()
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.CeilingDenied || ke.Detail != name {
			t.Errorf("%v, want ceiling_denied for %s", err, name)
		}
	}
	w, _ := m.create("a", managed.Choice{})
	if w.Policy != perms("allow ask ask deny") {
		t.Errorf("left out: %+v", w.Policy)
	}
	_, _, _, err := m.ws.Create(t.Context(), m.by, "b", managed.Choice{Shortcut: "trusted-writes"})
	refused(err, "write")
	if list, _, _, _ := m.ws.List(t.Context(), m.by, managed.Filter{ExternalID: "b"}); len(list) != 0 {
		t.Error("a refused creation made a workspace")
	}
	if w, _ := m.create("c", managed.Choice{Shortcut: "trusted-writes", Loosest: managed.Loosest{Write: "deny", HighRisk: "deny"}}); w.Policy != perms("allow deny ask deny") {
		t.Errorf("a shortcut and more: %+v", w.Policy)
	}
	set := func(c managed.Choice) (managed.Workspace, error) {
		w, _, err := m.ws.SetPolicy(t.Context(), m.by, w.ID, c)
		return w, err
	}
	_, err = set(managed.Choice{Loosest: managed.Loosest{Read: "deny", Outward: "allow"}})
	refused(err, "outward")
	if got, _, _ := m.ws.Get(t.Context(), m.by, w.ID); got.Policy != w.Policy || m.pol.set[w.ID] != policy.CategoryPermissions(w.Policy) {
		t.Errorf("a refused change changed %+v", got.Policy)
	}
	if got, err := set(managed.Choice{Loosest: managed.Loosest{Outward: "deny"}}); err != nil || got.Policy != perms("allow ask deny deny") {
		t.Errorf("one permission: %+v %v", got.Policy, err)
	}
	// A ceiling lowered since doesn't stop a change of something else; it holds every decision anyway.
	limit("ask ask ask deny")
	if got, err := set(managed.Choice{Loosest: managed.Loosest{Write: "deny"}}); err != nil || got.Policy != perms("allow deny deny deny") ||
		m.pol.set[w.ID] != policy.CategoryPermissions(got.Policy) {
		t.Errorf("under a lowered ceiling: %+v %v", got.Policy, err)
	}
	for _, c := range []managed.Choice{{Shortcut: "wide-open"}, {Loosest: managed.Loosest{Read: "maybe"}}} {
		_, err := set(c)
		want(t, err, problem.InvalidInput)
	}
}

// A creation or a change that broke off is finished by a repeat or by the next round, and until then nothing says it is done.
func TestUnfinishedIsFinished(t *testing.T) {
	m := newMaking(t)
	later := func() { m.clock.Advance(time.Minute) }
	waiting := func(want bool) {
		t.Helper()
		if got, err := m.ws.Waiting(t.Context()); err != nil || got != want {
			t.Fatalf("waiting %v %v, want %v", got, err, want)
		}
	}
	there := func(w managed.Workspace) bool {
		t.Helper()
		ok, err := m.st.WorkspaceExists(t.Context(), w.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	m.fail = errors.New("no keys")
	one, _ := m.create("one", managed.Choice{})
	two, _ := m.create("two", managed.Choice{})
	if there(one) || there(two) {
		t.Fatal("made without keys")
	}
	waiting(false) // the requests may still be at it
	later()
	waiting(true)
	if err := m.ws.Round(t.Context()); err == nil || !strings.Contains(err.Error(), string(one.ID)) || !strings.Contains(err.Error(), string(two.ID)) {
		t.Fatalf("a round that can't: %v", err)
	}
	m.fail = nil
	if _, created := m.create("one", managed.Choice{}); created || !there(one) {
		t.Error("a repeat didn't finish it")
	}
	waiting(false) // it failed just now, and gets a pause
	later()
	waiting(true)
	if err := m.ws.Round(t.Context()); err != nil || !there(two) || m.pol.set[two.ID] != policy.CategoryPermissions(two.Policy) {
		t.Errorf("the round didn't finish it: %v", err)
	}
	waiting(false)

	m.pol.fail = errors.New("away")
	if _, _, err := m.ws.SetPolicy(t.Context(), m.by, one.ID, managed.Choice{Shortcut: "read-only"}); err == nil {
		t.Fatal("a change that wasn't carried out was answered as done")
	}
	m.pol.fail = nil
	later()
	waiting(true)
	if err := m.ws.Round(t.Context()); err != nil || m.pol.set[one.ID] != policy.CategoryPermissions(perms("allow deny deny deny")) {
		t.Errorf("the round didn't carry out the change: %v %+v", err, m.pol.set[one.ID])
	}
	waiting(false)
}

// A writer that comes late with an older choice doesn't undo a later one.
func TestLaterChoiceStands(t *testing.T) {
	m := newMaking(t)
	w, _ := m.create("a", managed.Choice{})
	m.pol.before = func() { // between the first change's record and its policy
		if _, _, err := m.ws.SetPolicy(t.Context(), m.by, w.ID, managed.Choice{Shortcut: "read-only"}); err != nil {
			t.Error(err)
		}
	}
	if _, _, err := m.ws.SetPolicy(t.Context(), m.by, w.ID, managed.Choice{Loosest: managed.Loosest{Outward: "allow"}}); err != nil {
		t.Fatal(err)
	}
	got, _, err := m.ws.Get(t.Context(), m.by, w.ID)
	if err != nil || got.Policy != perms("allow deny deny deny") || m.pol.set[w.ID] != policy.CategoryPermissions(got.Policy) {
		t.Errorf("recorded %+v, in force %+v, %v", got.Policy, m.pol.set[w.ID], err)
	}
}

// An app sees its own workspaces only, in their order and state, and nothing once it is stopped.
func TestWorkspacesOfAnApp(t *testing.T) {
	m := newMaking(t)
	var all []managed.Workspace
	for _, id := range []string{"a", "b", "c"} {
		w, _ := m.create(id, managed.Choice{})
		all = append(all, w)
		m.clock.Advance(time.Second)
	}
	_, foreign := m.keyed(managed.SetManage, "m1")
	stranger := core.ManagingCaller{App: foreign.ID, Kid: "m1"}
	list := func(by core.ManagingCaller, f managed.Filter) (out string, more bool) {
		t.Helper()
		l, more, history, err := m.ws.List(t.Context(), by, f)
		if err != nil || history == "" {
			t.Fatal(err)
		}
		for _, w := range l {
			out += w.ExternalID + ":" + w.State + " "
		}
		return out, more
	}
	page := func(by core.ManagingCaller, f managed.Filter, want string, wantMore bool) {
		t.Helper()
		if got, more := list(by, f); got != want || more != wantMore {
			t.Errorf("%+v: %q %v, want %q %v", f, got, more, want, wantMore)
		}
	}
	m.fix.Exec(`UPDATE `+m.fix.Ident("managed_workspaces")+` SET state = 'active', suspended_by_app = true WHERE workspace_id = $1`, string(all[1].ID))
	page(m.by, managed.Filter{}, "a:creating b:suspended c:creating ", false)
	page(m.by, managed.Filter{Limit: 2}, "a:creating b:suspended ", true)
	page(m.by, managed.Filter{Limit: 2, After: all[1].ID}, "c:creating ", false)
	page(m.by, managed.Filter{State: "suspended"}, "b:suspended ", false)
	page(m.by, managed.Filter{State: "active"}, "", false)
	page(m.by, managed.Filter{ExternalID: "c"}, "c:creating ", false)
	page(stranger, managed.Filter{}, "", false)
	page(stranger, managed.Filter{ExternalID: "a"}, "", false)
	page(stranger, managed.Filter{After: all[0].ID}, "", false)

	var ke *kelso.Error
	for name, err := range map[string]error{
		"read": func() error { _, _, err := m.ws.Get(t.Context(), stranger, all[0].ID); return err }(),
		"change": func() error {
			_, _, err := m.ws.SetPolicy(t.Context(), stranger, all[0].ID, managed.Choice{})
			return err
		}(),
		"none": func() error { _, _, err := m.ws.Get(t.Context(), m.by, "wsp_none"); return err }(),
	} {
		if !errors.As(err, &ke) || ke.Code != problem.WorkspaceUnknown || ke.History == "" {
			t.Errorf("%s: %v, want workspace_unknown with a history", name, err)
		}
	}

	if w, _, _ := m.ws.Get(t.Context(), m.by, all[0].ID); w.Delayed {
		t.Error("delayed at once")
	}
	m.clock.Advance(11 * time.Minute)
	if w, _, _ := m.ws.Get(t.Context(), m.by, all[0].ID); !w.Delayed {
		t.Error("not said to be delayed after 11 minutes")
	}
	m.fix.Exec(`UPDATE `+m.fix.Ident("managed_workspaces")+` SET state = 'deleting', deleted_by = 'by_operator' WHERE workspace_id = $1`, string(all[2].ID))
	_, _, err := m.ws.SetPolicy(t.Context(), m.by, all[2].ID, managed.Choice{Shortcut: "read-only"})
	want(t, err, problem.WorkspaceDeleting)

	if _, err := m.reg.Stop(t.Context(), m.by.App); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = m.ws.Create(t.Context(), m.by, "d", managed.Choice{})
	want(t, err, problem.AppStopped)
	_, _, _, err = m.ws.List(t.Context(), m.by, managed.Filter{})
	want(t, err, problem.AppStopped)
}

// More workspaces than one round takes can't be finished, and never will be. One that came after them all is finished all
// the same, and those that fail are tried again after pauses that grow to an hour.
func TestFailingOnesDontKeepTheOthers(t *testing.T) {
	m := newMaking(t)
	const failing = 120 // more than one round takes
	m.fail = errors.New("no keys")
	last, _ := m.create("last", managed.Choice{})
	table := m.fix.Ident("managed_workspaces")
	m.fix.Exec(`INSERT INTO `+table+` (workspace_id, app_id, external_id, state, created_at, changed_at, unsettled_since, next_settle,
		policy_read, policy_write, policy_outward, policy_high_risk)
		SELECT 'wsp_' || rpad(translate(n::text, '0123456789', 'abcdefghij'), 26, 'a'), app_id, 'bad-' || n, state, created_at, changed_at,
		unsettled_since - interval '1 hour', next_settle - interval '1 hour', policy_read, policy_write, policy_outward, policy_high_risk
		FROM `+table+`, generate_series(1000, 1000 + $2 - 1) n WHERE workspace_id = $1`, string(last.ID), failing)
	m.failFor = func(id core.WorkspaceID) bool { return id != last.ID }
	m.clock.Advance(time.Minute)
	for range 2 {
		if err := m.ws.Round(t.Context()); err == nil {
			t.Fatal("nothing failed")
		}
	}
	if ok, err := m.st.WorkspaceExists(t.Context(), last.ID); err != nil || !ok {
		t.Fatalf("the last one wasn't finished: %v", err)
	}
	if again, err := m.ws.Waiting(t.Context()); err != nil || again {
		t.Errorf("those that failed are due again at once: %v", err)
	}
	pause := func() int {
		return m.fix.Count(`SELECT max(extract(epoch FROM next_settle - $1::timestamptz))::int FROM `+table, m.clock.Now())
	}
	if p := pause(); p != 60 {
		t.Errorf("the second try comes after %d s", p)
	}
	since := m.fix.Scalar(`SELECT min(unsettled_since) FROM ` + table).(time.Time)
	m.fix.Exec(`DELETE FROM ` + table + ` WHERE external_id NOT IN ('bad-1000', 'last')`)
	for range 9 {
		m.clock.Advance(time.Hour)
		if err := m.ws.Round(t.Context()); err == nil || !strings.Contains(err.Error(), "unfinished since") {
			t.Fatalf("a try that fails: %v", err)
		}
	}
	if p := pause(); p != 3600 {
		t.Errorf("the pause has grown to %d s, want an hour", p)
	}
	if still := m.fix.Scalar(`SELECT unsettled_since FROM ` + table + ` WHERE external_id = 'bad-1000'`).(time.Time); !still.Equal(since) {
		t.Errorf("it counts as unfinished since %v, was %v", still, since)
	}
}

// stores is a hub that says that the store is there when ready says so.
type stores struct{ ready bool }

func (s *stores) ProvideStore(context.Context, core.WorkspaceID) (bool, error) { return s.ready, nil }

// background is a runner that says err of every workspace.
type background struct{ err error }

func (b *background) Ready(core.WorkspaceID) error { return b.err }

// A workspace becomes active with its store and not before. While it waits, the operator sees for which pool, and the log says so
// once it takes too long. Nothing is active because somebody only says that the store is there.
func TestReadyWithItsStore(t *testing.T) {
	m := newMaking(t)
	s := &stores{}
	m.ws.UseStores(s, &background{})
	round := func(want string) {
		t.Helper()
		m.clock.Advance(2 * time.Hour)
		err := m.ws.Round(t.Context())
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("the round said %v, want %q", err, want)
		}
	}
	is := func(w managed.Workspace, want string) managed.Workspace {
		t.Helper()
		got, err := m.ws.Operator().Get(t.Context(), w.ID)
		if err != nil || got.State != want {
			t.Fatalf("%+v %v, want it %s", got, err, want)
		}
		return got
	}
	w, _ := m.create("a", managed.Choice{})
	m.clock.Advance(time.Minute)
	if err := m.ws.Round(t.Context()); err != nil {
		t.Errorf("it has only begun to wait: %v", err)
	}
	round("no broker pool was asked")
	m.fix.Exec(`INSERT INTO ` + m.fix.Ident("broker_pools") + ` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,
		sealing_pub, sas, created_at) VALUES ('join_a', 'wsp_home', '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', now())`)
	m.fix.Exec(`INSERT INTO `+m.fix.Ident("pool_stores")+` (workspace_id, pool_id, app_id, state, created_at, changed_at)
		VALUES ($1, 'brk_pool', $2, 'wanted', now(), now())`, string(w.ID), string(m.by.App))
	round("brk_pool has to make its store, and has never connected")
	if got := is(w, "creating"); got.Store == nil || got.Store.Pool != "brk_pool" {
		t.Errorf("the operator sees no pool: %+v", got)
	}

	s.ready = true // and the records don't say so
	m.clock.Advance(2 * time.Hour)
	_ = m.ws.Round(t.Context())
	is(w, "creating")
	m.fix.Exec(`UPDATE ` + m.fix.Ident("pool_stores") + ` SET state = 'active', enrolment_id = 'enr_a', broker_id = 'brk_a', sealing_pub = '\x00'`)
	m.fix.Exec(`UPDATE ` + m.fix.Ident("broker_pools") + ` SET status = 'revoked'`)
	m.clock.Advance(2 * time.Hour)
	_ = m.ws.Round(t.Context())
	is(w, "creating")
	m.fix.Exec(`UPDATE ` + m.fix.Ident("broker_pools") + ` SET status = 'active'`)

	// One that is deleted while it waits, and restored, still becomes active.
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	round("")
	is(w, "deleting")
	m.row(w.ID, "state = 'creating', deleted_by = NULL")
	for range 2 {
		round("")
		is(w, "active")
	}
	if n := m.logged(managed.EventWorkspaceReady); n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
	m.clock.Advance(2 * time.Hour)
	if again, err := m.ws.Waiting(t.Context()); err != nil || again {
		t.Errorf("an active one is still unfinished: %v", err)
	}
}

// One whose store is there waits for the first rounds of its background jobs, and for one that fails there until it has recovered.
// The operator sees which job and since when. A gateway where they have run makes it active without waiting for the turn of one where
// they haven't, and nothing of the wait is kept.
func TestReadyWithItsJobs(t *testing.T) {
	m := newMaking(t)
	b := &background{}
	m.ws.UseStores(&stores{ready: true}, b)
	since := m.clock.Now().UTC().Truncate(time.Second)
	b.err = &jobs.NotReady{Job: "keys", Since: since}
	w, _ := m.create("a", managed.Choice{})
	m.fix.Exec(`INSERT INTO ` + m.fix.Ident("broker_pools") + ` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,
		sealing_pub, sas, created_at) VALUES ('join_a', 'wsp_home', '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', now())`)
	m.fix.Exec(`INSERT INTO `+m.fix.Ident("pool_stores")+` (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub, created_at, changed_at)
		VALUES ($1, 'brk_pool', $2, 'active', 'enr_a', 'brk_a', '\x00', now(), now())`, string(w.ID), string(m.by.App))
	shows := func(state, waits string) managed.Workspace {
		t.Helper()
		got, err := m.ws.Operator().Get(t.Context(), w.ID)
		if err != nil || got.State != state || !strings.Contains(got.Waits(), waits) || (got.Waits() == "") != (waits == "") {
			t.Fatalf("%+v waits %q %v, want it %s, waiting for %q", got, got.Waits(), err, state, waits)
		}
		return got
	}
	shows("creating", "isn't fully enrolled")
	m.fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name, labels, auto_approve, required_assurance, created_at)
		VALUES ($1, 'bgr_a', 'default', '{}', false, 'none', now())`, string(w.ID))
	m.fix.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, 'brk_a', 'bgr_a', '\x00', '\x00', '\x00', 'revoked', 'sas', 'enr_a')`, string(w.ID))
	shows("creating", "was revoked; it has to be removed")
	m.fix.Exec(`UPDATE brokers SET status = 'active' WHERE workspace_id = $1`, string(w.ID))

	shows("creating", `"keys" has done no round for it yet, and is waited for since `+since.Format(time.RFC3339))
	if waiting, err := m.ws.Waiting(t.Context()); err != nil || !waiting {
		t.Errorf("another gateway isn't let try at once: %v", err)
	}
	b.err = &jobs.NotReady{Job: "keys", Since: since.Add(time.Minute), Failures: 3}
	if err := m.ws.Round(t.Context()); err != nil {
		t.Errorf("it has only begun to wait: %v", err)
	}
	shows("creating", `"keys" has failed for it 3 times in a row, and is waited for since `+since.Format(time.RFC3339))
	m.clock.Advance(time.Hour)
	if err := m.ws.Round(t.Context()); err == nil || !strings.Contains(err.Error(), `"keys" has failed for it 3 times`) {
		t.Errorf("after an hour the log hears %v", err)
	}
	b.err = nil
	if err := m.ws.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := shows("active", ""); got.Job != nil {
		t.Errorf("still kept: %+v", got.Job)
	}
}
