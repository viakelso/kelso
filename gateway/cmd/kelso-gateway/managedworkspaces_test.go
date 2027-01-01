package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	contract "viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func (p *product) send(token, method, path, body string) answer {
	p.t.Helper()
	return p.serve(p.signed(token, method, path, body))
}

func (p *product) signed(token, method, path, body string) *http.Request {
	p.t.Helper()
	nonce, err := p.tokens.DPoPNonce(p.t.Context(), p.cfg.Workspace)
	if err != nil {
		p.t.Fatal(err)
	}
	r := httptest.NewRequest(method, gwOrigin+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", p.dpop.proof(p.t, method, gwOrigin+r.URL.EscapedPath(), nonce, token))
	return r
}

// An app makes a workspace through the API. It has its own keys, policy and app from the first moment, nobody owns it, and
// nothing in it can be used while it is being created.
func TestManagedWorkspaceIsMade(t *testing.T) {
	const path = "/v1/managed-workspaces"
	home, _, _ := newSides(t)
	p, foreign := newProduct(t, home), newProduct(t, home)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	tok := p.token("m1")
	type workspace struct {
		ID       string            `json:"id"`
		External string            `json:"external_id"`
		State    string            `json:"state"`
		Policy   map[string]string `json:"policy"`
		History  string            `json:"history"`
	}
	read := func(a answer, code int) (w workspace) {
		t.Helper()
		if err := json.Unmarshal(a.body, &w); err != nil || a.code != code || w.History == "" {
			t.Fatalf("%d %s", a.code, a.body)
		}
		return w
	}
	w := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-1","policy":{"outward":"deny"}}`), http.StatusAccepted)
	if w.State != "creating" || w.External != "c-1" || w.Policy["outward"] != "deny" || w.Policy["write"] != "ask" {
		t.Fatalf("%+v", w)
	}
	if again := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-1"}`), http.StatusOK); again.ID != w.ID || again.Policy["outward"] != "deny" {
		t.Errorf("a repeat: %+v", again)
	}
	wsp := core.WorkspaceID(w.ID)
	fix := team.New(t, home.db)
	if n := fix.Count(`SELECT count(*) FROM workspace_keys WHERE workspace_id = $1`, w.ID); n == 0 {
		t.Error("it has no keys")
	}
	if n := fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1`, w.ID); n != 0 {
		t.Errorf("%d people in it", n)
	}
	if may, err := home.live.MayUse(t.Context(), wsp); err != nil || may {
		t.Errorf("may be used while it is being created: %v %v", may, err)
	}
	inForce := func() string {
		t.Helper()
		v, _ := fix.Scalar(`SELECT v.document::text FROM policy_versions v JOIN policy_active a ON a.workspace_id = v.workspace_id AND a.version_id = v.id
			WHERE v.workspace_id = $1`, w.ID).(string)
		return strings.ReplaceAll(v, " ", "")
	}
	if s := inForce(); !strings.Contains(s, `"outward":"deny"`) || !strings.Contains(s, `"write":"ask"`) {
		t.Errorf("in force: %s", s)
	}
	if got := read(p.send(tok, http.MethodPatch, path+"/"+w.ID, `{"policy":{"write":"deny"}}`), http.StatusOK); got.Policy["write"] != "deny" || got.Policy["outward"] != "deny" {
		t.Errorf("changed: %+v", got)
	}
	if s := inForce(); !strings.Contains(s, `"write":"deny"`) {
		t.Errorf("in force after the change: %s", s)
	}
	if got := read(p.send(tok, http.MethodGet, path+"/"+w.ID, ""), http.StatusOK); got.Policy["write"] != "deny" {
		t.Errorf("read: %+v", got)
	}

	refused := func(a answer, code int, problem string) {
		t.Helper()
		a.is(t, problem, code, problem)
		if err := doc.Managed("refusal", a.body); err != nil {
			t.Errorf("%s: %v: %s", problem, err, a.body)
		}
	}
	refused(p.send(tok, http.MethodPatch, path+"/"+w.ID, `{"policy":{"write":"allow"}}`), http.StatusForbidden, "ceiling_denied")
	refused(foreign.send(foreign.token("m1"), http.MethodGet, path+"/"+w.ID, ""), http.StatusNotFound, "workspace_unknown")
	refused(p.send(tok, http.MethodGet, path+"/"+string(home.cfg.Workspace), ""), http.StatusNotFound, "workspace_unknown")
	for _, q := range []string{"?external_id=", "?state=gone", "?cursor=x"} {
		p.send(tok, http.MethodGet, path+q, "").is(t, q, http.StatusBadRequest, "invalid_input")
	}
	p.send(tok, http.MethodPost, path, `{"external_id":"a@example.com"}`).is(t, "an address", http.StatusBadRequest, "invalid_input")

	second := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-2"}`), http.StatusAccepted)
	var page struct {
		Items    []workspace `json:"items"`
		Next     string      `json:"next"`
		Complete bool        `json:"complete"`
		History  string      `json:"history"`
	}
	var seen []string
	for next := ""; ; {
		a := p.send(tok, http.MethodGet, path+"?limit=1"+next, "")
		page.Next = ""
		if err := json.Unmarshal(a.body, &page); err != nil || a.code != http.StatusOK || len(page.Items) != 1 || page.Complete != (page.Next == "") || page.History == "" {
			t.Fatalf("list: %d %s", a.code, a.body)
		}
		seen = append(seen, page.Items[0].ID)
		if page.Complete || len(seen) > 2 {
			break
		}
		next = "&cursor=" + page.Next
	}
	if !slices.Equal(seen, []string{w.ID, second.ID}) {
		t.Errorf("listed %v", seen)
	}

	// The gateway's job finishes one that a request left behind. Without a pool it stays creating, and the job says why.
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET policy_read = 'ask', policy_seq = policy_seq + 1, unsettled_since = now() - interval '1 minute',
		next_settle = now() - interval '1 second'
		WHERE workspace_id = $1`, w.ID)
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == managedJob })]
	found, err := job.Find(t.Context(), nil)
	if err != nil || !slices.Equal(found, []core.WorkspaceID{home.cfg.Workspace}) {
		t.Fatalf("found %v %v", found, err)
	}
	if _, err := job.Run(t.Context(), home.cfg.Workspace); err == nil || !strings.Contains(err.Error(), "no broker pool is paired") {
		t.Fatalf("a round without a pool: %v", err)
	}
	if s := inForce(); !strings.Contains(s, `"read":"ask"`) {
		t.Errorf("in force after the round: %s", s)
	}
	fix.Exec(`INSERT INTO `+fix.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,
		sealing_pub, sas, created_at) VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', now())`, string(home.cfg.Workspace))
	fix.Exec(`INSERT INTO `+fix.Ident("pool_stores")+` (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub, created_at, changed_at)
		VALUES ($1, 'brk_pool', $2, 'active', 'enr_a', 'brk_a', '\x00', now(), now())`, w.ID, string(p.app.ID))
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name, labels, auto_approve, required_assurance, created_at)
		VALUES ($1, 'bgr_a', 'default', '{}', false, 'none', now())`, w.ID)
	fix.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, 'brk_a', 'bgr_a', '\x00', '\x00', '\x00', 'active', 'sas', 'enr_a')`, w.ID)
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET next_settle = now() - interval '1 second' WHERE workspace_id = $1`, w.ID)
	if _, err := job.Run(t.Context(), home.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	state := func() string { return read(p.send(tok, http.MethodGet, path+"/"+w.ID, ""), http.StatusOK).State }
	if got := state(); got != "creating" {
		t.Errorf("with its store, and before its background work runs: %s", got)
	}
	// A starting gateway spreads its first rounds over a minute. This one runs already when it learns of the workspace.
	dir := fix.Ident("workspace_directory")
	fix.Exec(`DELETE FROM `+dir+` WHERE workspace_id = $1`, w.ID)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); home.jobs.Run(ctx) }()
	defer func() { stop(); <-done }()
	until(t, "the home workspace's first rounds", func() bool { return home.jobs.Ready(home.cfg.Workspace) == nil })
	fix.Exec(`INSERT INTO `+dir+` (workspace_id, created_at) VALUES ($1, now())`, w.ID)
	home.jobs.Created()
	until(t, "the first rounds", func() bool { return home.jobs.Ready(wsp) == nil })
	if _, err := job.Run(t.Context(), home.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != "active" {
		t.Errorf("with its store and its background work: %s, %v", got, home.jobs.Ready(wsp))
	}
	if may, err := home.live.MayUse(t.Context(), wsp); err != nil || !may {
		t.Errorf("may not be used once it is active: %v %v", may, err)
	}
	if found, err := job.Find(t.Context(), nil); err != nil || len(found) != 0 {
		t.Errorf("still found: %v %v", found, err)
	}
}

// The gateway as it is assembled knows which workspace an app manages: there an OAuth app is for the host of the broker pool. Its
// own workspace is nobody's.
func TestTheHostsAppInAManagedWorkspace(t *testing.T) {
	home, _, _ := newSides(t)
	p := newProduct(t, home)
	var w struct{ ID string }
	if a := p.send(p.token("m1"), http.MethodPost, "/v1/managed-workspaces", `{"external_id":"c-1"}`); a.code != http.StatusAccepted || json.Unmarshal(a.body, &w) != nil {
		t.Fatalf("%d %s", a.code, a.body)
	}
	fix := team.New(t, home.db)
	for _, wsp := range []string{w.ID, string(home.cfg.Workspace)} {
		fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, wsp)
		for con, source := range map[string]string{"con_oauth": "oauth", "con_pasted": "pasted"} {
			fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
				VALUES ($1, $2, $2, 'github', 1, 'bgr_a', 'active', 'tunnel')`, wsp, con)
			fix.Exec(`INSERT INTO connection_activity (workspace_id, connection_id, credential_source) VALUES ($1, $2, $3)`, wsp, con, source)
		}
		for con, want := range map[core.ConnectionID]bool{"con_oauth": wsp == w.ID, "con_pasted": false} {
			if got := home.admin.HostsApp(t.Context(), core.WorkspaceID(wsp), con); got != want {
				t.Errorf("managed %v, %s: %v", wsp == w.ID, con, got)
			}
		}
	}
}

// An app suspends, deletes and restores its workspace through the API, with the real deletion behind it. It takes back only
// what it did itself, and of a deleted workspace the proof is left, without the app's own name for the customer.
func TestManagedWorkspaceIsDeleted(t *testing.T) {
	const path = "/v1/managed-workspaces"
	days := 30
	home, other, _ := newSides(t, func(f *serveFlags) { f.backupDays = &days })
	p, fix := newProduct(t, home), team.New(t, home.db)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	wsp, app, tok := string(other.cfg.Workspace), string(p.app.ID), p.token("m1")
	storetest.Manage(t, home.db, wsp, app)
	type workspace struct {
		ServiceAccess []struct {
			Service      string `json:"service"`
			NotEnded     int64  `json:"not_ended"`
			Page         string `json:"page"`
			Instructions string `json:"instructions"`
		} `json:"service_access"`
		Credentials string     `json:"credentials"`
		Gone        *time.Time `json:"credentials_destroyed_at"`
		BackupDays  *int       `json:"backup_days"`
		Until       time.Time  `json:"backups_until"`
		Left        *struct {
			Count int
			Items []map[string]string
		} `json:"scheduled_left"`
		External    string    `json:"external_id"`
		State       string    `json:"state"`
		SuspendedBy string    `json:"suspended_by"`
		DeletedBy   string    `json:"deleted_by"`
		Restorable  time.Time `json:"restorable_until"`
		RowsRemoved time.Time `json:"rows_removed_at"`
	}
	order := func(method, sub string, code int) (w workspace) {
		t.Helper()
		a := p.send(tok, method, path+"/"+wsp+sub, "")
		if err := json.Unmarshal(a.body, &w); err != nil || a.code != code {
			t.Fatalf("%s %s: %d %s", method, sub, a.code, a.body)
		}
		return w
	}
	refused := func(method, sub string, code int, problem, detail string) {
		t.Helper()
		a := p.send(tok, method, path+"/"+wsp+sub, "")
		a.is(t, method+" "+sub, code, problem)
		if err := doc.Managed("refusal", a.body); err != nil || !strings.Contains(string(a.body), `"`+detail+`"`) {
			t.Errorf("%s %s: %s, want %q: %v", method, sub, a.body, detail, err)
		}
	}
	mayUse := func(want bool) {
		t.Helper()
		if may, err := home.live.MayUse(t.Context(), other.cfg.Workspace); err != nil || may != want {
			t.Errorf("may be used: %v %v, want %v", may, err, want)
		}
	}
	const post, del = http.MethodPost, http.MethodDelete

	mayUse(true)
	if w := order(post, "/suspend", http.StatusOK); w.State != "suspended" || w.SuspendedBy != "by_app" {
		t.Errorf("suspended: %+v", w)
	}
	mayUse(false)
	if w := order(post, "/resume", http.StatusOK); w.State != "active" || w.SuspendedBy != "" {
		t.Errorf("resumed: %+v", w)
	}
	mayUse(true)

	refused(del, "?grace=none", http.StatusForbidden, "ceiling_denied", "grace")
	p.send(tok, del, path+"/"+wsp+"?grace=some", "").is(t, "another grace", http.StatusBadRequest, "invalid_input")
	mayUse(true)
	first := order(del, "", http.StatusAccepted)
	if left := time.Until(first.Restorable); first.State != "deleting" || first.DeletedBy != "by_app" || first.External == "" || left < 167*time.Hour || left > 168*time.Hour {
		t.Errorf("in deletion: %+v", first)
	}
	mayUse(false)
	if n := fix.Count(`SELECT count(*) FROM token_families WHERE workspace_id = $1 AND revoked_at IS NULL`, wsp); n != 0 {
		t.Errorf("%d tokens still live", n)
	}
	if again := order(del, "", http.StatusAccepted); !again.Restorable.Equal(first.Restorable) {
		t.Errorf("a repeat gives a new grace period: %+v", again)
	}
	refused(post, "/suspend", http.StatusForbidden, "workspace_deleting", "by_app")
	for range 2 {
		if w := order(post, "/restore", http.StatusOK); w.State != "active" || w.DeletedBy != "" || !w.Restorable.IsZero() {
			t.Errorf("restored: %+v", w)
		}
	}
	mayUse(true)

	// The operator orders it too: only they bring it back, and they alone end its time.
	fix.Exec(`UPDATE `+fix.Ident("managing_apps")+` SET without_grace = true WHERE id = $1`, app)
	order(del, "", http.StatusAccepted)
	if err := home.removal.Begin(t.Context(), removal.Order{Workspace: other.cfg.Workspace, By: "operator"}); err != nil {
		t.Fatal(err)
	}
	refused(post, "/restore", http.StatusForbidden, "workspace_deleting", "by_operator")
	refused(del, "?grace=none", http.StatusForbidden, "workspace_deleting", "by_operator")
	if w := order(del, "", http.StatusAccepted); w.DeletedBy != "by_operator" || w.Restorable.IsZero() {
		t.Errorf("a repeat after the operator's order: %+v", w)
	}
	if err := home.removal.Restore(t.Context(), other.cfg.Workspace, "operator", ""); err != nil {
		t.Fatal(err)
	}
	if w := order(del, "?grace=none", http.StatusAccepted); w.State != "deleting" || !w.Restorable.IsZero() || w.Credentials != "" || w.Left != nil {
		t.Errorf("without grace: %+v", w)
	}
	refused(post, "/restore", http.StatusForbidden, "workspace_deleting", "by_app")

	// No job runs here, so the end of the deletion is written by hand. TestAWorkspaceIsDeletedToTheEnd has the real one.
	con := team.NewID("con_")
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET state = 'sealed', sealed_at = now(), rows_removed_at = now(), final_at = now(), outside_at = now(), credentials = 'not_confirmed',
		service_access = '[{"service":"github","not_ended":2,"page":"https://github.com/settings/applications","instructions":"Revoke the app in GitHub settings."}]', scheduled_left = 2, scheduled_items = jsonb_build_array(jsonb_build_object('connection', $2::text, 'acts_at', '2030-01-02T03:04:05Z'), jsonb_build_object('connection', $2::text))
		WHERE workspace_id = $1`, wsp, con)
	if w := order(del, "", http.StatusAccepted); w.State != "deleting" || w.Credentials != "not_confirmed" || w.Gone != nil || w.BackupDays != nil || !w.RowsRemoved.IsZero() || !w.Until.IsZero() {
		t.Errorf("while its rows are being removed: %+v", w)
	}
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET credentials = 'destroyed', credentials_destroyed_at = now() WHERE workspace_id = $1`, wsp)
	storetest.SetManaged(t, home.db, wsp, "state = 'deleted', external_id = NULL, restorable_until = NULL")
	// Without a grace period the rows are gone long before the audit log, which backups have too.
	logStays, _ := fix.Scalar(`SELECT log_after FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, wsp).(time.Time)
	for _, w := range []workspace{order(del, "", http.StatusOK), order(http.MethodGet, "", http.StatusOK)} {
		if w.State != "deleted" || w.External != "" || w.DeletedBy != "by_app" || w.RowsRemoved.IsZero() || logStays.Sub(w.RowsRemoved) < 6*24*time.Hour || !w.Until.Equal(logStays.Add(30*24*time.Hour)) {
			t.Errorf("the proof: %+v", w)
		}
		if w.Credentials != "destroyed" || w.Gone == nil || w.BackupDays == nil || *w.BackupDays != 30 {
			t.Errorf("of its credentials: %+v", w)
		}
		if len(w.ServiceAccess) != 1 || w.ServiceAccess[0].Service != "github" || w.ServiceAccess[0].NotEnded != 2 || w.ServiceAccess[0].Page != "https://github.com/settings/applications" || w.ServiceAccess[0].Instructions != "Revoke the app in GitHub settings." {
			t.Errorf("manual service action after deletion: %+v", w.ServiceAccess)
		}
		if w.Left == nil || w.Left.Count != 2 || len(w.Left.Items) != 2 || w.Left.Items[0]["connection"] != con || w.Left.Items[0]["acts_at"] != "2030-01-02T03:04:05Z" || len(w.Left.Items[1]) != 1 {
			t.Errorf("what may still go out: %+v", w.Left)
		}
	}
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET log_after = rows_removed_at - interval '1 hour' WHERE workspace_id = $1`, wsp)
	if w := order(http.MethodGet, "", http.StatusOK); !w.Until.Equal(w.RowsRemoved.Add(30 * 24 * time.Hour)) {
		t.Errorf("when the rows go last: %+v", w)
	}
	refused(post, "/restore", http.StatusForbidden, "workspace_deleted", "history")

	for event, want := range map[string]int{managed.EventSuspended: 1, managed.EventResumed: 1, removal.EventBegun: 3, removal.EventRestored: 1} {
		if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("audit_outbox")+` WHERE entry->>'event' = $1 AND entry->'fields'->>'workspace' = $2
			AND entry->'fields'->>'with_kid' = 'm1' AND $3 IN (entry->'fields'->>'app', entry->'fields'->>'asked_by', entry->'fields'->>'by')`,
			event, wsp, app); n != want {
			t.Errorf("%s: %d entries of the app's key, want %d", event, n, want)
		}
	}
}

// between does something after a request was checked and before its order is recorded.
type between struct {
	managed.Removals
	do func()
}

func (b between) Begin(ctx context.Context, o removal.Order) error {
	b.do()
	return b.Removals.Begin(ctx, o)
}

func (b between) Restore(ctx context.Context, wsp core.WorkspaceID, by, kid string) error {
	b.do()
	return b.Removals.Restore(ctx, wsp, by, kid)
}

// What is taken from an app after its request was checked still counts: nothing is ordered, and the log tells of no order.
func TestOrderWithARightThatIsGone(t *testing.T) {
	home, other, _ := newSides(t)
	p, fix := newProduct(t, home), team.New(t, home.db)
	wsp, app := other.cfg.Workspace, p.app.ID
	storetest.Manage(t, home.db, string(wsp), string(app))
	ctx := t.Context()
	must := func(_ managed.App, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	grace := func(without bool) {
		must(p.reg.SetCeiling(ctx, app, func(c *managed.Ceiling) { c.WithoutGrace = without }))
	}
	stop := func() { must(p.reg.Stop(ctx, app)) }
	retire := func(kid string) func() { return func() { must(p.reg.RetireKey(ctx, app, kid)) } }
	try := func(what string, want problem.Code, detail, kid string, do func(), order func(*managed.Workspaces, core.ManagingCaller) error) {
		t.Helper()
		look := func() (state string, told int) {
			state, _ = fix.Scalar(`SELECT state FROM `+fix.Ident("managed_workspaces")+` WHERE workspace_id = $1`, string(wsp)).(string)
			return state, fix.Count(`SELECT count(*) FROM ` + fix.Ident("audit_outbox") + ` WHERE entry->>'event' IN ('` + removal.EventBegun + `', '` + removal.EventRestored + `')`)
		}
		state, told := look()
		err := order(managed.NewWorkspaces(p.reg, home.st, nil, nil, between{home.removal, do}), core.ManagingCaller{App: app, Kid: kid})
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != want || ke.Detail != detail {
			t.Errorf("%s: %v, want %s %q", what, err, want, detail)
		}
		if s, n := look(); s != state || n != told {
			t.Errorf("%s: %s with %d orders in the log, before it %s with %d", what, s, n, state, told)
		}
	}
	del := func(noGrace bool) func(*managed.Workspaces, core.ManagingCaller) error {
		return func(w *managed.Workspaces, by core.ManagingCaller) error {
			_, _, err := w.Delete(ctx, by, wsp, noGrace)
			return err
		}
	}
	restore := func(w *managed.Workspaces, by core.ManagingCaller) error {
		_, _, err := w.Restore(ctx, by, wsp)
		return err
	}

	grace(true)
	try("delete without grace, no longer permitted", problem.CeilingDenied, "grace", "m1", func() { grace(false) }, del(true))
	try("delete, the app stopped", problem.AppStopped, "", "m1", stop, del(false))
	must(p.reg.Start(ctx, app))
	try("delete, the key retired", problem.Unauthenticated, "", "m2", retire("m2"), del(false))
	if may, err := home.live.MayUse(ctx, wsp); err != nil || !may {
		t.Errorf("the workspace can't be used: %v", err)
	}

	if err := home.removal.Begin(ctx, removal.Order{Workspace: wsp, By: string(app), Kid: "m1"}); err != nil {
		t.Fatal(err)
	}
	grace(true)
	try("ending the grace period, no longer permitted", problem.CeilingDenied, "grace", "m1", func() { grace(false) }, del(true))
	try("restore, the app stopped", problem.AppStopped, "", "m1", stop, restore)
	must(p.reg.Start(ctx, app))
	try("restore, the key retired", problem.Unauthenticated, "", "m1", retire("m1"), restore)
}

// The operator's commands, with the real deletion behind them. They reach no workspace of a person, and what can't be taken
// back needs a second word.
func TestManagedWorkspaceCommands(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	app := regexp.MustCompile(`app_[a-z0-9]+`).FindString(cli(t, "admin", "managing-apps", "add", "--name", "Board", "--automation", "interactive",
		"--mint-taint-floor", "none", "--users-per-hour", "none", "--destructions-per-hour", "none"))
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fix := team.New(t, db)
	home, _ := fix.Scalar(`SELECT workspace_id FROM workspaces`).(string)
	wsp := string(storetest.NewWorkspace(t, db, st, "run", nil).ID)
	list := func(args ...string) string {
		t.Helper()
		return cli(t, append([]string{"admin", "managed-workspaces", "list"}, args...)...)
	}
	do := func(want, cmd string, args ...string) {
		t.Helper()
		if out := cli(t, append([]string{"admin", "managed-workspaces", cmd, "--workspace", wsp}, args...)...); !regexp.MustCompile(want).MatchString(out) {
			t.Fatalf("%s: no %q in\n%s", cmd, want, out)
		}
	}
	refused := func(want string, args ...string) {
		t.Helper()
		var out, errb bytes.Buffer
		if err := run(t.Context(), append([]string{"admin", "managed-workspaces"}, args...), &out, &errb); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: %v, want %q", args, err, want)
		}
	}
	if out := list(); !strings.Contains(out, "No workspaces") {
		t.Fatalf("a person's workspace is listed:\n%s", out)
	}
	for _, id := range []string{home, wsp} {
		refused("no app runs", "delete", "--workspace", id)
	}
	storetest.Manage(t, db, wsp, app)
	if out := list("--app", app, "--state", "active"); !strings.Contains(out, wsp) || !strings.Contains(out, "customer-"+wsp) {
		t.Fatalf("list:\n%s", out)
	}
	do(`state +suspended by the operator`, "suspend")
	do(`state +active\n(.*\n)*users at most +1000 \(the default\)`, "resume")
	do(`users at most +5000\n`, "limit", "--users", "5000")
	do(`users at most +5000\n`, "show")
	do(`users at most +1000 \(the default\)`, "limit", "--users", "0")
	refused("--users must say", "limit", "--workspace", wsp)
	refused("no app runs", "limit", "--workspace", home, "--users", "5")
	do(`state +deleting by the operator\n(.*\n)*can be restored +until 20`, "delete")
	if out := list("--state", "deleting"); !strings.Contains(out, "CAN BE RESTORED") || !regexp.MustCompile(`deleting by the operator +until 20`).MatchString(out) {
		t.Errorf("a deletion in its grace period: %s", out)
	}
	deadline := fix.Scalar(`SELECT restorable_until FROM `+fix.Ident("managed_workspaces")+` WHERE workspace_id = $1`, wsp)
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET restorable_until = now() - interval '1 second' WHERE workspace_id = $1`, wsp)
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET rows_after = now() - interval '1 second' WHERE workspace_id = $1`, wsp)
	if out := list("--state", "deleting"); !regexp.MustCompile(`deleting by the operator +no more`).MatchString(out) {
		t.Errorf("an expired deletion: %s", out)
	}
	refused("", "restore", "--workspace", wsp)
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET restorable_until = $2 WHERE workspace_id = $1`, wsp, deadline)
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET rows_after = $2 WHERE workspace_id = $1`, wsp, deadline)
	do(`state +active\n`, "restore")
	refused("add --yes", "delete", "--workspace", wsp, "--without-grace")
	do(`state +active\n`, "show")
	fix.Exec(`INSERT INTO `+db.IdentitySchema+`.broker_pools (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,
		sealing_pub, sas, connected_at, created_at) VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', '2026-12-01', now())`, home)
	fix.Exec(`INSERT INTO `+db.IdentitySchema+`.pool_stores (workspace_id, pool_id, app_id, state, created_at, changed_at)
		VALUES ($1, 'brk_pool', $2, 'wanted', now(), now())`, wsp, app)
	storetest.SetManaged(t, db, wsp, `state = 'creating'`)
	do(`broker pool +brk_pool\nwaits +broker pool brk_pool has to make its store; it last connected at 2026-12-01`, "show")
	if out := list(); !strings.Contains(out, "brk_pool") {
		t.Errorf("list doesn't name the pool:\n%s", out)
	}
	storetest.SetManaged(t, db, wsp, `state = 'active'`)
	do(`can be restored +no more`, "delete", "--without-grace", "--yes")
	refused("", "restore", "--workspace", wsp)
	refused("wsp_…", "suspend", "--workspace", "Board")
	refused("--state must be", "list", "--state", "gone")

	for event, want := range map[string]int{managed.EventUsersLimit: 2, managed.EventSuspended: 1, managed.EventResumed: 1, removal.EventBegun: 2, removal.EventRestored: 1} {
		if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2`, home, event); n != want {
			t.Errorf("%s: %d entries in the home workspace's log, want %d", event, n, want)
		}
	}
}

// An app adds and removes a user through the API. Removing ends every access of theirs, and the app still learns what became of
// what it sent for them, but nothing of what an agent or another app sent.
func TestManagedWorkspaceUsers(t *testing.T) {
	home, other, _ := newSides(t)
	p, fix := newProduct(t, home), team.New(t, home.db)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	wsp, app, tok := string(other.cfg.Workspace), string(p.app.ID), p.token("m1")
	storetest.Manage(t, home.db, wsp, app)
	path := "/v1/managed-workspaces/" + wsp
	type user struct {
		ID       string    `json:"id"`
		External string    `json:"external_id"`
		Disabled bool      `json:"disabled"`
		Removed  time.Time `json:"removed_at"`
	}
	do := func(method string, code int) (u user) {
		t.Helper()
		a := p.send(tok, method, path+"/users/u:1", "")
		if err := json.Unmarshal(a.body, &u); err != nil || a.code != code || u.External != "u:1" {
			t.Fatalf("%s: %d %s", method, a.code, a.body)
		}
		return u
	}
	refused := func(a answer, code int, problem string) {
		t.Helper()
		a.is(t, problem, code, problem)
		if err := doc.Managed("refusal", a.body); err != nil {
			t.Errorf("%s: %v: %s", problem, err, a.body)
		}
	}
	u := do(http.MethodPut, http.StatusCreated)
	if again := do(http.MethodPut, http.StatusOK); again.ID != u.ID {
		t.Errorf("a repeat: %+v", again)
	}
	fix.Exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, wsp, u.ID)
	if got := do(http.MethodGet, http.StatusOK); !got.Disabled || got.ID != u.ID {
		t.Errorf("a disabled one: %+v", got)
	}
	fix.Exec(`UPDATE users SET status = 'active' WHERE workspace_id = $1 AND id = $2`, wsp, u.ID)

	for key, scope := range map[string]string{
		"own":     u.ID + "|" + app + "|" + app + "|" + u.ID,
		"agent":   u.ID + "|" + app + "|" + app + "|" + team.NewID("agt_"),
		"foreign": u.ID + "|" + team.NewID("app_") + "|" + app + "|" + u.ID,
	} {
		fix.Exec(`INSERT INTO idempotency_keys (workspace_id, principal_id, key, request_hash, created_at, response_status, response_ref, response, expires_at)
			VALUES ($1, $2, $3, '\x01', now(), 200, 'call_1', '{"call":"call_1","status":"ok"}', now() + interval '1 hour')`, wsp, scope, key)
	}
	outcome := func(user, key string) answer {
		t.Helper()
		r := p.signed(tok, http.MethodGet, path+"/outcome?user="+user, "")
		r.Header.Set("Idempotency-Key", key)
		return p.serve(r)
	}
	known := func() {
		t.Helper()
		var o struct{ State, Status, Call, History string }
		if a := outcome(u.ID, "own"); json.Unmarshal(a.body, &o) != nil || a.code != http.StatusOK || o.State != "done" || o.Status != "ok" || o.Call != "call_1" || o.History == "" {
			t.Errorf("the outcome: %d %s", a.code, a.body)
		}
	}
	known()
	for _, key := range []string{"agent", "foreign", "never"} {
		a := outcome(u.ID, key)
		a.is(t, key, http.StatusNotFound, "not_found")
		if !strings.Contains(string(a.body), `"history"`) {
			t.Errorf("%s: no history in %s", key, a.body)
		}
	}
	outcome(team.NewID("usr_"), "own").is(t, "somebody the workspace never had", http.StatusNotFound, "not_found")
	outcome("u:1", "own").is(t, "the app's own name", http.StatusBadRequest, "invalid_input")

	if gone := do(http.MethodDelete, http.StatusOK); gone.ID != u.ID || gone.Removed.IsZero() {
		t.Errorf("removed: %+v", gone)
	}
	refused(p.send(tok, http.MethodGet, path+"/users/u:1", ""), http.StatusForbidden, "user_unknown")
	known()
	storetest.SetManaged(t, home.db, wsp, "suspended_by_operator = true")
	known()
	if next := do(http.MethodPut, http.StatusCreated); next.ID == u.ID {
		t.Error("a removed user came back")
	}
	for _, event := range []string{"user.joined", "user.left"} {
		if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2
			AND entry || convert_from(content, 'UTF8')::jsonb @> jsonb_build_object('user', $3::text, 'app', $4::text, 'with_kid', 'm1')`, wsp, event, u.ID, app); n != 1 {
			t.Errorf("%s: %d entries of the app's key in the workspace's log", event, n)
		}
	}
}

// An app lists the accounts its users connected and disconnects one: every use ends, and the order to destroy the credential is
// recorded with that, though the pool is away. Removing the user does the same with the rest. Another app finds none of it.
func TestManagedWorkspaceConnections(t *testing.T) {
	days := 30
	home, other, _ := newSides(t, func(f *serveFlags) { f.backupDays = &days })
	p, foreign, fix := newProduct(t, home), newProduct(t, home), team.New(t, home.db)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	wsp, tok := string(other.cfg.Workspace), p.token("m1")
	storetest.Manage(t, home.db, wsp, string(p.app.ID))
	path := "/v1/managed-workspaces/" + wsp + "/connections"
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, wsp)
	fix.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, 'brk_a', 'bgr_a', '\x01', '\x02', '\x03', 'active', 's', 'enr_a')`, wsp)
	fix.Exec(`INSERT INTO store_standings (workspace_id, broker_id, ordinary) VALUES ($1, 'brk_a', false)`, wsp)
	cons := []string{team.NewID("con_"), team.NewID("con_")}
	slices.Sort(cons)
	for i, c := range cons { // Google's has a slot for an OAuth app of its own beside the accounts' slots
		fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin)
			VALUES ($1, $2, $2, $3, 1, 'bgr_a', 'brk_a', 'active', 'tunnel')`, wsp, c, []string{"github", "google"}[i])
		storetest.ConnectFor(t, home.db, wsp, c, "u:1", "acct-"+c)
	}
	type connection struct{ ID, User, State, Health string }
	list := func(query string, want ...connection) (next string) {
		t.Helper()
		var page struct {
			Items    []connection
			Next     string
			Complete bool
		}
		a := p.send(tok, http.MethodGet, path+query, "")
		if err := json.Unmarshal(a.body, &page); err != nil || a.code != http.StatusOK || page.Complete != (page.Next == "") {
			t.Fatalf("list%s: %d %s", query, a.code, a.body)
		}
		for i := range page.Items {
			page.Items[i].Health = ""
		}
		if !slices.Equal(page.Items, want) {
			t.Errorf("list%s: %+v, want %+v", query, page.Items, want)
		}
		return page.Next
	}
	first, second := connection{ID: cons[0], User: "u:1", State: "active"}, connection{ID: cons[1], User: "u:1", State: "active"}
	list("?cursor="+list("?limit=1", first), second)
	list("?user=u:2")
	for _, q := range []string{"?user=", "?cursor=x"} {
		p.send(tok, http.MethodGet, path+q, "").is(t, q, http.StatusBadRequest, "invalid_input")
	}
	end := func(con string) answer { return p.send(tok, http.MethodDelete, path+"/"+con, "") }
	p.send(tok, http.MethodDelete, path+"/"+cons[0]+"?wait=long", "").is(t, "another wait", http.StatusBadRequest, "invalid_input")
	for what, a := range map[string]answer{"workspace_unknown": foreign.send(foreign.token("m1"), http.MethodDelete, path+"/"+cons[0], ""), "not_found": end(team.NewID("con_"))} {
		a.is(t, what, http.StatusNotFound, what)
		if err := doc.Managed("refusal", a.body); err != nil {
			t.Errorf("%s: %v: %s", what, err, a.body)
		}
	}
	list("", first, second)
	orders := func(con string) int {
		return fix.Count(`SELECT count(*) FROM credential_orders WHERE workspace_id = $1 AND connection_id = $2 AND ordered > 0`, wsp, con)
	}
	if a := end(cons[0]); a.code != http.StatusAccepted || !strings.Contains(string(a.body), `"state":"destruction_pending"`) ||
		!strings.Contains(string(a.body), `"state":"not_attempted"`) || !strings.Contains(string(a.body), `"reason":"individual_disconnect_not_supported"`) || strings.Contains(string(a.body), `"provider_revocation"`) || !strings.Contains(string(a.body), `"instructions":`) || !strings.Contains(string(a.body), `"page":`) || orders(cons[0]) == 0 || orders(cons[1]) != 0 {
		t.Errorf("disconnected: %d %s, %d orders", a.code, a.body, orders(cons[0]))
	}
	first.State = "destruction_pending"
	list("", first, second)
	fix.Exec(`INSERT INTO scheduled_left (workspace_id, connection_id, acts_at) SELECT $1, $2, CASE WHEN n > 1 THEN timestamptz '2027-03-01Z' + n * interval '1 minute' END
		FROM generate_series(1, 102) n`, wsp, cons[0])
	p.send(tok, http.MethodDelete, "/v1/managed-workspaces/"+wsp+"/users/u:1", "").is(t, "remove the user", http.StatusOK, "")
	second.State = "destruction_pending"
	list("?user=u:1", first, second)
	if orders(cons[1]) == 0 {
		t.Error("no order for the removed user's connection")
	}
	var page struct {
		Items []struct {
			Left *struct {
				Count int
				Items []map[string]string
			} `json:"scheduled_left"`
		}
	}
	a := p.send(tok, http.MethodGet, path, "") // a removed user's too
	if err := json.Unmarshal(a.body, &page); err != nil || len(page.Items) != 2 || page.Items[0].Left == nil || page.Items[1].Left != nil {
		t.Fatalf("what is left at the service: %v %s", err, a.body)
	}
	if l := page.Items[0].Left; l.Count != 102 || len(l.Items) != 100 || !maps.Equal(l.Items[0], map[string]string{"connection": cons[0], "acts_at": "2027-03-01T00:02:00Z"}) {
		t.Errorf("%d left, %d named, first %v", l.Count, len(l.Items), l.Items[0])
	}
	if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = 'connection.removed'
		AND entry || convert_from(content, 'UTF8')::jsonb @> jsonb_build_object('connection', $2::text, 'app', $3::text, 'with_kid', 'm1')`, wsp, cons[0], string(p.app.ID)); n != 1 {
		t.Errorf("%d entries of the app's key for the disconnection", n)
	}
}

// Enrolment and the last first-round completion each advance activation without periodic discovery.
func TestManagedActivationWakesWithoutSearching(t *testing.T) {
	for _, enrolLast := range []bool{true, false} {
		t.Run(map[bool]string{true: "enrolment last", false: "readiness last"}[enrolLast], func(t *testing.T) {
			home, _, _ := newSides(t)
			p := newProduct(t, home)
			fix := team.New(t, home.db)
			fix.Exec(`DELETE FROM `+fix.Ident("workspace_directory")+` WHERE workspace_id <> $1`, string(home.cfg.Workspace))
			rounds := make(chan struct{}, 8)
			all := home.backgroundJobs(home.audit)
			for i := range all {
				if all[i].Name == managedJob {
					all[i].FindEvery = time.Hour
					run := all[i].Run
					all[i].Run = func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
						next, err := run(ctx, wsp)
						select {
						case rounds <- struct{}{}:
						default:
						}
						return next, err
					}
				}
			}
			gate := make(chan struct{})
			if !enrolLast {
				all = append(all, jobs.Job{Name: "activation gate", Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
					if wsp != home.cfg.Workspace {
						select {
						case <-gate:
						case <-ctx.Done():
							return 0, ctx.Err()
						}
					}
					return 0, nil
				}})
			}
			var err error
			home.jobs, err = jobs.New(home.backgroundConfig(), all...)
			if err != nil {
				t.Fatal(err)
			}
			home.managed.UseStores(home.hub, home.jobs)
			ctx, stop := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); home.jobs.Run(ctx) }()
			defer func() { stop(); <-done }()
			until(t, "home first rounds", func() bool { return home.jobs.Ready(home.cfg.Workspace) == nil })
			for len(rounds) > 0 {
				<-rounds
			}
			fix.Exec(`INSERT INTO `+fix.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,sealing_pub,sas,created_at)
    VALUES ('join_a',$1,'\x00','\x00',now(),'active','brk_pool','\x00','\x00','sas',now())`, string(home.cfg.Workspace))
			a := p.send(p.token("m1"), http.MethodPost, "/v1/managed-workspaces", `{"external_id":"prompt"}`)
			var w struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(a.body, &w); err != nil || a.code != http.StatusAccepted {
				t.Fatalf("create: %d %s %v", a.code, a.body, err)
			}
			wsp := core.WorkspaceID(w.ID)
			records := brokerpools.New(home.idn)
			have, err := records.Store(t.Context(), wsp)
			if err != nil || have == nil {
				t.Fatalf("store: %+v %v", have, err)
			}
			fix.Exec(`INSERT INTO broker_groups (workspace_id,id,name,labels,auto_approve,required_assurance,created_at) VALUES ($1,'bgr_a','default','{}',false,'none',now())`, w.ID)
			fix.Exec(`INSERT INTO brokers (workspace_id,id,group_id,identity_pub,sealing_pub,sealing_pub_sig,status,sas,join_token_id) VALUES ($1,'brk_a','bgr_a','\x00','\x00','\x00','active','sas',$2)`, w.ID, "enr_a")
			if enrolLast {
				until(t, "workspace first rounds", func() bool { return home.jobs.Ready(wsp) == nil })
				// Consume the readiness wake before enrolment, so it cannot hide a missing enrolment wake.
				select {
				case <-rounds:
				case <-time.After(5 * time.Second):
					t.Fatal("readiness did not wake activation")
				}

			}
			if !enrolLast {
				until(t, "other first rounds before enrolment", func() bool {
					var waiting *jobs.NotReady
					return errors.As(home.jobs.Ready(wsp), &waiting) && waiting.Job == "activation gate"
				})
			}
			if err := records.Bind(t.Context(), brokerpools.Offer{Workspace: wsp, Pool: "brk_pool", Broker: "brk_a", Enrolment: "enr_a", SealingPub: []byte{0}}, time.Now(), func(brokerpools.Store) bool { return true }); err != nil {
				t.Fatal(err)
			}
			if err := home.storeEnrolled(t.Context(), wsp); err != nil {
				t.Fatal(err)
			}
			if !enrolLast {
				until(t, "activation waiting for readiness", func() bool {
					return fix.Count(`SELECT count(*) FROM `+fix.Ident("managed_workspaces")+` WHERE workspace_id=$1 AND waits_for_job='activation gate'`, w.ID) == 1
				})
				close(gate)
			}
			began := time.Now()
			for {
				got, _, err := home.managed.Get(t.Context(), core.ManagingCaller{App: p.app.ID, Kid: "m1"}, wsp)
				if err != nil {
					t.Fatal(err)
				}
				if got.State == "active" {
					break
				}
				if time.Since(began) > 5*time.Second {
					t.Fatalf("activation still %s after %s with discovery disabled", got.State, time.Since(began))
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Logf("active after final prerequisite in %s", time.Since(began))
		})
	}
}
