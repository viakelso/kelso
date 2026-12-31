package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// txCaller names the functions on the stack of a change-set transaction, for csWorld.failTx.
func txCaller() string {
	pc := make([]uintptr, 32)
	n := runtime.Callers(3, pc)
	frames := runtime.CallersFrames(pc[:n])
	var names []string
	for {
		f, more := frames.Next()
		names = append(names, f.Function)
		if !more {
			break
		}
	}
	return strings.Join(names, " ")
}

func (c *csWorld) set(id string) gen.ChangeSet {
	c.t.Helper()
	var v gen.ChangeSet
	r := c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+id, nil)
	if r.code != http.StatusOK {
		c.t.Fatalf("get %s: %d %s", id, r.code, r.body)
	}
	r.json(&v)
	return v
}

// Between the claim and the end of applying, a set is confirmed, never applied with items still pending.
func TestChangeSetConfirmedWhileApplying(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
	var during gen.ChangeSetStatus
	c.vias.onCreate = func() {
		c.vias.onCreate = nil
		during = c.set(v.Id).Status
	}
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if during != "confirmed" {
		t.Fatalf("status while applying: %s", during)
	}
	if got := c.set(v.Id).Status; got != gen.ChangeSetStatusApplied {
		t.Fatalf("status after applying: %s", got)
	}
}

// A gateway that stopped while applying a set leaves it confirmed; once applying can't still be running, the set is
// reported failed, the item that was running marked as maybe made, the rest skipped. Its applied items can be undone.
func TestChangeSetInterruptedApplyIsReported(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}),
		item("POST", "/v1/admin/broker-groups", map[string]any{"name": "lab"}))
	ctx := context.Background()
	// The crash: claimed, the first item applied, nothing after.
	if _, err := c.svc.Claim(ctx, c.wsp, v.Id, v.Digest, c.owner, "1"); err != nil {
		t.Fatal(err)
	}
	c.activate("rules: []\nmore: true")
	if err := c.svc.SetItem(ctx, c.wsp, v.Id, 0, changeset.ItemResult{Status: changeset.ItemApplied, Ref: "2"}); err != nil {
		t.Fatal(err)
	}
	if got := c.set(v.Id); got.Status != "confirmed" || got.Items[1].Status != "pending" {
		t.Fatalf("right after the crash: %s, item 1 %s", got.Status, got.Items[1].Status)
	}
	c.clock.Advance(changeset.DefaultApplyTimeout + time.Second)
	got := c.set(v.Id)
	if got.Status != gen.ChangeSetStatusFailed {
		t.Fatalf("after the apply timeout: %s", got.Status)
	}
	if got.Items[0].Status != "applied" || got.Items[1].Status != "failed" || got.Items[2].Status != "skipped" {
		t.Fatalf("items: %s %s %s", got.Items[0].Status, got.Items[1].Status, got.Items[2].Status)
	}
	if got.Items[1].ProblemDetail == nil || !strings.Contains(*got.Items[1].ProblemDetail, "stopped") {
		t.Fatalf("item 1's problem doesn't say applying stopped: %+v", got.Items[1])
	}
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK || c.activeVersion() != 1 {
		t.Fatalf("undo: %d %s (active %d)", r.code, r.body, c.activeVersion())
	}
}

// renameAdmin has one connection, which can be renamed, and takes every create.
type renameAdmin struct {
	httpapi.Admin
	c       *csWorld
	id      string
	label   string
	scope   string                  // the default scope of a new connection; "" is shared
	created []*gen.ConnectionCreate // what the create got
	carried []string                // and the scope its context carried
	ids     []core.ConnectionID     // and the id
	renamed func()                  // runs after a rename was made

	disabled  int
	onDisable func() // runs after a connection was disabled
}

func (a *renameAdmin) NewConnectionScope(context.Context, core.Principal) (string, error) {
	if a.scope == "" {
		return "shared", nil
	}
	return a.scope, nil
}

func (a *renameAdmin) ListConnectors(context.Context, gen.ListConnectorsRequestObject) (gen.ListConnectorsResponseObject, error) {
	return gen.ListConnectors200JSONResponse{DefaultScope: gen.ConnectorListDefaultScopePersonal}, nil
}

func (a *renameAdmin) CreateConnection(ctx context.Context, req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	a.created, a.carried = append(a.created, req.Body), append(a.carried, core.ConnectionScope(ctx))
	a.ids = append(a.ids, core.CreatedIDFrom(ctx))
	v := a.view()
	v.Label = req.Body.Label
	return gen.CreateConnection201JSONResponse(v), nil
}

func (a *renameAdmin) view() gen.Connection {
	return gen.Connection{Id: a.id, Label: a.label, Connector: "github", BrokerGroup: "grp_x", Health: gen.ConnectionHealthOk,
		Origin: gen.ConnectionOriginLocal, Scope: gen.ConnectionScopeShared, CreatedAt: time.Now().UTC()}
}

func (a *renameAdmin) GetConnection(_ context.Context, req gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error) {
	return gen.GetConnection200JSONResponse{Body: a.view()}, nil
}

func (a *renameAdmin) DisableConnection(context.Context, gen.DisableConnectionRequestObject) (gen.DisableConnectionResponseObject, error) {
	a.disabled++
	if a.onDisable != nil {
		a.onDisable()
	}
	return gen.DisableConnection200JSONResponse(a.view()), nil
}

func (a *renameAdmin) RenameConnection(ctx context.Context, req gen.RenameConnectionRequestObject) (gen.RenameConnectionResponseObject, error) {
	if req.Connection != a.id && req.Connection != a.label {
		return nil, errors.New("no such connection")
	}
	e := core.PolicyExpectedFrom(ctx) // as policy.Store keeps it
	act, _ := a.c.pstore.Active(ctx, a.c.wsp)
	if e != nil && act.ETag != e.ETag {
		return nil, kelso.New(problem.Conflict, "If-Match does not match the active policy version")
	}
	a.label = req.Body.Label
	if a.renamed != nil {
		a.renamed()
	}
	return gen.RenameConnection200JSONResponse(a.view()), nil
}

func newRenameWorld(t *testing.T) (*csWorld, *renameAdmin) {
	adm := &renameAdmin{id: "con_" + strings.Repeat("a", 26), label: "work"}
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) { adm.c, cfg.Admin = c, adm })
	c.activate("one: true")
	return c, adm
}

// A rename and the policy are undone each on its own: the policy holds no name. Undoing a policy item alone would
// otherwise take back a name the person wanted to keep.
func TestChangeSetUndoRenamesBack(t *testing.T) {
	for _, tc := range []struct {
		name          string
		only          []int
		label, source string
	}{
		{"everything", nil, "work", "one: true"},
		{"the policy", []int{0}, "home", "one: true"},
		{"the rename", []int{1}, "work", "two: true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, adm := newRenameWorld(t)
			v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "two: true"}),
				item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}))
			if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
				t.Fatalf("confirm: %d %s", r.code, r.body)
			}
			if adm.label != "home" {
				t.Fatalf("label after the set: %s", adm.label)
			}
			body := map[string]any{}
			if tc.only != nil {
				body["items"] = tc.only
			}
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", body, "Kelso-Step-Up", stepUpHeader())
			if r.code != http.StatusOK {
				t.Fatalf("undo: %d %s", r.code, r.body)
			}
			act, _ := c.pstore.Active(context.Background(), c.wsp)
			if adm.label != tc.label || act.Source != tc.source {
				t.Fatalf("the connection is %q under policy %q", adm.label, act.Source)
			}
			var un gen.ChangeSet
			r.json(&un)
			for _, it := range un.Items {
				if undone := it.Status == "undone"; undone != (tc.only == nil || slices.Contains(tc.only, it.Index)) {
					t.Fatalf("item %d is %s", it.Index, it.Status)
				}
			}
		})
	}
}

// The same in setup mode: Undo all of a mode that renamed a connection renames it back.
func TestSetupModeUndoRenamesBack(t *testing.T) {
	c, adm := newRenameWorld(t)
	m := c.openMode()
	if r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}); r.code != http.StatusOK {
		t.Fatalf("rename in mode: %d %s", r.code, r.body)
	}
	if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
		t.Fatalf("end: %d %s", r.code, r.body)
	}
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK {
		t.Fatalf("undo: %d %s", r.code, r.body)
	}
	if adm.label != "work" {
		t.Fatalf("the connection is %q", adm.label)
	}
}

// A proposed connection that names no scope shows the default one, and that is the one made, even when the default
// changed before the person confirmed (somebody joined). One that names its scope keeps it.
func TestChangeSetHoldsTheScopeItShows(t *testing.T) {
	c, adm := newRenameWorld(t)
	adm.scope = "personal"
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": "default"}),
		item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "team", "broker_group": "default", "scope": "shared"}))
	var shown string
	for _, f := range *v.Items[0].Diff.Fields {
		if f.Name == "scope" {
			shown = f.Value
		}
	}
	if shown != "personal" {
		t.Fatalf("the set shows the scope %q: %+v", shown, v.Items[0].Diff)
	}
	adm.scope = "shared"
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if len(adm.created) != 2 || adm.created[0].Scope == nil || *adm.created[0].Scope != gen.ConnectionCreateScopePersonal ||
		*adm.created[1].Scope != gen.ConnectionCreateScopeShared {
		t.Fatalf("created %+v", adm.created)
	}
}

// A member, who can't read the permission settings, is told what the workspace lets agents do, since their new
// connection follows it; nothing about its other connections. Who can't create a connection isn't told.
func TestConnectorsNameTheWorkspacesPermissions(t *testing.T) {
	c, _ := newRenameWorld(t)
	c.perms.base = json.RawMessage(`{"read":"allow","write":"allow","outward":"deny","high_risk":"ask","confirm_by":{"write":["person","reviewer"]},"services":{"hers":{"read":"deny"}}}`)
	list := func(scopes ...string) gen.ConnectorList {
		member := c.web()
		member.Scopes, member.Roles = scopes, []string{"member"}
		r := c.send(member, http.MethodGet, "/v1/catalog/connectors", nil)
		if r.code != http.StatusOK || strings.Contains(string(r.body), "hers") {
			t.Fatalf("list: %d %s", r.code, r.body)
		}
		var out gen.ConnectorList
		r.json(&out)
		return out
	}
	wp := list(core.ScopeOpsRead, core.ScopeAdminPersonalConnections).WorkspacePermissions
	if wp == nil || wp.Shortcut != "trusted-writes" || wp.Outward != gen.PermissionDeny || wp.HighRisk != gen.PermissionAsk || wp.Marked != gen.OwnChoice || wp.Unknown != "deny" || wp.ToolDefinitions != "pinned" ||
		wp.ConfirmBy == nil || len(*wp.ConfirmBy.Write) != 2 {
		t.Fatalf("workspace permissions %+v", wp)
	}
	if wp := list(core.ScopeOpsRead).WorkspacePermissions; wp != nil {
		t.Fatalf("told to a caller who can't create a connection: %+v", wp)
	}
}

// Setup mode logs the scope of a connection whose request names none, and the create gets the logged one.
func TestSetupModeLogsTheScope(t *testing.T) {
	c, adm := newRenameWorld(t)
	adm.scope = "personal"
	m := c.openMode()
	if r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": "default"}); r.code != http.StatusCreated {
		t.Fatalf("create in mode: %d %s", r.code, r.body)
	}
	if len(adm.carried) != 1 || adm.carried[0] != "personal" {
		t.Fatalf("the create got %q", adm.carried)
	}
	r := c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+m.ChangeSet, nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"personal"`) {
		t.Fatalf("the log: %d %s", r.code, r.body)
	}
}

func (c *csWorld) openMode() gen.SetupMode {
	c.t.Helper()
	r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 15},
		"Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusCreated {
		c.t.Fatalf("open: %d %s", r.code, r.body)
	}
	var m gen.SetupMode
	r.json(&m)
	return m
}

// A change made in setup mode is logged before it is made: when the log can't be written the change fails, so Undo
// all always covers every change the mode made.
func TestSetupModeChangeFailsWhenItsLogFails(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	m := c.openMode()
	versions := func() int {
		pg, _ := c.pstore.List(context.Background(), c.wsp, 100, "")
		return len(pg.Items)
	}
	before := versions()
	c.failTx = func(caller string) error {
		if strings.Contains(caller, "ModeItem") {
			return errors.New("the log is down")
		}
		return nil
	}
	r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nmode: true"})
	if r.code < 500 {
		t.Fatalf("a change whose log failed: %d %s", r.code, r.body)
	}
	if versions() != before {
		t.Fatalf("the change was made: %d versions, %d before", versions(), before)
	}
	c.failTx = nil
	if got := c.set(m.ChangeSet); len(got.Items) != 0 {
		t.Fatalf("the mode's log: %+v", got.Items)
	}
}

// Setup mode runs the agent's changes with the opener's scopes as they are now, never wider than when it opened: an
// opener who lost an admin role no longer lends it.
func TestSetupModeUsesOpenersCurrentScopes(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	c.openMode()
	agent := c.agentP(c.agent)
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nfirst: true"}); r.code != http.StatusCreated {
		t.Fatalf("while the opener is owner: %d %s", r.code, r.body)
	}
	ctx := context.Background()
	err := c.st.WithWorkspace(ctx, c.wsp, func(q *store.Queries) error {
		if _, err := q.DeleteUserRoleBindings(ctx, string(c.wsp), string(c.owner)); err != nil {
			return err
		}
		role, err := q.GetRoleByName(ctx, string(c.wsp), store.RoleMember)
		if err != nil {
			return err
		}
		if _, err := q.CreateRoleBinding(ctx, store.CreateRoleBindingParams{WorkspaceID: string(c.wsp), ID: ids.New(ids.PrefixRoleBinding),
			UserID: string(c.owner), RoleID: role.ID, Scope: "workspace"}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nsecond: true"}); r.code != http.StatusForbidden {
		t.Fatalf("after the opener lost the owner role: %d %s", r.code, r.body)
	}
}

// The list of sets is paged with a cursor: no fixed cap on how many sets can be read.
func TestChangeSetListPages(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	for range 5 {
		c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}))
		c.clock.Advance(time.Second)
	}
	seen := map[string]bool{}
	path := "/v1/admin/change-sets?limit=2"
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("the pages don't end")
		}
		var pg gen.ChangeSetList
		r := c.send(c.web(), http.MethodGet, path, nil)
		if r.code != http.StatusOK {
			t.Fatalf("list: %d %s", r.code, r.body)
		}
		r.json(&pg)
		if len(pg.ChangeSets) > 2 {
			t.Fatalf("a page of %d", len(pg.ChangeSets))
		}
		for _, v := range pg.ChangeSets {
			if seen[v.Id] {
				t.Fatalf("%s twice", v.Id)
			}
			seen[v.Id] = true
		}
		if pg.Complete {
			break
		}
		path = "/v1/admin/change-sets?limit=2&cursor=" + url.QueryEscape(*pg.Next)
	}
	if len(seen) != 5 {
		t.Fatalf("%d sets read, 5 proposed", len(seen))
	}
	wantProblem(t, c.send(c.web(), http.MethodGet, "/v1/admin/change-sets?cursor=nonsense", nil), http.StatusGone, problem.CursorInvalid)
}

// Applying stops at the apply timeout: an item that ran past it leaves the rest of the set unapplied (skipped) and
// the set failed, so a set the sweep reports as interrupted never keeps applying behind that report.
func TestChangeSetApplyStopsAtTimeout(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "ask"}))
	c.vias.onCreate = func() {
		c.vias.onCreate = nil
		c.clock.Advance(changeset.DefaultApplyTimeout + time.Second) // the first item is slow
	}
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	if r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	got := c.set(v.Id)
	if got.Status != gen.ChangeSetStatusFailed || got.Items[1].Status != "skipped" {
		t.Fatalf("set %s, item 1 %s", got.Status, got.Items[1].Status)
	}
	if got.Items[1].ProblemDetail == nil || !strings.Contains(*got.Items[1].ProblemDetail, "apply timeout") {
		t.Fatalf("item 1 doesn't say why it was skipped: %+v", got.Items[1])
	}
}

// A setup-mode change whose log was never finished isn't something Undo all can take back: after Undo all the
// set is not shown undone, and the change keeps its notice to check it and undo it by hand.
func TestSetupModeUnfinishedLogSurvivesUndoAll(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	web := c.web()
	r := c.send(web, http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 15},
		"Kelso-Step-Up", stepUpHeader())
	var m gen.SetupMode
	if r.code != http.StatusCreated {
		t.Fatalf("open: %d %s", r.code, r.body)
	}
	r.json(&m)
	if r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nsetup: true"}); r.code != http.StatusCreated {
		t.Fatalf("store in mode: %d %s", r.code, r.body)
	}
	mode, err := c.svc.Mode(context.Background(), c.wsp, m.Id)
	if err != nil {
		t.Fatal(err)
	}
	// A change whose request ran but whose log was never completed.
	if _, err := c.svc.BeginModeItem(context.Background(), c.wsp, mode, changeset.Item{Method: "POST", Path: "/v1/admin/connections",
		Route: "POST /v1/admin/connections", Kind: changeset.KindConnectionCreate, Undo: changeset.UndoDisableConnection,
		Diff: changeset.Diff{Summary: "Create connection gh"}}, ""); err != nil {
		t.Fatal(err)
	}
	if r := c.send(web, http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
		t.Fatalf("end: %d %s", r.code, r.body)
	}
	r = c.send(web, http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK {
		t.Fatalf("undo all: %d %s", r.code, r.body)
	}
	var set gen.ChangeSet
	r.json(&set)
	if set.Status == gen.ChangeSetStatusUndone {
		t.Fatalf("shown undone with a change Undo all couldn't take back: %+v", set.Items)
	}
	last := set.Items[len(set.Items)-1]
	if last.Status != "failed" || last.ProblemDetail == nil || *last.ProblemDetail != changeset.UnfinishedLog {
		t.Fatalf("unfinished change: %+v", last)
	}
}

// An open setup mode elevates nobody of another workspace: the mode is looked up in the configured workspace, so a
// caller that only shares the agent's ids there would otherwise change this workspace's policy as its owner.
func TestSetupModeElevatesNoOtherWorkspace(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	c.openMode()
	stranger := c.agentP(c.agent)
	stranger.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	draft := map[string]any{"source": "rules: []\nstranger: true"}
	for _, rq := range []struct {
		method, path string
		body         any
	}{{http.MethodPost, "/v1/admin/policies", draft}, {http.MethodGet, "/v1/admin/policies/active", nil},
		{http.MethodGet, "/v1/admin/setup-mode", nil}, {http.MethodPost, "/v1/admin/setup-mode/end", nil}} {
		wantProblem(t, c.send(stranger, rq.method, rq.path, rq.body), http.StatusUnauthorized, problem.Unauthenticated)
	}
	if pg, err := c.pstore.List(context.Background(), c.wsp, 100, ""); err != nil || len(pg.Items) != 1 {
		t.Fatalf("policy versions after the refusals: %+v %v", pg.Items, err)
	}
	// The mode is still open, and works for its agent.
	if r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/policies", draft); r.code != http.StatusCreated {
		t.Fatalf("the mode's agent: %d %s", r.code, r.body)
	}
}
