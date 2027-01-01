package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// csWorld is a world whose change sets and setup modes live in Postgres: a bootstrapped workspace with its owner,
// the owner's passkey and web session, and two of the owner's agents.
type csWorld struct {
	*world
	st       *store.Store
	db       *testkit.DB
	sessions *fakes.WebSessions
	passkeys *fakes.PasskeyDirectory
	clock    *testkit.Clock
	perms    *fakePermissions
	owner    core.PrincipalID
	session  string
	agent    core.PrincipalID // the agent that proposes and gets the setup mode
	other    core.PrincipalID // another agent of the owner's
	bound    [32]byte         // the request hash the last step-up was verified for
	vias     *viaStore
	svc      *changeset.Service
	audit    *fakes.AuditLog // the change-set service's audit log
	// failTx, when set, fails the change-set transactions it returns an error for (named by their caller).
	failTx func(caller string) error
}

// viaStore records the change set or setup mode each policy write ran under (what audit.Log names in its entries).
type viaStore struct {
	*fakes.PolicyStore
	vias     []core.AdminVia
	onCreate func()          // runs before a write made under a change set or setup mode stores its version
	onActive func()          // runs before each read of the active version
	held     *core.Approval  // when set, every activation is held for it (the two-person rule)
	ctx      context.Context // the last activation's
}

func (s *viaStore) Active(ctx context.Context, wsp core.WorkspaceID) (core.PolicyVersion, error) {
	if s.onActive != nil {
		s.onActive()
	}
	return s.PolicyStore.Active(ctx, wsp)
}

func (s *viaStore) Create(ctx context.Context, wsp core.WorkspaceID, author core.PrincipalID, source string) (core.PolicyVersion, error) {
	v, ok := core.AdminViaFrom(ctx)
	s.vias = append(s.vias, v)
	if ok && s.onCreate != nil {
		s.onCreate()
	}
	return s.PolicyStore.Create(ctx, wsp, author, source)
}

func (s *viaStore) Activate(ctx context.Context, wsp core.WorkspaceID, version int, by core.PrincipalID, ifMatch string, stepUp bool) (core.PolicyVersion, error) {
	s.ctx = ctx
	v, _ := core.AdminViaFrom(ctx)
	s.vias = append(s.vias, v)
	if s.held != nil {
		return core.PolicyVersion{}, &core.HeldError{Approval: *s.held}
	}
	return s.PolicyStore.Activate(ctx, wsp, version, by, ifMatch, stepUp)
}

func (s *viaStore) Test(ctx context.Context, wsp core.WorkspaceID, req core.PolicyTestRequest) (core.PolicyTestResult, error) {
	v, _ := core.AdminViaFrom(ctx)
	s.vias = append(s.vias, v)
	return s.PolicyStore.Test(ctx, wsp, req)
}

func newCSWorld(t *testing.T, more ...func(*csWorld, *httpapi.Config)) *csWorld {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	c := &csWorld{st: st, db: db, clock: clock, perms: &fakePermissions{}, owner: core.PrincipalID(res.OwnerID)}
	// The owner's web session and passkey are identity-side rows, read through these ports.
	sessions, passkeys := &fakes.WebSessions{}, &fakes.PasskeyDirectory{}
	acc := core.AccountID(ids.New(ids.PrefixAccount))
	passkeys.Join(acc, res.WorkspaceID, res.OwnerID)
	passkeys.Add(core.PasskeyRecord{PasskeyKey: core.PasskeyKey{ID: core.PasskeyID(ids.New(ids.PrefixPasskey))}, Account: acc,
		Provenance: core.ProvenanceAccount, CredentialID: []byte("cred-1")})
	c.session = ids.New(ids.PrefixWebSession)
	sessions.Set(res.WorkspaceID, c.session, core.WebSessionState{User: res.OwnerID, IdleExpiresAt: clock.Now().Add(12 * time.Hour),
		ExpiresAt: clock.Now().Add(24 * time.Hour)})
	err = st.WithWorkspace(ctx, res.WorkspaceID, func(q *store.Queries) error {
		for _, a := range []*core.PrincipalID{&c.agent, &c.other} {
			row, err := q.InsertAgent(ctx, store.InsertAgentParams{WorkspaceID: string(res.WorkspaceID), ID: ids.New(ids.PrefixAgent),
				ParentID: string(res.OwnerID), OwnerUserID: new(string(res.OwnerID)), Name: "agent-" + ids.New(ids.PrefixChallenge), Jkt: "jkt-" + ids.New(ids.PrefixChallenge)})
			if err != nil {
				return err
			}
			*a = core.PrincipalID(row.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	audit := &fakes.AuditLog{}
	tx := func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		if c.failTx != nil {
			if err := c.failTx(txCaller()); err != nil {
				return err
			}
		}
		return st.WithWorkspace(ctx, wsp, fn)
	}
	svc := changeset.New(changeset.Config{Tx: tx, Audit: audit, Clock: clock, Sessions: sessions, Passkeys: passkeys})
	c.svc, c.audit, c.sessions, c.passkeys = svc, audit, sessions, passkeys
	c.world = newWorld(t, func(cfg *httpapi.Config) {
		cfg.Workspace, cfg.ChangeSets, cfg.Permissions, cfg.Clock = res.WorkspaceID, svc, c.perms, clock
		c.vias = &viaStore{PolicyStore: cfg.PolicyStore.(*fakes.PolicyStore)}
		c.vias.Tx = st.WithWorkspace // the setup mode reads from its log what it activated
		cfg.PolicyStore = c.vias
		cfg.ChangeSetAgentName = func(context.Context, core.WorkspaceID, core.PrincipalID) string { return "setup-agent" }
		for _, f := range more {
			f(c, cfg)
		}
	})
	c.wsp, c.user = res.WorkspaceID, c.owner
	c.authn.StepUp = func(_ core.Principal, h [32]byte, a core.StepUpAssertion) error {
		c.bound = h
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	return c
}

var ownerScopes = []string{core.ScopeAdminPolicy, core.ScopeAdminConnections, core.ScopeAdminBrokers, core.ScopeAdminUsers,
	core.ScopeApprovalsDecide, core.ScopeOpsRead}

// web is the owner in their own web session.
func (c *csWorld) web() core.Principal {
	return core.Principal{Workspace: c.wsp, ID: c.owner, Kind: ids.KindUser, Level: core.LevelStandard, Scopes: ownerScopes,
		Roles: []string{"owner"}, Chain: core.Chain{IDs: []core.PrincipalID{c.owner}}, WebSession: c.session}
}

// cli is the owner's own CLI family on a device.
func (c *csWorld) cli() core.Principal {
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	return core.Principal{Workspace: c.wsp, ID: dev, Kind: ids.KindDevice, Level: core.LevelStandard, Scopes: ownerScopes,
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: []core.PrincipalID{c.owner, dev}}}
}

// agentP is one of the owner's agents; scopes default to admin:propose.
func (c *csWorld) agentP(a core.PrincipalID, scopes ...string) core.Principal {
	if scopes == nil {
		scopes = []string{core.ScopeAdminPropose, core.ScopeOpsRead}
	}
	return core.Principal{Workspace: c.wsp, ID: a, Kind: ids.KindAgent, Level: core.LevelStandard, Scopes: scopes,
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: []core.PrincipalID{c.owner, a}}}
}

// activate stores and activates a policy as the owner, directly.
func (c *csWorld) activate(source string) core.PolicyVersion {
	c.t.Helper()
	ctx := context.Background()
	v, err := c.pstore.Create(ctx, c.wsp, c.owner, source)
	if err != nil {
		c.t.Fatal(err)
	}
	if v, err = c.pstore.Activate(ctx, c.wsp, v.Version, c.owner, "", true); err != nil {
		c.t.Fatal(err)
	}
	return v
}

func (c *csWorld) activeVersion() int {
	v, err := c.pstore.Active(context.Background(), c.wsp)
	if err != nil {
		return 0
	}
	return v.Version
}

func item(method, path string, body any) map[string]any {
	m := map[string]any{"method": method, "path": path}
	if body != nil {
		m["body"] = body
	}
	return m
}

func (c *csWorld) propose(p core.Principal, items ...map[string]any) resp {
	c.t.Helper()
	return c.send(p, http.MethodPost, "/v1/admin/change-sets", map[string]any{"title": "Set up labels",
		"notes": "the agent's words", "items": items})
}

func (c *csWorld) proposed(p core.Principal, items ...map[string]any) gen.ChangeSet {
	c.t.Helper()
	r := c.propose(p, items...)
	var v gen.ChangeSet
	if r.code != http.StatusCreated {
		c.t.Fatalf("propose: %d %s", r.code, r.body)
	}
	r.json(&v)
	return v
}

func (c *csWorld) confirm(p core.Principal, id, digest string, stepUp bool) resp {
	c.t.Helper()
	h := []string{}
	if stepUp {
		h = []string{"Kelso-Step-Up", stepUpHeader()}
	}
	return c.send(p, http.MethodPost, "/v1/admin/change-sets/"+id+"/confirm", map[string]any{"digest": digest}, h...)
}

func wantProblem(t *testing.T, r resp, status int, code problem.Code) {
	t.Helper()
	if r.code != status || r.problem()["code"] != string(code) {
		t.Fatalf("want %d %s, got %d %s", status, code, r.code, r.body)
	}
}

func TestChangeSetPropose(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent := c.agentP(c.agent)

	// The agent reads what a proposal is built on with admin:propose alone; nothing beyond it.
	for _, path := range []string{"/v1/admin/policies/active", "/v1/admin/permissions", "/v1/admin/policies"} {
		if r := c.send(agent, http.MethodGet, path, nil); r.code != http.StatusOK {
			t.Fatalf("propose-readable %s: %d %s", path, r.code, r.body)
		}
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/permissions/preview", `{"write":"allow"}`); r.code != http.StatusOK {
		t.Fatalf("preview: %d %s", r.code, r.body)
	}
	for _, rq := range [][2]string{{http.MethodGet, "/v1/admin/apps"}, {http.MethodGet, "/v1/audit/entries"},
		{http.MethodPost, "/v1/admin/policies"}, {http.MethodPut, "/v1/admin/permissions"}} {
		if r := c.send(agent, rq[0], rq[1], `{"source":"x"}`); r.code != http.StatusForbidden {
			t.Fatalf("%s %s with admin:propose: %d %s", rq[0], rq[1], r.code, r.body)
		}
	}
	// Without admin:propose nothing is proposed or read.
	if r := c.propose(c.agentP(c.agent, core.ScopeOpsRead), item("POST", "/v1/admin/policies", map[string]any{"source": "a"})); r.code != http.StatusForbidden {
		t.Fatalf("propose without admin:propose: %d %s", r.code, r.body)
	}
	if r := c.send(c.agentP(c.agent, core.ScopeOpsRead), http.MethodGet, "/v1/admin/permissions", nil); r.code != http.StatusForbidden {
		t.Fatalf("read without admin:propose: %d %s", r.code, r.body)
	}

	// Routes off the allowlist are refused, whole: tokens, devices, agent logins, apps, passkeys, approvals, members,
	// change sets and setup mode themselves, the connection confirmation.
	never := []map[string]any{
		item("POST", "/v1/device-authorizations/ABCD-EFGH/decision", map[string]any{"decision": "approve"}),
		item("DELETE", "/v1/agents/"+string(c.other), nil),
		item("POST", "/v1/tokens/fam_x/revoke", nil),
		item("POST", "/v1/me/devices/dev_x/revoke", nil),
		item("POST", "/v1/agents", map[string]any{"name": "more"}),
		item("POST", "/v1/agents/"+string(c.other)+"/login", map[string]any{}),
		item("POST", "/v1/admin/apps", map[string]any{"name": "app"}),
		item("POST", "/v1/me/passkeys", map[string]any{}),
		item("POST", "/v1/approvals/apr_x/decision", map[string]any{"decision": "approve"}),
		item("POST", "/v1/admin/change-sets", map[string]any{}),
		item("POST", "/v1/admin/change-sets/chs_x/confirm", map[string]any{"digest": "x"}),
		item("POST", "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 60}),
		item("POST", "/v1/admin/connections/confirmation", map[string]any{}),
		item("POST", "/v1/admin/policies/check", map[string]any{"source": "x"}),
		item("GET", "/v1/admin/policies", nil),
		item("POST", "/v1/admin/policies?x=1", map[string]any{"source": "x"}),
		item("POST", "/v1/admin/../tokens", map[string]any{}),
		item("POST", "/v2/admin/policies", map[string]any{"source": "x"}),
	}
	for _, it := range never {
		r := c.propose(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "ok"}), it)
		wantProblem(t, r, http.StatusForbidden, problem.ChangeSetNotAllowed)
	}
	// A credential or the connection's confirmation is given by the person, never carried in a set.
	for _, f := range []string{"credential", "confirmation"} {
		r := c.propose(agent, item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", f: "secret"}))
		wantProblem(t, r, http.StatusForbidden, problem.ChangeSetNotAllowed)
	}
	// Unknown fields and empty sets are refused.
	if r := c.send(agent, http.MethodPost, "/v1/admin/change-sets", map[string]any{"title": "t", "items": []any{
		item("POST", "/v1/admin/policies", map[string]any{"source": "a"})}, "digest": "mine"}); r.code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %s", r.code, r.body)
	}
	// An item's body is read the way the person's step-up reads it: a key spelled other than the property, folded or
	// unknown, is refused, so the set can't show one field and apply another.
	for _, body := range []map[string]any{
		{"Source": "a"},
		{"ſource": "a"},
		{"source": "a", "sources": "b"},
	} {
		r := c.propose(agent, item("POST", "/v1/admin/policies", body))
		wantProblem(t, r, http.StatusBadRequest, problem.InvalidInput)
	}
	if r := c.propose(agent); r.code != http.StatusBadRequest {
		t.Fatalf("no items: %d %s", r.code, r.body)
	}
	// A base that isn't the active version is stale.
	r := c.send(agent, http.MethodPost, "/v1/admin/change-sets", map[string]any{"title": "t", "base": `"old"`,
		"items": []any{item("POST", "/v1/admin/policies", map[string]any{"source": "a"})}})
	wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)

	// A good proposal: the gateway's diff, the agent's words kept apart, nothing applied.
	v := c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	if v.Status != gen.ChangeSetStatusProposed || len(v.Items) != 2 || v.ProposedBy.Principal != string(c.agent) ||
		!v.Loosens || !strings.HasPrefix(v.Summary, "Widens") || v.Notes == nil || *v.Notes != "the agent's words" || v.Digest == "" {
		t.Fatalf("set: %+v", v)
	}
	if v.Items[0].Diff.Lines == nil || len(*v.Items[0].Diff.Lines) == 0 || c.activeVersion() != 1 || c.perms.settings != nil && string(c.perms.settings) != `{"write":"allow"}` {
		t.Fatalf("diff or applied: %+v %d", v.Items[0].Diff, c.activeVersion())
	}
	// The proposer reads its own sets; another agent of the same person doesn't see them; an admin sees them.
	if r := c.send(agent, http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil); r.code != http.StatusOK {
		t.Fatalf("own set: %d %s", r.code, r.body)
	}
	if r := c.send(c.agentP(c.other), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil); r.code != http.StatusNotFound {
		t.Fatalf("another agent's set: %d %s", r.code, r.body)
	}
	var list gen.ChangeSetList
	c.send(c.agentP(c.other), http.MethodGet, "/v1/admin/change-sets", nil).json(&list)
	if len(list.ChangeSets) != 0 {
		t.Fatalf("another agent lists: %+v", list)
	}
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets?status=proposed", nil).json(&list)
	if len(list.ChangeSets) != 1 {
		t.Fatalf("admin lists: %+v", list)
	}
}

// An agent can propose the permission settings before the first connection: the set is based on there being no policy,
// and its item applies only while that holds.
func TestChangeSetFirstPermissions(t *testing.T) {
	c := newCSWorld(t)
	agent := c.agentP(c.agent)
	propose := func() gen.ChangeSet {
		t.Helper()
		r := c.send(agent, http.MethodPost, "/v1/admin/change-sets", map[string]any{"title": "t", "base": core.NoPolicyETag,
			"items": []any{item("PUT", "/v1/admin/permissions", map[string]any{"shortcut": "full-access"})}})
		if r.code != http.StatusCreated {
			t.Fatalf("propose: %d %s", r.code, r.body)
		}
		var v gen.ChangeSet
		r.json(&v)
		return v
	}
	stale := propose()
	v := propose()
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK || c.perms.ifMatch != core.NoPolicyETag || !c.perms.stepUp {
		t.Fatalf("confirm: %d %s (If-Match %q)", r.code, r.body, c.perms.ifMatch)
	}
	c.activate("rules: []")
	wantProblem(t, c.confirm(c.web(), stale.Id, stale.Digest, true), http.StatusConflict, problem.ChangeSetStale)
	wantProblem(t, c.send(agent, http.MethodPost, "/v1/admin/change-sets", map[string]any{"title": "t", "base": core.NoPolicyETag,
		"items": []any{item("PUT", "/v1/admin/permissions", map[string]any{"shortcut": "full-access"})}}), http.StatusConflict, problem.ChangeSetStale)
}

func TestChangeSetDecide(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent := c.agentP(c.agent)
	v := c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))

	// Nobody but the person, from their own session, decides: not the agent, not an agent holding admin scopes, not
	// an app.
	forged := c.agentP(c.agent, core.ScopeAdminPolicy, core.ScopeAdminPropose)
	app := core.Principal{Workspace: c.wsp, ID: core.PrincipalID(ids.New(ids.PrefixApp)), Kind: ids.KindApp, Scopes: ownerScopes,
		Chain: core.Chain{IDs: []core.PrincipalID{c.owner, core.PrincipalID(ids.New(ids.PrefixApp))}}}
	connected := core.Principal{Workspace: c.wsp, ID: c.owner, Kind: ids.KindUser, App: "app_x", Scopes: ownerScopes,
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: []core.PrincipalID{c.owner}}}
	for _, p := range []core.Principal{agent, forged, app, connected} {
		wantProblem(t, c.confirm(p, v.Id, v.Digest, true), http.StatusForbidden, problem.InsufficientScope)
		for _, rq := range []struct{ path, body string }{{"/deny", ""}, {"/narrow", `{"keep":[0]}`}, {"/undo", `{}`}} {
			var body any
			if rq.body != "" {
				body = rq.body
			}
			if r := c.send(p, http.MethodPost, "/v1/admin/change-sets/"+v.Id+rq.path, body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden {
				t.Fatalf("%s by %s: %d %s", rq.path, p.ID, r.code, r.body)
			}
		}
	}
	if c.activeVersion() != 1 {
		t.Fatal("applied by someone else")
	}

	web := c.web()
	// The digest must be the set's; checked before the touch is asked for.
	wantProblem(t, c.confirm(web, v.Id, "sha256:other", false), http.StatusConflict, problem.Conflict)
	// Without a touch: step_up_required.
	wantProblem(t, c.confirm(web, v.Id, v.Digest, false), http.StatusUnauthorized, problem.StepUpRequired)
	// With it, from the CLI too: every item applies as the owner, the policy item stored and activated, the loosening
	// permissions item taken with the set's touch.
	c.pstore.Widening = func(_, _ string) bool { return true }
	r := c.confirm(c.cli(), v.Id, v.Digest, true)
	var out gen.ChangeSetApplied
	if r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	r.json(&out)
	if out.ChangeSet.Status != gen.ChangeSetStatusApplied || c.activeVersion() != 2 || !c.perms.stepUp ||
		string(c.perms.settings) != `{"write":"allow"}` {
		t.Fatalf("applied: %+v active %d perms %+v", out.ChangeSet, c.activeVersion(), c.perms)
	}
	for _, it := range out.ChangeSet.Items {
		if it.Status != "applied" {
			t.Fatalf("item %+v", it)
		}
	}
	// The touch was verified for this set's confirm request: its id and digest.
	want, err := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(c.wsp), Method: http.MethodPost, Route: "/v1/admin/change-sets/{id}/confirm",
		Params: map[string]string{"id": v.Id}, Body: json.RawMessage(fmt.Sprintf(`{"digest":%q}`, v.Digest))})
	if err != nil || c.bound != want {
		t.Fatal("the confirm touch was verified for another request")
	}
	// Every write the items made ran under the set and the agent (what each audit entry names).
	if len(c.vias.vias) != 2 {
		t.Fatalf("policy writes: %+v", c.vias.vias)
	}
	for _, via := range c.vias.vias {
		if via.ChangeSet != v.Id || via.Agent != c.agent || via.SetupMode != "" {
			t.Fatalf("via %+v", via)
		}
	}
	// Applied once: a second confirm conflicts.
	wantProblem(t, c.confirm(web, v.Id, v.Digest, true), http.StatusConflict, problem.Conflict)

	// Undo needs a touch and rolls the policy back to the version before the set.
	if r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}); r.code != http.StatusUnauthorized {
		t.Fatalf("undo without touch: %d %s", r.code, r.body)
	}
	c.vias.vias = nil
	r = c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	var un gen.ChangeSet
	if r.code != http.StatusOK {
		t.Fatalf("undo: %d %s", r.code, r.body)
	}
	r.json(&un)
	if c.activeVersion() != 1 || un.Status != gen.ChangeSetStatusUndone {
		t.Fatalf("undone: active %d %+v", c.activeVersion(), un)
	}
	// The undo is the person's: its writes name the set they undo, and no agent.
	if len(c.vias.vias) == 0 {
		t.Fatal("the undo wrote no policy")
	}
	for _, via := range c.vias.vias {
		if via.ChangeSet != v.Id || via.Agent != "" || via.SetupMode != "" {
			t.Fatalf("undo via %+v", via)
		}
	}
}

func TestChangeSetStaleDenyNarrow(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent, web := c.agentP(c.agent), c.web()

	// The policy changed after the proposal: stale, refused before the touch.
	v := c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "a: 1"}))
	c.activate("rules: [] # by hand")
	wantProblem(t, c.confirm(web, v.Id, v.Digest, true), http.StatusConflict, problem.ChangeSetStale)
	if c.activeVersion() != 2 {
		t.Fatal("a stale set applied")
	}

	// Deny.
	v = c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "b: 1"}))
	if r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/deny", nil); r.code != http.StatusOK {
		t.Fatalf("deny: %d %s", r.code, r.body)
	}
	wantProblem(t, c.confirm(web, v.Id, v.Digest, true), http.StatusConflict, problem.Conflict)

	// Narrow keeps some items as a new set with a new digest; the old one is gone.
	v = c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "c: 1"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/narrow", map[string]any{"keep": []int{1}})
	var nv gen.ChangeSet
	if r.code != http.StatusCreated {
		t.Fatalf("narrow: %d %s", r.code, r.body)
	}
	r.json(&nv)
	if len(nv.Items) != 1 || nv.Digest == v.Digest || nv.Id == v.Id {
		t.Fatalf("narrowed %+v", nv)
	}
	wantProblem(t, c.confirm(web, v.Id, v.Digest, true), http.StatusConflict, problem.Conflict)
	// The old digest doesn't confirm the narrowed set.
	wantProblem(t, c.confirm(web, nv.Id, v.Digest, true), http.StatusConflict, problem.Conflict)
	if r := c.confirm(web, nv.Id, nv.Digest, true); r.code != http.StatusOK || c.activeVersion() != 2 || string(c.perms.settings) != `{"write":"allow"}` {
		t.Fatalf("confirm narrowed: %d %s", r.code, r.body)
	}
}

func TestSetupModeRoutes(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent, web := c.agentP(c.agent), c.web()
	open := map[string]any{"agent": string(c.agent), "minutes": 15}

	// Only the person, in their web session, with a touch, opens it.
	for _, p := range []core.Principal{agent, c.agentP(c.agent, core.ScopeAdminPolicy), c.cli()} {
		if r := c.send(p, http.MethodPost, "/v1/admin/setup-mode", open, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden {
			t.Fatalf("open by %s: %d %s", p.ID, r.code, r.body)
		}
	}
	wantProblem(t, c.send(web, http.MethodPost, "/v1/admin/setup-mode", open), http.StatusUnauthorized, problem.StepUpRequired)
	if r := c.send(web, http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 600},
		"Kelso-Step-Up", stepUpHeader()); r.code != http.StatusBadRequest {
		t.Fatalf("600 minutes: %d %s", r.code, r.body)
	}
	r := c.send(web, http.MethodPost, "/v1/admin/setup-mode", open, "Kelso-Step-Up", stepUpHeader())
	var m gen.SetupMode
	if r.code != http.StatusCreated {
		t.Fatalf("open: %d %s", r.code, r.body)
	}
	r.json(&m)

	// The agent sees its mode; another agent doesn't.
	var st gen.SetupModeState
	c.send(agent, http.MethodGet, "/v1/admin/setup-mode", nil).json(&st)
	if st.Mode == nil || st.Mode.Id != m.Id || st.CoversYou == nil || !*st.CoversYou {
		t.Fatalf("agent's view: %+v", st)
	}
	st = gen.SetupModeState{}
	c.send(c.agentP(c.other), http.MethodGet, "/v1/admin/setup-mode", nil).json(&st)
	if st.Mode != nil || (st.CoversYou != nil && *st.CoversYou) {
		t.Fatalf("other agent's view: %+v", st)
	}
	// The person sees the mode, which doesn't cover their own requests: those take their own step-up.
	st = gen.SetupModeState{}
	c.send(web, http.MethodGet, "/v1/admin/setup-mode", nil).json(&st)
	if st.Mode == nil || st.CoversYou == nil || *st.CoversYou {
		t.Fatalf("person's view: %+v", st)
	}

	// In the mode the agent makes allowlisted changes directly, as the owner, the loosening ones with the opening touch.
	c.pstore.Widening = func(_, _ string) bool { return true }
	r = c.send(agent, http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nsetup: true"})
	if r.code != http.StatusCreated {
		t.Fatalf("store in mode: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies/2/activate", nil, "If-Match", c.etag()); r.code != http.StatusOK {
		t.Fatalf("activate in mode: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPut, "/v1/admin/permissions", map[string]any{"write": "allow"}, "If-Match", `"v3"`); r.code != http.StatusOK || !c.perms.stepUp {
		t.Fatalf("permissions in mode: %d %s", r.code, r.body)
	}
	if c.activeVersion() != 2 {
		t.Fatal("not activated")
	}
	// Its writes ran under the mode and the agent (what each audit entry names).
	for _, via := range c.vias.vias {
		if via.SetupMode != m.Id || via.Agent != c.agent {
			t.Fatalf("via %+v", via)
		}
	}
	c.vias.vias = nil

	// Never in setup: approval decisions, change sets, setup mode itself, tokens, agents' logins, apps, routes off
	// the allowlist; and another agent of the same person isn't covered.
	other := c.proposed(c.agentP(c.other), item("POST", "/v1/admin/policies", map[string]any{"source": "x: 1"}))
	never := []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/v1/approvals/apr_x/decision", map[string]any{"decision": "approve"}},
		{http.MethodPost, "/v1/admin/change-sets/" + other.Id + "/confirm", map[string]any{"digest": other.Digest}},
		{http.MethodPost, "/v1/admin/change-sets/" + other.Id + "/deny", nil},
		{http.MethodPost, "/v1/admin/setup-mode/extend", map[string]any{"minutes": 60}},
		{http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.other), "minutes": 60}},
		{http.MethodPost, "/v1/agents/" + string(c.other) + "/login", map[string]any{}},
		{http.MethodPost, "/v1/admin/apps", map[string]any{"name": "a"}},
		{http.MethodGet, "/v1/audit/entries", nil},
		{http.MethodPost, "/v1/admin/connections/confirmation", map[string]any{}},
	}
	for _, rq := range never {
		r := c.send(agent, rq.method, rq.path, rq.body, "Kelso-Step-Up", stepUpHeader())
		if r.code < 400 { // each runs as the agent itself, never elevated
			t.Fatalf("%s %s in setup mode: %d %s", rq.method, rq.path, r.code, r.body)
		}
	}
	if r := c.send(c.agentP(c.other), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "y: 1"}); r.code != http.StatusForbidden {
		t.Fatalf("another agent in the mode: %d %s", r.code, r.body)
	}
	// Another agent can't end it; the mode's agent can.
	if r := c.send(c.agentP(c.other), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusNotFound {
		t.Fatalf("another agent ends: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
		t.Fatalf("agent ends: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies", map[string]any{"source": "z: 1"}); r.code != http.StatusForbidden {
		t.Fatalf("after the mode: %d %s", r.code, r.body)
	}

	// Undo all: the mode's set rolls the policy back to the version before the mode.
	var set gen.ChangeSet
	c.send(web, http.MethodGet, "/v1/admin/change-sets/"+m.ChangeSet, nil).json(&set)
	if set.Status != gen.ChangeSetStatusEnded || len(set.Items) != 3 {
		t.Fatalf("mode's set: %+v", set)
	}
	r = c.send(web, http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK || c.activeVersion() != 1 {
		t.Fatalf("undo all: %d %s (active %d)", r.code, r.body, c.activeVersion())
	}
}

// In setup mode the agent runs what `kelso policy apply` runs, as `policy push` and `policy activate` do: the reads it
// checks the draft with run as the opener under the mode, and only the changes are logged in the mode's set. The
// replay of recent decisions against a draft is never one of them: it answers from the workspace log, which no agent
// reads, so the mode's agent is refused it as without the mode.
func TestSetupModeRunsTheReadsItsChangesNeed(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent, bare := c.agentP(c.agent), c.agentP(c.agent, core.ScopeOpsRead)
	draft := map[string]any{"source": "rules: []\napplied: true"}
	if r := c.send(agent, http.MethodPost, "/v1/policy/test", draft); r.code != http.StatusForbidden {
		t.Fatalf("replay before the mode: %d %s", r.code, r.body)
	}
	if r := c.send(bare, http.MethodGet, "/v1/admin/policies/active", nil); r.code != http.StatusForbidden {
		t.Fatalf("read before the mode: %d %s", r.code, r.body)
	}
	m := c.openMode()

	// policy apply in the mode: check the draft, store it, activate it; the replay stays refused.
	for _, p := range []core.Principal{agent, bare} {
		wantProblem(t, c.send(p, http.MethodPost, "/v1/policy/test", draft), http.StatusForbidden, problem.InsufficientScope)
	}
	if len(c.vias.vias) != 0 {
		t.Fatalf("the replay ran: %+v", c.vias.vias)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies/check", draft); r.code != http.StatusOK {
		t.Fatalf("check in the mode: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies", draft); r.code != http.StatusCreated {
		t.Fatalf("store in the mode: %d %s", r.code, r.body)
	}
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies/2/activate", nil, "If-Match", c.etag()); r.code != http.StatusOK {
		t.Fatalf("activate in the mode: %d %s", r.code, r.body)
	}
	// An agent of the mode without admin:propose reads what the changes are built on, as the opener: every read
	// setup mode covers is let through to its handler (what the handler then answers, here without the workspace
	// settings and broker services wired, is its own), and none is for another agent.
	for _, rq := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/v1/admin/policies/active", nil}, {http.MethodGet, "/v1/admin/policies/2", nil},
		{http.MethodGet, "/v1/admin/policies", nil}, {http.MethodPost, "/v1/admin/policies/check", draft},
		{http.MethodPost, "/v1/admin/policies/coverage", map[string]any{"source": "rules: []"}},
		{http.MethodPost, "/v1/admin/policies/draft-rule", map[string]any{"source": "rules: []", "connection": "github-org",
			"kind": "allow_op", "op": "github.search.code"}},
		{http.MethodGet, "/v1/admin/permissions", nil},
		{http.MethodPost, "/v1/admin/permissions/preview", map[string]any{"write": "allow"}},
		{http.MethodGet, "/v1/admin/workspace-settings", nil}, {http.MethodGet, "/v1/admin/broker-groups", nil},
	} {
		if r := c.send(bare, rq.method, rq.path, rq.body); r.code == http.StatusForbidden || r.code == http.StatusUnauthorized {
			t.Fatalf("%s %s in the mode: %d %s", rq.method, rq.path, r.code, r.body)
		}
		if r := c.send(c.agentP(c.other, core.ScopeOpsRead), rq.method, rq.path, rq.body); r.code != http.StatusForbidden {
			t.Fatalf("%s %s by another agent: %d %s", rq.method, rq.path, r.code, r.body)
		}
	}
	// Reads change nothing and aren't logged: the mode's set holds the two changes.
	var set gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+m.ChangeSet, nil).json(&set)
	if len(set.Items) != 2 || set.Items[0].Route != "POST /v1/admin/policies" || set.Items[1].Route != "POST /v1/admin/policies/{version}/activate" {
		t.Fatalf("mode's set: %+v", set.Items)
	}
	// After the mode ends, the reads are refused again.
	if r := c.send(agent, http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
		t.Fatalf("end: %d %s", r.code, r.body)
	}
	if r := c.send(bare, http.MethodGet, "/v1/admin/policies/active", nil); r.code != http.StatusForbidden {
		t.Fatalf("read after the mode: %d %s", r.code, r.body)
	}
}

func TestSetupModeExtendAndEnd(t *testing.T) {
	c := newCSWorld(t)
	agent, web := c.agentP(c.agent), c.web()
	if r := c.send(web, http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 15},
		"Kelso-Step-Up", stepUpHeader()); r.code != http.StatusCreated {
		t.Fatalf("open: %d %s", r.code, r.body)
	}
	// Extended by the person in the browser with a touch; never by the agent or the CLI.
	for _, p := range []core.Principal{agent, c.cli()} {
		if r := c.send(p, http.MethodPost, "/v1/admin/setup-mode/extend", map[string]any{"minutes": 60}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden {
			t.Fatalf("extend by %s: %d %s", p.ID, r.code, r.body)
		}
	}
	r := c.send(web, http.MethodPost, "/v1/admin/setup-mode/extend", map[string]any{"minutes": 60}, "Kelso-Step-Up", stepUpHeader())
	var m gen.SetupMode
	if r.code != http.StatusOK {
		t.Fatalf("extend: %d %s", r.code, r.body)
	}
	r.json(&m)
	if !m.ExpiresAt.Equal(c.clock.Now().Add(time.Hour)) {
		t.Fatalf("expires %v", m.ExpiresAt)
	}
	// Expiry ends it: the agent's next admin call is refused.
	c.clock.Advance(61 * time.Minute)
	if r := c.send(agent, http.MethodPost, "/v1/admin/policies", map[string]any{"source": "z: 1"}); r.code != http.StatusForbidden {
		t.Fatalf("after expiry: %d %s", r.code, r.body)
	}
	var st gen.SetupModeState
	c.send(web, http.MethodGet, "/v1/admin/setup-mode", nil).json(&st)
	if st.Mode != nil {
		t.Fatalf("still open: %+v", st.Mode)
	}
}

// etag is the active policy version's ETag.
func (c *csWorld) etag() string {
	v, err := c.pstore.Active(context.Background(), c.wsp)
	if err != nil {
		return ""
	}
	return v.ETag
}

// Undoing one policy item rolls the whole policy back to the version before the set, so every policy item of the set
// is undone with it and shown so: none stays "applied" over a policy that no longer holds it.
func TestChangeSetUndoOnePolicyItemUndoesAll(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	web := c.web()
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	if r := c.confirm(web, v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{"items": []int{1}}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK {
		t.Fatalf("undo: %d %s", r.code, r.body)
	}
	var un gen.ChangeSet
	r.json(&un)
	if c.activeVersion() != 1 {
		t.Fatalf("active %d", c.activeVersion())
	}
	for _, it := range un.Items {
		if it.Status != "undone" {
			t.Fatalf("item %d is %s after the policy rolled back: %+v", it.Index, it.Status, un)
		}
	}
	if un.Status != gen.ChangeSetStatusUndone {
		t.Fatalf("set %s", un.Status)
	}
}

// A policy changed beside a set after the confirm's check (another admin, at the same moment) is never overwritten:
// the set's policy write is made over its base, so the item fails and the other change stays active.
func TestChangeSetConcurrentPolicyChangeNotOverwritten(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
	beside := 0
	c.vias.onCreate = func() {
		c.vias.onCreate = nil
		beside = c.activate("rules: [] # another admin").Version
	}
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	if r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	var out gen.ChangeSetApplied
	r.json(&out)
	if c.activeVersion() != beside || out.ChangeSet.Status != gen.ChangeSetStatusFailed || out.ChangeSet.Items[0].Status != "failed" {
		t.Fatalf("active %d (the change beside the set is %d), set %s item %s", c.activeVersion(), beside,
			out.ChangeSet.Status, out.ChangeSet.Items[0].Status)
	}
}

// The gateway's summary never says a set doesn't widen when an item loosens beyond the policy: a shared connection
// allowed to hold a person's token, or a broker group that lets brokers join with less assurance. (A new group takes
// no assurance: its route doesn't name the field, so an item giving one is refused, as any unknown key is.)
func TestChangeSetSettingsThatLoosenAreMarked(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent := c.agentP(c.agent)
	for _, it := range []map[string]any{
		item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": true}),
		item("POST", "/v1/admin/broker-groups/"+testGroup+"/settings", map[string]any{"required_assurance": "none"}),
	} {
		v := c.proposed(agent, it)
		if !v.Loosens || !strings.HasPrefix(v.Summary, "Widens") {
			t.Fatalf("%v: loosens %v, summary %q", it, v.Loosens, v.Summary)
		}
	}
	for _, it := range []map[string]any{
		item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}),
		item("POST", "/v1/admin/broker-groups/"+testGroup+"/settings", map[string]any{"required_assurance": "platform-attested"}),
	} {
		if v := c.proposed(agent, it); v.Loosens {
			t.Fatalf("%v: loosens, summary %q", it, v.Summary)
		}
	}
}

// A permissions item is a PUT of the whole settings document, but the person confirms what it changes: the item's
// diff lists only the fields that differ from the active settings, before and after, by the service and the human
// names of the category or action and the permission (30 A proposed change set: "GitHub, Delete issues: Ask me →
// Allowed"), and its summary (which the passkey dialog shows for each item) names the same; a change to another
// service reads differently. A field with no human name keeps its path.
func TestChangeSetPermissionsItemShowsOnlyTheChange(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	c.perms.base = json.RawMessage(`{"read":"allow","write":"allow","outward":"ask","high_risk":"ask","high_risk_touch":"each",` +
		`"services":{"slack":{"write":"allow"},"telegram":{"write":"allow"}}}`)
	c.perms.services = []core.PermissionServicePreview{{Connection: "github", ConnectionID: "github", Categories: []core.PermissionCategory{
		{Category: "high_risk", Name: "Risky actions", Actions: []core.PermissionAction{{Label: "Delete issues", Ops: []string{"github.issue.delete"}}}},
	}}}
	doc := func(svc string) map[string]any {
		services := map[string]any{"slack": map[string]any{"write": "allow"}, "telegram": map[string]any{"write": "allow"}}
		services[svc] = map[string]any{"write": "ask"}
		return map[string]any{"read": "allow", "write": "allow", "outward": "ask", "high_risk": "ask", "high_risk_touch": "each",
			"services": services}
	}
	shown := func(v gen.ChangeSet) (string, []string) {
		it := v.Items[0]
		var fields []string
		if it.Diff.Fields != nil {
			for _, f := range *it.Diff.Fields {
				fields = append(fields, f.Name+"="+f.Value)
			}
		}
		return it.Diff.Summary, fields
	}
	sum, fields := shown(c.proposed(c.agentP(c.agent), item("PUT", "/v1/admin/permissions", doc("telegram"))))
	if len(fields) != 1 || fields[0] != "telegram · Write=Allowed → Ask me" ||
		!strings.Contains(sum, "telegram · Write: Allowed → Ask me") || strings.Contains(sum, "Read") || strings.Contains(sum, "slack") {
		t.Fatalf("telegram: summary %q, fields %q", sum, fields)
	}
	other, fields := shown(c.proposed(c.agentP(c.agent), item("PUT", "/v1/admin/permissions", doc("slack"))))
	if other == sum || len(fields) != 1 || fields[0] != "slack · Write=Allowed → Ask me" {
		t.Fatalf("slack: summary %q, fields %q", other, fields)
	}
	// An action by its label, one without a label by its op, a workspace category, and a field with no human name.
	d := doc("telegram")
	d["services"].(map[string]any)["telegram"] = map[string]any{"write": "allow"}
	hash := "sha256:" + strings.Repeat("ab", 32)
	d["services"].(map[string]any)["github"] = map[string]any{"unknown": "reads", "tools": map[string]any{"draft": hash}, "ops": map[string]any{
		"github.issue.delete": map[string]any{"permission": "allow"}, "github.repo.archive": map[string]any{"permission": "deny"}}}
	d["outward"] = "deny"
	sum, fields = shown(c.proposed(c.agentP(c.agent), item("PUT", "/v1/admin/permissions", d)))
	want := []string{
		"Outward=Ask me → Forbidden",
		"github · Delete issues=(not set) → Allowed",
		"github · github.repo.archive=(not set) → Forbidden",
		"services.github.tools.draft=(not set) → " + hash,
		"github · Requests kelso doesn't recognise=(not set) → Only reads",
	}
	if !slices.Equal(fields, want) || !strings.Contains(sum, "github · Delete issues: (not set) → Allowed") {
		t.Fatalf("labels: summary %q, fields %q", sum, fields)
	}
}

// Each item of a set that sets the policy (a version, an activation or the permission settings) replaces a whole
// document, and its diff is worked out against the active policy. One that follows another such item would be
// applied over that one's result and could undo its change, a widening included, without showing it: such a set is
// refused when proposed. A permissions item after a policy version is checked when applied instead.
func TestChangeSetRefusesAWholeDocumentItemAfterAnother(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	agent := c.agentP(c.agent)
	perms := func(w string) map[string]any { return item("PUT", "/v1/admin/permissions", map[string]any{"write": w}) }
	pol := func(src string) map[string]any {
		return item("POST", "/v1/admin/policies", map[string]any{"source": src})
	}
	act := item("POST", "/v1/admin/policies/1/activate", nil)
	for name, items := range map[string][]map[string]any{
		"permissions twice":         {perms("deny"), perms("allow")},
		"permissions, then policy":  {perms("deny"), pol("rules: []\nmore: true")},
		"policy twice":              {pol("rules: []\na: 1"), pol("rules: []\nb: 1")},
		"policy, then activation":   {pol("rules: []\na: 1"), act},
		"permissions, between them": {perms("deny"), item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}), perms("allow")},
	} {
		wantProblem(t, c.propose(agent, items...), http.StatusForbidden, problem.ChangeSetNotAllowed)
		_ = name
	}
	// A policy version, then the permission settings over it, stays possible.
	c.proposed(agent, pol("rules: []\nmore: true"), perms("allow"))
}

// A connection's creation, adoption or rename writes the policy itself (the connection's entry, its default locks, its
// shortcut; a rename moves its entries to the new label). A version, an activation or the permission settings after
// it is shown against the policy before it and would replace what it wrote: applied, such an item always fails, so
// the person would confirm a set that can't apply. It is refused when proposed; the other order is let through.
func TestChangeSetRefusesAPolicyItemAfterAConnectionWritesThePolicy(t *testing.T) {
	c, adm := newRenameWorld(t)
	agent := c.agentP(c.agent)
	rename := item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"})
	create := item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": testGroup})
	adopt := item("POST", "/v1/admin/connections/"+adm.id+"/adopt", map[string]any{"label": "gh"})
	pol := item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"})
	act := item("POST", "/v1/admin/policies/1/activate", nil)
	perms := item("PUT", "/v1/admin/permissions", map[string]any{"write": "deny"})
	for name, items := range map[string][]map[string]any{
		"create, then policy":            {create, pol},
		"create, then activation":        {create, act},
		"create, then permissions":       {create, perms},
		"adopt, then policy":             {adopt, pol},
		"create, between them":           {pol, create, perms},
		"create, before a workspace one": {create, item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}), pol},
	} {
		r := c.propose(agent, items...)
		if r.code != http.StatusForbidden || !strings.Contains(string(r.body), "change_set_not_allowed") || !strings.Contains(string(r.body), "before") {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
	}
	c.proposed(agent, pol, rename)
	c.proposed(agent, rename, pol)
	c.proposed(agent, perms, create)
}

// settingsPolicy is a ChangeSetPolicy whose versions' permission settings are given by their source: a version whose
// source names "write: deny" has the write category denied; any other has the settings the fake permissions show.
type settingsPolicy struct{ c *csWorld }

func (settingsPolicy) DraftWidening(context.Context, core.WorkspaceID, string) ([]string, error) {
	return nil, nil
}
func (settingsPolicy) ActivationWidening(context.Context, core.WorkspaceID, int) ([]string, error) {
	return nil, nil
}

func (settingsPolicy) DefaultSource() (string, error) { return "rules: []", nil }

func (f settingsPolicy) DraftSettings(_ context.Context, _ core.WorkspaceID, source string) (json.RawMessage, error) {
	if strings.Contains(source, "write: deny") {
		return json.RawMessage(`{"read":"allow","write":"deny","outward":"ask","high_risk":"ask","high_risk_touch":"each"}`), nil
	}
	return f.c.perms.view().Settings, nil
}

func (f settingsPolicy) VersionSettings(ctx context.Context, wsp core.WorkspaceID, version int) (json.RawMessage, error) {
	v, err := f.c.pstore.Get(ctx, wsp, version)
	if err != nil {
		return nil, err
	}
	return f.DraftSettings(ctx, wsp, v.Source)
}

// A permissions item after a version or an activation is shown against the active settings and replaces them as a
// whole. When the version holds other settings, applying it would always fail (or, unchecked, undo the version's
// settings unseen): such a set is refused when proposed, and kept when the version leaves the settings as they are.
func TestChangeSetRefusesTheSettingsOverAVersionThatChangesThem(t *testing.T) {
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) { cfg.ChangeSetPolicy = settingsPolicy{c} })
	c.activate("rules: []")
	if _, err := c.pstore.Create(context.Background(), c.wsp, c.owner, "rules: []\nwrite: deny"); err != nil {
		t.Fatal(err)
	}
	agent := c.agentP(c.agent)
	perms := item("PUT", "/v1/admin/permissions", map[string]any{"read": "allow", "write": "allow", "outward": "deny", "high_risk": "ask", "high_risk_touch": "each"})
	for name, first := range map[string]map[string]any{
		"a version":     item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nwrite: deny\nmore: true"}),
		"an activation": item("POST", "/v1/admin/policies/2/activate", nil),
	} {
		r := c.propose(agent, first, perms)
		if r.code != http.StatusForbidden || !strings.Contains(string(r.body), "change_set_not_allowed") || !strings.Contains(string(r.body), "permission settings") {
			t.Fatalf("%s, then the settings: %d %s", name, r.code, r.body)
		}
	}
	c.proposed(agent, item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}), perms)
}

// An activation replaces the whole policy with a stored version, so its item shows what that version changes against
// the active one, as a policy item does: the lines of the documents' canonical form, one field per line, a count of
// them in its summary, and the permission settings it changes in the words the settings page uses. All of it is in
// the diff the touch is bound to.
func TestChangeSetActivationShowsWhatTheVersionChanges(t *testing.T) {
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) { cfg.ChangeSetPolicy = settingsPolicy{c} })
	c.activate("rules: []")
	ctx := context.Background()
	if _, err := c.pstore.Create(ctx, c.wsp, c.owner, "rules: []\nwrite: deny\nmore: true"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.pstore.Create(ctx, c.wsp, c.owner, "rules: [] # kept\n"); err != nil {
		t.Fatal(err)
	}
	agent := c.agentP(c.agent)
	v := c.proposed(agent, item("POST", "/v1/admin/policies/2/activate", nil))
	d := v.Items[0].Diff
	var got []string
	if d.Lines != nil {
		for _, l := range *d.Lines {
			got = append(got, string(l.Op)+l.Text)
		}
	}
	if !slices.Equal(got, []string{" {", `+  "more": true`, `   "rules": []`, `+  "write": "deny"`, " }"}) {
		t.Fatalf("lines: %q", got)
	}
	if d.Fields == nil || len(*d.Fields) != 1 || (*d.Fields)[0].Name != "Write" || !strings.Contains((*d.Fields)[0].Value, "→ Forbidden") {
		t.Fatalf("fields: %+v", d.Fields)
	}
	if !strings.HasPrefix(d.Summary, "Activate policy version 2 (replaces version 1): 2 lines added; Permission settings: Write: ") {
		t.Fatalf("summary: %q", d.Summary)
	}
	// A version that leaves the settings as they are lists none; one that differs only in its layout and comments
	// changes no line.
	v = c.proposed(agent, item("POST", "/v1/admin/policies/3/activate", nil))
	if d := v.Items[0].Diff; d.Fields != nil && len(*d.Fields) > 0 || d.Summary != "Activate policy version 3 (replaces version 1): no line changes" {
		t.Fatalf("a version with the same settings: %q %+v", d.Summary, d.Fields)
	}
	// A version that doesn't exist is refused when proposed, not when applied.
	if r := c.propose(agent, item("POST", "/v1/admin/policies/9/activate", nil)); r.code != http.StatusNotFound {
		t.Fatalf("an unknown version: %d %s", r.code, r.body)
	}
}

// Against the real policy store, the active version's document (read back from jsonb, which orders keys its own way)
// and a proposed draft's (encoded from the parsed document) are diffed in one form: a policy item or an activation
// that changes one field shows that one line removed and one added, never the whole document reordered.
func TestChangeSetPolicyDiffOverTheStoreChangesOneLine(t *testing.T) {
	var ps *policy.Store
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
		cfg.PolicyStore = ps
	})
	fx, group := team.New(t, c.db), ids.New(ids.PrefixBrokerGroup)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $2)`, string(c.wsp), group)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'github-org', 'github', 1, $3, 'active', 'local')`, string(c.wsp), ids.New(ids.PrefixConnection), group)
	ctx := context.Background()
	src := `
version: 1
connections: { github-org: { shortcut: approve-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - { id: bots, match: { principal: { kind: [app] } }, outcome: deny }
`
	v, err := ps.Create(ctx, c.wsp, c.owner, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Activate(ctx, c.wsp, v.Version, c.owner, "", true); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(src, "kind: read } }, outcome: allow", "kind: read } }, outcome: ask", 1)
	next, err := ps.Create(ctx, c.wsp, c.owner, changed)
	if err != nil {
		t.Fatal(err)
	}
	agent := c.agentP(c.agent)
	for _, it := range []map[string]any{
		item("POST", "/v1/admin/policies", map[string]any{"source": changed}),
		item("POST", fmt.Sprintf("/v1/admin/policies/%d/activate", next.Version), nil),
	} {
		d := c.proposed(agent, it).Items[0].Diff
		var plus, minus []string
		for _, l := range *d.Lines {
			switch l.Op {
			case "+":
				plus = append(plus, l.Text)
			case "-":
				minus = append(minus, l.Text)
			}
		}
		if len(minus) != 1 || len(plus) != 1 || !strings.Contains(minus[0], `"allow"`) || !strings.Contains(plus[0], `"ask"`) {
			t.Fatalf("%s: removed %q, added %q", it["path"], minus, plus)
		}
	}
}

// A policy written as one long line of JSON shows its change as the fields it changes, one per line, for an activation
// and for a policy item alike: the diff the person sees, and the touch signs, isn't one folded line.
func TestChangeSetDiffsAOneLinePolicyFieldByField(t *testing.T) {
	c := newCSWorld(t)
	rules := make([]string, 60)
	for i := range rules {
		rules[i] = fmt.Sprintf(`{"id":"rule-%02d","outcome":"allow"}`, i)
	}
	long := `{"rules":[` + strings.Join(rules, ",") + `],"write":"ask"}`
	if len(long) < 2000 {
		t.Fatalf("the policy is %d characters", len(long))
	}
	c.activate(long)
	changed := strings.Replace(long, `"rule-41","outcome":"allow"`, `"rule-41","outcome":"deny"`, 1)
	ctx := context.Background()
	if _, err := c.pstore.Create(ctx, c.wsp, c.owner, changed); err != nil {
		t.Fatal(err)
	}
	agent := c.agentP(c.agent)
	for _, it := range []map[string]any{
		item("POST", "/v1/admin/policies/2/activate", nil),
		item("POST", "/v1/admin/policies", map[string]any{"source": changed}),
	} {
		v := c.proposed(agent, it)
		d := v.Items[0].Diff
		var plus, minus []string
		for _, l := range *d.Lines {
			if len(l.Text) > 200 {
				t.Fatalf("%s: a line of %d characters", it["path"], len(l.Text))
			}
			switch l.Op {
			case "+":
				plus = append(plus, l.Text)
			case "-":
				minus = append(minus, l.Text)
			}
		}
		if !slices.Equal(minus, []string{`      "outcome": "allow"`}) || !slices.Equal(plus, []string{`      "outcome": "deny"`}) ||
			!strings.HasSuffix(d.Summary, ": 1 line added, 1 removed") {
			t.Fatalf("%s: %q %q %q", it["path"], d.Summary, minus, plus)
		}
	}
}

// An activation's lines were shown against the policy active when its diff was worked out; when that isn't the
// policy it would replace at apply (another version activated, while the set was proposed, between the read of its
// base and the read its diff was made from, then the base activated again), it fails instead of activating a change
// the person never saw.
func TestChangeSetActivationFailsWhenItsLinesAreNotWhatItWouldChange(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	ctx := context.Background()
	for _, src := range []string{"rules: []\nwrite: deny", "rules: []\nwrite: deny\nmore: true"} {
		if _, err := c.pstore.Create(ctx, c.wsp, c.owner, src); err != nil {
			t.Fatal(err)
		}
	}
	reads := 0
	c.vias.onActive = func() {
		if reads++; reads == 2 {
			if _, err := c.pstore.Activate(ctx, c.wsp, 2, c.owner, "", true); err != nil {
				t.Fatal(err)
			}
		}
	}
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies/3/activate", nil))
	c.vias.onActive = nil
	if _, err := c.pstore.Activate(ctx, c.wsp, 1, c.owner, "", true); err != nil {
		t.Fatal(err)
	}
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	var out gen.ChangeSetApplied
	r.json(&out)
	if r.code != http.StatusOK || out.ChangeSet.Status != gen.ChangeSetStatusFailed || out.ChangeSet.Items[0].Status != gen.ChangeSetItemStatusFailed {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if n := c.activeVersion(); n != 1 {
		t.Fatalf("version %d is active, shown against version 2", n)
	}
}

// The diff the person confirmed is what is applied: an item whose change, worked out again over what the set's earlier
// items left, isn't the one shown fails instead of applying, and the set stops there.
func TestChangeSetItemFailsWhenWhatItChangesIsNoLongerWhatWasShown(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	// The policy item also changes the permission settings (its document's permissions section): over it, the
	// permissions item would undo that change, which its diff against the active settings doesn't show.
	c.perms.baseNow = func() json.RawMessage {
		if c.activeVersion() > 1 {
			return json.RawMessage(`{"read":"allow","write":"deny","outward":"ask","high_risk":"ask","high_risk_touch":"each"}`)
		}
		return nil
	}
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"read": "allow", "write": "allow", "outward": "deny", "high_risk": "ask", "high_risk_touch": "each"}))
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	var out gen.ChangeSetApplied
	r.json(&out)
	if r.code != http.StatusOK || out.ChangeSet.Status != gen.ChangeSetStatusFailed || out.ChangeSet.Items[1].Status != gen.ChangeSetItemStatusFailed {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if c.perms.ifMatch != "" {
		t.Fatalf("the permissions were written (If-Match %s)", c.perms.ifMatch)
	}
}

// Narrowing only unticks: the kept items stay in the order the set had, whatever order keep names them in (a later
// policy or permissions item replaces what an earlier one set, so an order the person never saw is a new set).
func TestChangeSetNarrowKeepsOrder(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("POST", "/v1/admin/workspace-settings", map[string]any{"shared_person_accounts": false}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "ask"}))
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/narrow", map[string]any{"keep": []int{2, 0}})
	if r.code != http.StatusCreated {
		t.Fatalf("narrow: %d %s", r.code, r.body)
	}
	var nv gen.ChangeSet
	r.json(&nv)
	if len(nv.Items) != 2 || nv.Items[0].Path != "/v1/admin/policies" || nv.Items[1].Path != "/v1/admin/permissions" {
		t.Fatalf("narrowed items: %+v", nv.Items)
	}
}

// Working out a proposed item's diff is bounded by the diff timeout: past it the proposal is refused as transient,
// to send again, with nothing stored, so a proposer can't hold the gateway on one diff.
func TestChangeSetProposeDiffTimeout(t *testing.T) {
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		cfg.ChangeSets = changeset.New(changeset.Config{Tx: c.st.WithWorkspace, Audit: &fakes.AuditLog{}, Clock: c.clock, Sessions: c.sessions, Passkeys: c.passkeys,
			DiffTimeout: time.Nanosecond})
	})
	c.activate("rules: []")
	r := c.propose(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
	wantProblem(t, r, http.StatusServiceUnavailable, problem.Transient)
	if !strings.Contains(string(r.body), "item 1 (POST /v1/admin/policies): working out its diff took longer than 1ns") ||
		r.h.Get("Retry-After") == "" {
		t.Fatalf("refusal: %v %s", r.h, r.body)
	}
	var list gen.ChangeSetList
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets", nil).json(&list)
	if len(list.ChangeSets) != 0 {
		t.Fatalf("stored: %+v", list.ChangeSets)
	}
	// With the default the same proposal goes through.
	c2 := newCSWorld(t)
	c2.activate("rules: []")
	c2.proposed(c2.agentP(c2.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
}

// A confirmed set is applied to its end when the confirmer drops mid-apply: the items after the drop are rechecked
// and applied, and the set is finished as applied, not failed half-way or left confirmed.
func TestChangeSetApplyOutlivesTheConfirmRequest(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	ctx, cancel := context.WithCancel(context.Background())
	c.reqCtx = ctx
	c.vias.onCreate = func() { // the first item is being made: the confirmer goes away
		c.vias.onCreate = nil
		cancel()
	}
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	c.reqCtx = nil
	var set gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&set)
	if set.Status != gen.ChangeSetStatusApplied || set.Items[0].Status != gen.ChangeSetItemStatusApplied ||
		set.Items[1].Status != gen.ChangeSetItemStatusApplied || c.activeVersion() != 2 || string(c.perms.settings) != `{"write":"allow"}` {
		t.Fatalf("confirm %d %s; set %s %+v (active %d)", r.code, r.body, set.Status, set.Items, c.activeVersion())
	}
}

// In setup mode a change's diff is only its log's record: past the diff timeout the change is still made, logged with
// the plain summary in place of the diff.
func TestSetupModeDiffTimeoutLogsTheSummary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tmo   time.Duration
		lines bool
	}{{"default", 0, true}, {"past the timeout", time.Nanosecond, false}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				cfg.ChangeSets = changeset.New(changeset.Config{Tx: c.st.WithWorkspace, Audit: &fakes.AuditLog{}, Clock: c.clock, Sessions: c.sessions, Passkeys: c.passkeys,
					DiffTimeout: tc.tmo})
			})
			c.activate("rules: []")
			var m gen.SetupMode
			r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 15},
				"Kelso-Step-Up", stepUpHeader())
			if r.code != http.StatusCreated {
				t.Fatalf("open: %d %s", r.code, r.body)
			}
			r.json(&m)
			if r := c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "rules: []\nsetup: true"}); r.code != http.StatusCreated {
				t.Fatalf("store in mode: %d %s", r.code, r.body)
			}
			var set gen.ChangeSet
			c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+m.ChangeSet, nil).json(&set)
			if len(set.Items) != 1 || set.Items[0].Diff.Summary == "" ||
				(set.Items[0].Diff.Lines != nil && len(*set.Items[0].Diff.Lines) > 0) != tc.lines {
				t.Fatalf("logged: %+v", set.Items)
			}
		})
	}
}

// The sweep reports a set interrupted while its apply still runs (an item outlived the apply timeout): the apply
// then writes nothing over the report, and the set has one change_set.applied entry, the sweep's.
func TestChangeSetApplyAfterTheSweepKeepsItsReport(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	c.perms.settings = nil     // what the proposal's preview left
	c.vias.onCreate = func() { // the first item runs past the apply timeout, and a read meanwhile sweeps
		c.vias.onCreate = nil
		c.clock.Advance(c.svc.ApplyTimeout() + time.Second)
		if _, _, err := c.svc.List(context.Background(), c.wsp, "", "", 0, ""); err != nil {
			t.Error(err)
		}
	}
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	var set gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&set)
	if set.Status != gen.ChangeSetStatusFailed || set.Items[0].Status != gen.ChangeSetItemStatusFailed ||
		set.Items[0].Problem == nil || string(*set.Items[0].Problem) != string(problem.Internal) ||
		set.Items[1].Status != gen.ChangeSetItemStatusSkipped || c.perms.settings != nil {
		t.Fatalf("confirm %d %s; set %s %+v; settings %s", r.code, r.body, set.Status, set.Items, c.perms.settings)
	}
	var applied []map[string]any
	for _, e := range c.audit.Entries() {
		if e.Event == "change_set.applied" {
			applied = append(applied, e.Fields)
		}
	}
	if len(applied) != 1 || applied[0]["interrupted"] != true {
		t.Fatalf("change_set.applied entries: %v", applied)
	}
}

// heldApproval is the approval a held activation answers in these tests.
func heldApprovalFor(c *csWorld) *core.Approval {
	return &core.Approval{ID: "apr_held", Workspace: c.wsp, Op: core.OpPolicyActivate, Status: core.ApprovalPending,
		Summary: "Activate policy version 2"}
}

// A policy item whose activation is held for a second owner or admin (202, the two-person rule) is not recorded as
// applied: it fails naming the approval, and the set stops there.
func TestChangeSetHeldActivationIsNotApplied(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}),
		item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	c.vias.held = heldApprovalFor(c)
	r := c.confirm(c.web(), v.Id, v.Digest, true)
	if r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	var out gen.ChangeSetApplied
	r.json(&out)
	it := out.ChangeSet.Items
	if c.activeVersion() != 1 || out.ChangeSet.Status != gen.ChangeSetStatusFailed || it[0].Status != "failed" ||
		it[0].Problem == nil || string(*it[0].Problem) != string(problem.Conflict) || it[0].ProblemDetail == nil ||
		!strings.Contains(*it[0].ProblemDetail, "held for approval apr_held") || it[1].Status != "skipped" {
		t.Fatalf("active %d, set %s, items %+v", c.activeVersion(), out.ChangeSet.Status, it)
	}
}

// Undoing a set whose policy rollback is held answers conflict naming the approval; the policy items stay applied.
func TestChangeSetHeldRollbackIsNotUndone(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	web := c.web()
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
	if r := c.confirm(web, v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	c.vias.held = heldApprovalFor(c)
	r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	wantProblem(t, r, http.StatusConflict, problem.Conflict)
	if !strings.Contains(string(r.body), "apr_held") {
		t.Fatalf("undo: %s", r.body)
	}
	g := c.send(web, http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil)
	var got gen.ChangeSet
	g.json(&got)
	if c.activeVersion() != 2 || got.Items[0].Status != "applied" {
		t.Fatalf("active %d, item %s", c.activeVersion(), got.Items[0].Status)
	}
}

// The owner's one touch over a change set, and the one that opened the setup mode, covers their own personal connections
// for what the set, or the mode's log, listed (core.WithOwnerTouch, which policy.Store's activation checks read): each
// request runs with those lines and not with a step-up of its own; the owner's own request carries that instead.
func TestOneTouchCoversWhatTheSetListed(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	c.pstore.Widening = func(_, _ string) bool { return true }
	c.perms.personal = []string{"personal connection mine: permissions: other_changes"}
	if _, err := c.pstore.Create(context.Background(), c.wsp, c.owner, "rules: []\nmore: true"); err != nil {
		t.Fatal(err)
	}
	web, agent := c.web(), c.agentP(c.agent)
	covers := func(name string, ctx context.Context) {
		t.Helper()
		if ctx == nil || core.SteppedUp(ctx) || !core.OwnerTouchCovers(ctx, c.perms.personal) || core.OwnerTouchCovers(ctx, []string{"personal connection other: x"}) {
			t.Fatalf("%s: the touch doesn't cover what was listed, or more than that", name)
		}
	}

	v := c.proposed(agent, item("PUT", "/v1/admin/permissions", map[string]any{"write": "allow"}))
	reasons := *v.Items[0].Diff.Reasons
	if !slices.Contains(reasons, c.perms.personal[0]) || !slices.ContainsFunc(reasons, func(r string) bool { return strings.Contains(r, "only if its owner is the one who confirms") }) {
		t.Fatalf("the set lists %q", reasons)
	}
	if r := c.confirm(web, v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	covers("a change set's item", c.perms.ctx)

	// The undo is the person's own touch too.
	c.vias.ctx = nil
	if r := c.send(web, http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("undo: %d %s", r.code, r.body)
	}
	if c.vias.ctx != nil && !core.OwnerTouchCovers(c.vias.ctx, []string{"personal connection mine: anything"}) {
		t.Fatal("the undo doesn't cover the person's own connections")
	}

	// An agent's request in setup mode.
	if r := c.send(web, http.MethodPost, "/v1/admin/setup-mode", map[string]any{"agent": string(c.agent), "minutes": 15},
		"Kelso-Step-Up", stepUpHeader()); r.code != http.StatusCreated {
		t.Fatalf("open setup mode: %d %s", r.code, r.body)
	}
	c.perms.ctx = nil
	if r := c.send(agent, http.MethodPut, "/v1/admin/permissions", map[string]any{"write": "allow"}, "If-Match", `"v3"`); r.code != http.StatusOK {
		t.Fatalf("in setup mode: %d %s", r.code, r.body)
	}
	covers("a request in setup mode", c.perms.ctx)

	// The owner's own requests with their step-up.
	if r := c.send(web, http.MethodPut, "/v1/admin/permissions", map[string]any{"write": "allow"}, "If-Match", `"v3"`,
		"Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || !c.perms.steppedCtx {
		t.Fatalf("the owner's permissions change: %d %s", r.code, r.body)
	}
	if r := c.send(web, http.MethodPost, "/v1/admin/policies/2/activate", nil, "If-Match", c.etag(),
		"Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || c.activeVersion() != 2 {
		t.Fatalf("the owner's activation: %d %s", r.code, r.body)
	}
}
