package team_test

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	teamfix "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/team"
)

// env is one migrated schema with a bootstrapped workspace (its owner and the built-in roles), the workspace store
// as kelso_app, the identity store as the install's identity role, and a team service over them.
type env struct {
	t     *testing.T
	db    *testkit.DB
	st    *store.Store
	idn   *store.Identity
	fix   *teamfix.T
	wsp   core.WorkspaceID
	owner core.UserID
	audit *fakes.AuditLog
	clock *fakes.Clock
	hub   *fakeHub
	svc   *team.Service
}

func newEnv(t *testing.T, opts ...func(*team.Config)) *env {
	t.Helper()
	ctx := stepped()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Acme", Slug: "default", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, st: st, idn: idn, fix: teamfix.New(t, db), wsp: res.WorkspaceID, owner: res.OwnerID,
		audit: &fakes.AuditLog{}, clock: fakes.NewClock(time.Now().UTC().Truncate(time.Second)), hub: &fakeHub{}}
	// The bootstrapped owner gets an account and both membership sides, as init writes them.
	acc := e.fix.Account("Owner")
	e.exec(`UPDATE users SET account_id = $1 WHERE workspace_id = $2 AND id = $3`, acc, string(e.wsp), string(e.owner))
	e.fix.IndexOnly(string(e.wsp), acc, string(e.owner))
	cfg := team.Config{Store: st, Identity: idn, Audit: e.audit, Hub: e.hub, Clock: e.clock, Origin: "https://gw.test/",
		Log: slog.New(slog.NewTextHandler(tlog{t}, nil))}
	for _, o := range opts {
		o(&cfg)
	}
	if e.svc, err = team.New(cfg); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	e.fix.Exec(sql, args...)
}

func (e *env) scalar(sql string, args ...any) any {
	e.t.Helper()
	return e.fix.Scalar(sql, args...)
}

// member adds an account with an active membership (both sides) and the roles; it returns the user and account.
func (e *env) member(handle string, roles ...string) (core.UserID, core.AccountID) {
	e.t.Helper()
	acc := e.fix.Account(handle)
	return core.UserID(e.fix.Member(string(e.wsp), acc, handle, roles...)), core.AccountID(acc)
}

// as is a web-session principal of user (its roles are read from the database by the service).
func (e *env) as(user core.UserID) core.Principal {
	return core.Principal{Workspace: e.wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}}
}

func (e *env) status(user core.UserID) string {
	e.t.Helper()
	return e.scalar(`SELECT status FROM users WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(user)).(string)
}

func (e *env) events(name string) []core.AuditEntry {
	var out []core.AuditEntry
	for _, en := range e.audit.Entries() {
		if en.Event == name {
			out = append(out, en)
		}
	}
	return out
}

func code(err error) problem.Code { return kelso.CodeOf(err) }

func TestUsersListAndManaged(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	member, _ := e.member("bob", "member")

	if _, err := e.svc.Users(ctx, e.as(member)); code(err) != problem.LevelRequired {
		t.Fatalf("a member lists users: %v", err)
	}
	m, err := e.svc.CreateManaged(ctx, e.as(admin), "Build Bot", []string{"member"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Account != "" || !slices.Equal(m.Roles, []string{"member"}) || m.Status != core.UserActive {
		t.Fatalf("managed user = %+v", m)
	}
	if _, err := e.svc.CreateManaged(ctx, e.as(admin), "X", []string{"owner"}); code(err) != problem.InvalidInput {
		t.Fatalf("a managed owner: %v", err)
	}
	all, err := e.svc.Users(ctx, e.as(admin))
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("users = %d, want 4", len(all))
	}
	// Paging by id covers every user once.
	var seen []core.UserID
	after := ""
	for {
		page, next, err := e.svc.UsersPage(ctx, e.as(admin), after, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range page {
			seen = append(seen, u.ID)
		}
		if next == "" {
			break
		}
		after = next
	}
	if len(seen) != 4 {
		t.Fatalf("paged users = %v", seen)
	}
}

// Only who has colleagues is told how automation outlasts a person: nobody alone in a workspace, also not beside a user without an
// account or one who is disabled, and nobody where an app manages the workspace.
func TestWithOthers(t *testing.T) {
	e := newEnv(t)
	e.exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id <> $2`, string(e.wsp), string(e.owner))
	if _, err := e.svc.CreateManaged(stepped(), e.as(e.owner), "Build Bot", []string{"member"}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, p core.Principal, want bool) {
		t.Helper()
		if got, err := e.svc.WithOthers(t.Context(), p); err != nil || got != want {
			t.Errorf("%s: %v (%v), want %v", when, got, err, want)
		}
	}
	check("alone", e.as(e.owner), false)
	bob, _ := e.member("bob", "member")
	check("with a colleague", e.as(e.owner), true)
	check("as the colleague", e.as(bob), true)
	check("an agent of the workspace", e.workspaceAgent(true), false)
	e.exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(bob))
	check("with a disabled one", e.as(e.owner), false)
	e.exec(`UPDATE users SET status = 'active' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(bob))
	e.exec(`INSERT INTO workspace_manager (workspace_id, app_id) VALUES ($1, 'app_x')`, string(e.wsp))
	check("where an app manages the workspace", e.as(e.owner), false)
}

func TestUsersPerWorkspaceSetting(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	e.exec(`UPDATE workspaces SET users_per_workspace = 3 WHERE workspace_id = $1`, string(e.wsp))
	if _, err := e.svc.CreateManaged(ctx, e.as(admin), "One", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateManaged(ctx, e.as(admin), "Two", nil); code(err) != problem.LimitExceeded {
		t.Fatalf("over the setting: %v", err)
	}
	set, err := e.svc.Settings(ctx, e.wsp)
	if err != nil || set.UsersPerWorkspace != 3 || set.InviteTTL != team.DefaultInviteTTL {
		t.Fatalf("settings = %+v, %v", set, err)
	}
}

// An app's user who is there already is no error of the database's: its message, in the database's own log, would hold the app's name
// for them. Once they left, the name is free.
func TestAnAppsUserIsInsertedOnce(t *testing.T) {
	e := newEnv(t)
	name := "max.mustermann"
	insert := func() error {
		id := ids.New(ids.PrefixUser)
		return e.st.WithWorkspace(t.Context(), e.wsp, func(q *store.Queries) error {
			_, err := q.TeamInsertUser(t.Context(), store.TeamInsertUserParams{WorkspaceID: string(e.wsp), ID: id, Handle: id, ExternalID: &name})
			return err
		})
	}
	if err := insert(); err != nil {
		t.Fatal(err)
	}
	if err := insert(); !store.IsNotFound(err) {
		t.Errorf("the second: %v, want no row", err)
	}
	e.exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND external_id = $2`, string(e.wsp), name)
	if err := insert(); err != nil {
		t.Errorf("after they left: %v", err)
	}
}

func TestDisableAndTheLastOwner(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	member, _ := e.member("bob", "member")
	disabled := core.UserDisabled

	if _, err := e.svc.Update(ctx, e.as(admin), e.owner, nil, &disabled); code(err) != problem.LevelRequired {
		t.Fatalf("an admin disables an owner: %v", err)
	}
	if _, err := e.svc.Update(ctx, e.as(e.owner), e.owner, nil, &disabled); code(err) != problem.LastOwner {
		t.Fatalf("the last owner disabled: %v", err)
	}
	agent := ids.New(ids.PrefixAgent)
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, $2, $3, $3, 'bot', 'jkt')`, string(e.wsp), agent, string(member))
	e.offer(agent, member)
	u, err := e.svc.Update(ctx, e.as(admin), member, nil, &disabled)
	if err != nil || u.Status != core.UserDisabled {
		t.Fatalf("disable a member: %+v %v", u, err)
	}
	if n := e.scalar(`SELECT count(*) FROM agent_offers`).(int64); n != 0 {
		t.Error("the offer of a disabled member stays open, and comes back with them")
	}
	if len(e.events("user.disabled")) != 1 {
		t.Fatal("no user.disabled entry")
	}
	active := core.UserActive
	if u, err = e.svc.Update(ctx, e.as(admin), member, nil, &active); err != nil || u.Status != core.UserActive {
		t.Fatalf("enable: %+v %v", u, err)
	}
	name := "Robert"
	if u, err = e.svc.Update(ctx, e.as(admin), member, &name, nil); err != nil || u.DisplayName != "Robert" {
		t.Fatalf("rename: %+v %v", u, err)
	}
}

// tlog writes the service's log to the test log.
type tlog struct{ t *testing.T }

func (l tlog) Write(b []byte) (int, error) { l.t.Log(string(b)); return len(b), nil }
