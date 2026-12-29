package team_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

func TestConnectionMembers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	carol, _ := e.member("carol", "member")
	group, brk := e.broker()
	shared := e.connection(group, brk, "shared", "")

	m, err := e.svc.Members(ctx, e.as(admin), shared)
	if err != nil || !m.Everyone || len(m.Users) != 0 {
		t.Fatalf("members = %+v %v", m, err)
	}
	// everyone -> [bob] narrows: no step-up asked.
	asked := 0
	stepUp := func(context.Context) error { asked++; return nil }
	if m, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{bob}, stepUp); err != nil || asked != 0 {
		t.Fatalf("narrow: %+v %v (step-ups %d)", m, err, asked)
	}
	// [bob] -> [bob, carol] widens: a step-up.
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{bob, carol}, stepUp); err != nil || asked != 1 {
		t.Fatalf("widen: %v (step-ups %d)", err, asked)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, true, nil, nil); code(err) != problem.StepUpRequired {
		t.Fatalf("widen to everyone without a step-up: %v", err)
	}
	// Members come back in id order.
	want := []core.UserID{bob, carol}
	slices.Sort(want)
	if m, err = e.svc.Members(ctx, e.as(admin), shared); err != nil || m.Everyone || !slices.Equal(m.Users, want) {
		t.Fatalf("members = %+v %v", m, err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("an unknown user: %v", err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, nil, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("nobody: %v", err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(bob), shared, true, nil, stepUp); code(err) != problem.LevelRequired {
		t.Fatalf("a member sets members: %v", err)
	}
	if n := len(e.events("connection.members_changed")); n != 2 {
		t.Fatalf("connection.members_changed entries = %d", n)
	}
}

// An admin can't add anyone to a personal connection's members, through the API or the database, and nobody can
// change a connection's scope or a personal connection's owner.
func TestPersonalConnectionMembersAndScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	personal := e.connection(group, brk, "personal", bob)
	shared := e.connection(group, brk, "shared", "")
	ok := func(context.Context) error { return nil }

	for _, who := range []core.UserID{admin, e.owner} {
		if _, err := e.svc.SetMembers(ctx, e.as(who), personal, false, []core.UserID{admin, bob}, ok); code(err) != problem.PersonalConnection {
			t.Fatalf("%s adds members to a personal connection: %v", who, err)
		}
	}
	m, err := e.svc.Members(ctx, e.as(admin), personal)
	if err != nil || m.Everyone || !slices.Equal(m.Users, []core.UserID{bob}) {
		t.Fatalf("a personal connection's members = %+v %v", m, err)
	}
	// The database refuses the same, as kelso_app.
	err = e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		adm := string(admin)
		return q.MemberAddConnectionMember(ctx, string(e.wsp), ids.New(ids.PrefixMember), string(personal), &adm)
	})
	if err == nil {
		t.Fatal("the database let an admin join a personal connection")
	}
	for name, sql := range map[string]string{
		"personal to shared": `UPDATE connections SET scope = 'shared', owner_user_id = NULL WHERE workspace_id = $1 AND id = '` + string(personal) + `'`,
		"shared to personal": `UPDATE connections SET scope = 'personal', owner_user_id = '` + string(admin) + `' WHERE workspace_id = $1 AND id = '` + string(shared) + `'`,
		"another owner":      `UPDATE connections SET owner_user_id = '` + string(admin) + `' WHERE workspace_id = $1 AND id = '` + string(personal) + `'`,
	} {
		n, err := e.appExec(sql)
		if err == nil || n != 0 {
			t.Errorf("%s: the database allowed it (%d rows, %v)", name, n, err)
		}
	}
}

// appExec runs sql as kelso_app inside the workspace ($1 is the workspace id), as the gateway's own writes run.
func (e *env) appExec(sql string) (int64, error) { return e.fix.AsApp(string(e.wsp), sql) }

// The members routes take a connection's id or its label, like the other connection routes (store.ConnectionByRef);
// what they record names the id.
func TestConnectionMembersByLabel(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	shared := e.connection(group, brk, "shared", "")
	label := core.ConnectionID("c-" + string(shared)[len(shared)-6:])

	if m, err := e.svc.Members(ctx, e.as(admin), label); err != nil || !m.Everyone {
		t.Fatalf("members by label = %+v %v", m, err)
	}
	if _, err := e.svc.SetMembers(ctx, e.as(admin), label, false, []core.UserID{bob}, nil); err != nil {
		t.Fatalf("set by label: %v", err)
	}
	if m, err := e.svc.Members(ctx, e.as(admin), shared); err != nil || m.Everyone || !slices.Equal(m.Users, []core.UserID{bob}) {
		t.Fatalf("members by id after a change by label = %+v %v", m, err)
	}
	ev := e.events("connection.members_changed")
	if len(ev) != 1 || ev[0].Fields["connection"] != string(shared) {
		t.Fatalf("connection.members_changed = %+v", ev)
	}
	for _, ref := range []core.ConnectionID{"no-such-label", "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if _, err := e.svc.Members(ctx, e.as(admin), ref); code(err) != problem.NotFound {
			t.Fatalf("%s: %v", ref, err)
		}
	}
}
