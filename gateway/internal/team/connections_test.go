package team_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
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
	if m, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{bob}, nil, stepUp); err != nil || asked != 0 {
		t.Fatalf("narrow: %+v %v (step-ups %d)", m, err, asked)
	}
	// [bob] -> [bob, carol] widens: a step-up.
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{bob, carol}, nil, stepUp); err != nil || asked != 1 {
		t.Fatalf("widen: %v (step-ups %d)", err, asked)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, true, nil, nil, nil); code(err) != problem.StepUpRequired {
		t.Fatalf("widen to everyone without a step-up: %v", err)
	}
	// Members come back in id order.
	want := []core.UserID{bob, carol}
	slices.Sort(want)
	if m, err = e.svc.Members(ctx, e.as(admin), shared); err != nil || m.Everyone || !slices.Equal(m.Users, want) {
		t.Fatalf("members = %+v %v", m, err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, []core.UserID{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("an unknown user: %v", err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(admin), shared, false, nil, nil, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("nobody: %v", err)
	}
	if _, err = e.svc.SetMembers(ctx, e.as(bob), shared, true, nil, nil, stepUp); code(err) != problem.LevelRequired {
		t.Fatalf("a member sets members: %v", err)
	}
	if n := len(e.events("connection.members_changed")); n != 2 {
		t.Fatalf("connection.members_changed entries = %d", n)
	}
}

// A list can name agents of the workspace beside the people or alone. Naming one is a widening, a change that says nothing of agents
// keeps them, and a person's agent or an ended one can't be named. An ended one that was listed never turns the list into none.
func TestConnectionMembersThatAreAgents(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	shared := e.connection(group, brk, "shared", "")
	agent := e.workspaceAgent(false, shared)
	id := core.AgentID(agent.ID)
	m := team.NewMembership(e.st)
	sees := func(when string, want bool) {
		t.Helper()
		if got, err := m.Visible(ctx, agent, shared); err != nil || got != want {
			t.Errorf("%s: the agent sees it: %v (%v), want %v", when, got, err, want)
		}
	}
	stepUp := func(context.Context) error { return nil }
	set := func(users []core.UserID, agents []core.AgentID, up func(context.Context) error) (team.Members, error) {
		return e.svc.SetMembers(ctx, e.as(e.owner), shared, false, users, agents, up)
	}
	sees("without a list", true)
	if _, err := set([]core.UserID{bob}, nil, nil); err != nil {
		t.Fatal(err)
	}
	sees("a list of people", false)
	if _, err := set([]core.UserID{bob}, []core.AgentID{id}, nil); code(err) != problem.StepUpRequired {
		t.Fatalf("naming it without a step-up: %v", err)
	}
	if _, err := set([]core.UserID{bob}, []core.AgentID{id}, stepUp); err != nil {
		t.Fatal(err)
	}
	sees("named", true)
	if got, err := set([]core.UserID{e.owner}, nil, stepUp); err != nil || !slices.Equal(got.Agents, []core.AgentID{id}) {
		t.Fatalf("a change of the people: %+v %v", got, err)
	}
	sees("after a change of the people", true)
	if got, err := set([]core.UserID{}, nil, nil); err != nil || got.Everyone || !slices.Equal(got.Agents, []core.AgentID{id}) {
		t.Fatalf("the last person goes, the agent stays: %+v %v", got, err)
	}
	if _, err := set(nil, []core.AgentID{}, nil); code(err) != problem.InvalidInput {
		t.Fatalf("nobody at all: %v", err)
	}
	if _, err := set(nil, []core.AgentID{id}, nil); err != nil {
		t.Fatalf("the agent alone: %v", err)
	}
	if got, err := e.svc.Members(ctx, e.as(e.owner), shared); err != nil || got.Everyone || len(got.Users) != 0 || !slices.Equal(got.Agents, []core.AgentID{id}) {
		t.Fatalf("members: %+v %v", got, err)
	}
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, 'agt_bobsbobsbobsbobsbobsbobsbo', $2, $2, 'bobs', 'bobs')`, string(e.wsp), string(bob))
	if _, err := set([]core.UserID{bob}, []core.AgentID{"agt_bobsbobsbobsbobsbobsbobsbo"}, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("a person's agent: %v", err)
	}
	e.exec(`UPDATE agents SET status = 'revoked' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(id))
	if got, err := e.svc.Members(ctx, e.as(e.owner), shared); err != nil || got.Everyone || len(got.Agents) != 0 {
		t.Fatalf("after its end: %+v %v", got, err)
	}
	if _, err := set(nil, nil, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("nobody but an ended one: %v", err)
	}
	if _, err := set(nil, []core.AgentID{id}, stepUp); code(err) != problem.InvalidInput {
		t.Fatalf("an ended one: %v", err)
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
		if _, err := e.svc.SetMembers(ctx, e.as(who), personal, false, []core.UserID{admin, bob}, nil, ok); code(err) != problem.PersonalConnection {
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
	if _, err := e.svc.SetMembers(ctx, e.as(admin), label, false, []core.UserID{bob}, nil, nil); err != nil {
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
