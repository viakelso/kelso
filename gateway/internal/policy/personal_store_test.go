package policy

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// personalEnv is a store whose workspace has an admin (the bootstrapped owner), a member B and B's personal
// connection mine beside the shared connection team, with personalBase active.
type personalEnv struct {
	*storeEnv
	f      *team.T
	admin  core.PrincipalID
	bob    core.UserID
	mine   core.ConnectionID
	team   core.ConnectionID
	active int
}

func newPersonalEnv(t *testing.T, gate core.ActivationGate) *personalEnv {
	t.Helper()
	e := newStoreEnv(t, nil)
	e.s = NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit})
	f := team.New(t, e.db)
	w := string(e.ta)
	admin := f.Scalar(`SELECT id FROM users WHERE workspace_id = $1 ORDER BY created_at LIMIT 1`, w).(string)
	pe := &personalEnv{storeEnv: e, f: f, admin: core.PrincipalID(admin), bob: core.UserID(f.ManagedUser(w, "bob", "member"))}
	group := ids.New(ids.PrefixBrokerGroup)
	f.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, w, group, group)
	for _, c := range []struct {
		label, scope string
		owner        any
		id           *core.ConnectionID
	}{{"mine", "personal", string(pe.bob), &pe.mine}, {"team", "shared", nil, &pe.team}} {
		*c.id = core.ConnectionID(ids.New(ids.PrefixConnection))
		f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
			VALUES ($1, $2, $3, 'github', 1, $4, 'active', 'local', $5, $6)`, w, string(*c.id), c.label, group, c.scope, c.owner)
	}
	pe.active = pe.activate(t, personalBase, true)
	e.s.gate = gate // after the base: a holding gate would hold it
	return pe
}

func (e *personalEnv) activate(t *testing.T, src string, stepUp bool) int {
	t.Helper()
	v, err := e.s.Create(context.Background(), e.ta, e.admin, "version: 1\n"+src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(context.Background(), e.ta, v.Version, e.admin, "", stepUp); err != nil {
		t.Fatalf("activate: %v\n%s", err, src)
	}
	return v.Version
}

func (e *personalEnv) principal(id core.PrincipalID, scopes ...string) core.Principal {
	return core.Principal{Workspace: e.ta, ID: id, Kind: "user", Level: core.LevelTop, Scopes: scopes,
		Chain: core.Chain{IDs: []core.PrincipalID{id}}}
}

func (e *personalEnv) bobP() core.Principal {
	return e.principal(core.PrincipalID(e.bob), core.ScopeAdminPersonalConnections)
}

func (e *personalEnv) adminP() core.Principal {
	return e.principal(e.admin, core.ScopeAdminConnections, core.ScopeAdminPolicy)
}

// shownStepUp is a context with the request's own step-up over activating version, as the API hands it on: marked
// (core.WithStepUp) and holding what it showed (core.ShownMatches compares the activation with it).
func (e *personalEnv) shownStepUp(t *testing.T, version int) context.Context {
	t.Helper()
	lines, err := e.s.ActivationStepUpDetails(context.Background(), e.ta, strconv.Itoa(version), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := core.WithStepUpShown(context.Background())
	core.VerifiedStepUpShown(ctx, lines)
	return core.WithStepUp(ctx)
}

func stepped(n *int) func(context.Context) (context.Context, error) {
	return func(ctx context.Context) (context.Context, error) { *n++; return ctx, nil }
}

// An admin can't activate a workspace-wide version that widens B's personal connection, with or without a second
// admin (the activation gate passing or holding), and with step-up; a version that narrows mine, or changes only
// what doesn't reach it, activates.
func TestPersonalActivation(t *testing.T) {
	held := &core.Approval{ID: "apr_heldheldheldheldheldheldhe"}
	ctx := context.Background()
	for _, gate := range []core.ActivationGate{nil, fakes.ActivationGate{}, fakes.ActivationGate{Held: held}} {
		e := newPersonalEnv(t, gate)
		for _, c := range personalWideningCases {
			if !c.widens {
				continue
			}
			v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+c.next)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.PersonalConnection || !strings.Contains(err.Error(), "mine") {
				t.Fatalf("gate %v, %s: %v", gate, c.name, err)
			}
			if a, _ := e.s.Active(ctx, e.ta); a.Version != e.active {
				t.Fatalf("%s: the active version moved", c.name)
			}
		}
	}
	for _, c := range personalWideningCases {
		if c.widens {
			continue
		}
		e := newPersonalEnv(t, nil)
		v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+c.next)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); err != nil {
			t.Fatalf("%s: a change that doesn't widen mine: %v", c.name, err)
		}
	}
}

// The other activation paths (a new connection's entry, default locks, a rename) refuse a widening of a personal
// connection too: they all activate through the same step. Removing mine's entry is refused on every path (an empty
// one written back later would lift what the admin put in it): the admin disables or removes the connection.
func TestPersonalActivationEveryPath(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	// Adding a connection doesn't touch mine.
	if _, err := e.s.EnsureConnection(ctx, e.ta, core.ConnectionRef{Label: "other"}, ShortcutFullAccess, nil, e.admin); err != nil {
		t.Fatal(err)
	}
	// Removing mine's entry, alone or with a widening elsewhere, is refused, naming the way out.
	removed := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, other: {}", 1)
	removed = strings.Replace(removed, "permissions: { shortcut: approve-writes }", "permissions: { shortcut: approve-writes, services: { other: { shortcut: full-access } } }", 1)
	for name, src := range map[string]string{
		"alone":         removed,
		"with an allow": addLine(removed, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"),
	} {
		v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+src)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.PersonalConnection ||
			!strings.Contains(err.Error(), "disable or remove the connection instead") {
			t.Fatalf("removing mine's entry %s: %v", name, err)
		}
	}
}

// B widens B's own entry only with B's step-up; a narrowing needs none; an admin's PUT or GET on B's entry is
// refused with personal_connection; a member who isn't the owner doesn't see it; a shared connection has no
// owner's entry.
func TestPersonalEntryOwnerOnly(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	v, err := e.s.PersonalPolicy(ctx, e.bobP(), e.mine)
	if err != nil || v.Version != 0 || v.ETag == "" || v.Entry.Shortcut != "" || len(v.Entry.Rules) != 0 {
		t.Fatalf("no entry yet: %+v %v", v, err)
	}
	wide := []byte(`{"shortcut": "full-access"}`)
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, "", nil); code(err) != problem.StepUpRequired {
		t.Fatalf("widening without step-up: %v", err)
	}
	n := 0
	got, ch, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, v.ETag, stepped(&n))
	if err != nil || n != 1 || got.Version != 1 || got.Entry.Shortcut != ShortcutFullAccess {
		t.Fatalf("widening with step-up: %+v %v (step-ups %d)", got, err, n)
	}
	if !ch.Widening || !slices.Contains(ch.PersonalWidening, e.mine) || len(ch.Reasons) == 0 {
		t.Fatalf("the owner's widening is a policy change: %+v", ch)
	}
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, v.ETag, stepped(&n)); code(err) != problem.Conflict {
		t.Fatalf("a stale If-Match: %v", err)
	}
	n = 0
	narrow := []byte(`{"shortcut": "full-access", "rules": [{"id": "no-delete", "match": {"op": {"id": ["github.repo.delete"]}}, "outcome": "deny"}]}`)
	got, ch, err = e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, narrow, got.ETag, stepped(&n))
	if err != nil || n != 0 || ch.Widening || got.Version != 2 {
		t.Fatalf("a narrowing needs no step-up: %+v %+v %v (step-ups %d)", got, ch, err, n)
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool {
		return a.Event == "connection.policy_changed" && a.Fields["connection"] == string(e.mine) && a.Fields["widening"] == true
	}) {
		t.Fatalf("connection.policy_changed: %+v", e.audit.Entries())
	}

	// The admin: neither reads nor writes B's entry, with or without step-up.
	if _, err := e.s.PersonalPolicy(ctx, e.adminP(), e.mine); code(err) != problem.PersonalConnection {
		t.Fatalf("admin GET: %v", err)
	}
	for _, body := range [][]byte{wide, []byte(`{"shortcut": "read-only"}`)} {
		if _, _, err := e.s.SetPersonalPolicy(ctx, e.adminP(), e.mine, body, "", stepped(&n)); code(err) != problem.PersonalConnection {
			t.Fatalf("admin PUT %s: %v", body, err)
		}
	}
	// The database refuses it too.
	if _, err := e.f.AsApp(string(e.ta), `UPDATE connection_policies SET updated_by = (SELECT id FROM users WHERE workspace_id = $1 AND handle <> 'bob' LIMIT 1) WHERE workspace_id = $1`); err == nil {
		t.Fatal("the database let someone else write B's entry")
	}
	// Another member doesn't see B's connection at all.
	carol := e.principal(core.PrincipalID(e.f.ManagedUser(string(e.ta), "carol", "member")), core.ScopeAdminPersonalConnections)
	if _, err := e.s.PersonalPolicy(ctx, carol, e.mine); code(err) != problem.NotFound {
		t.Fatalf("another member: %v", err)
	}
	// A shared connection's policy is the workspace document.
	if _, err := e.s.PersonalPolicy(ctx, e.adminP(), e.team); code(err) != problem.Conflict {
		t.Fatalf("shared: %v", err)
	}
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, []byte(`{"rules": [{"id": "x", "outcome": "maybe", "match": {}}]}`), "", stepped(&n)); code(err) != problem.InvalidInput {
		t.Fatalf("an invalid entry: %v", err)
	}
}

// The owner's entry routes take a connection's id or its label, like the other connection routes
// (store.ConnectionByRef); what they return and record names the id.
func TestPersonalEntryByLabel(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	v, err := e.s.PersonalPolicy(ctx, e.bobP(), "mine")
	if err != nil || v.Connection != e.mine {
		t.Fatalf("by label: %+v %v", v, err)
	}
	n := 0
	got, ch, err := e.s.SetPersonalPolicy(ctx, e.bobP(), "mine", []byte(`{"shortcut": "full-access"}`), v.ETag, stepped(&n))
	if err != nil || n != 1 || got.Connection != e.mine || !slices.Contains(ch.PersonalWidening, e.mine) {
		t.Fatalf("set by label: %+v %+v %v (step-ups %d)", got, ch, err, n)
	}
	if v, err := e.s.PersonalPolicy(ctx, e.bobP(), e.mine); err != nil || v.Version != got.Version {
		t.Fatalf("by id after a change by label: %+v %v", v, err)
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool {
		return a.Event == "connection.policy_changed" && a.Fields["connection"] == string(e.mine)
	}) {
		t.Fatalf("connection.policy_changed: %+v", e.audit.Entries())
	}
	if _, err := e.s.PersonalPolicy(ctx, e.adminP(), "mine"); code(err) != problem.PersonalConnection {
		t.Fatalf("admin by label: %v", err)
	}
	for _, ref := range []core.ConnectionID{"no-such-label", "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if _, err := e.s.PersonalPolicy(ctx, e.bobP(), ref); code(err) != problem.NotFound {
			t.Fatalf("%s: %v", ref, err)
		}
		if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), ref, []byte(`{"shortcut": "read-only"}`), "", nil); code(err) != problem.NotFound {
			t.Fatalf("set %s: %v", ref, err)
		}
	}
}

// The engine decides B's calls with B's entry: the effective policy, through the store as the gateway reads it.
func TestPersonalEntryEffective(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	eng := NewEngine(e.s)
	write := func(label string, id core.ConnectionID, scope string) core.Outcome {
		d := personalDesc(label, id, scope, op("github.issue.create", "write", 2))
		d.Workspace = e.ta
		if scope == "personal" {
			d.Connection.Owner = e.bob
			d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.bob), agent}}
		}
		return eng.Decide(ctx, d, core.DecisionContext{}).Outcome
	}
	if got := write("mine", e.mine, "personal"); got != core.OutcomeAsk {
		t.Fatalf("before B's entry: %s", got)
	}
	n := 0
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, []byte(`{"shortcut": "full-access"}`), "", stepped(&n)); err != nil {
		t.Fatal(err)
	}
	if got := write("mine", e.mine, "personal"); got != core.OutcomeAllow {
		t.Fatalf("after B's entry: %s", got)
	}
	if got := write("team", e.team, "shared"); got != core.OutcomeAsk {
		t.Fatalf("B's entry reaches no other connection: %s", got)
	}
	// The admin narrows: a workspace-wide deny on writes still applies to mine.
	e.activate(t, addLine(personalBase, "rules:\n", "  - { id: no-writes, match: { op: { kind: [write] } }, outcome: deny }\n"), false)
	if got := write("mine", e.mine, "personal"); got != core.OutcomeDeny {
		t.Fatalf("the workspace's deny narrows B's entry: %s", got)
	}
	// Looser workspace settings are now no widening of mine: B's shortcut decides its four permissions.
	e.activate(t, strings.Replace(addLine(personalBase, "rules:\n", "  - { id: no-writes, match: { op: { kind: [write] } }, outcome: deny }\n"),
		"shortcut: approve-writes", "shortcut: full-access", 1), true)
}

// In the upstream confirmation method a version that adds a top_direct relaxation isn't activated, and one that
// was activated before the switch is inert.
func TestTopDirectUpstream(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	withTop := strings.Replace(personalBase, "team: {}", "team: { top_direct: [github.repo.delete] }", 1)
	e.activate(t, withTop, true)
	eng := NewEngine(e.s)
	top := personalDesc("team", e.team, "shared", func(d *core.Descriptor) {
		d.Workspace = e.ta
		d.Principal.Level = core.LevelTop
		d.Op = &core.OpRef{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}, Wire: "single"}
	})
	if got := eng.Decide(ctx, top, core.DecisionContext{}).Outcome; got != core.OutcomeAllow {
		t.Fatalf("passkey method: %s", got)
	}
	e.f.Exec(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}', '{"method": "upstream"}') WHERE workspace_id = $1`, string(e.ta))
	e.s.Invalidate(e.ta)
	if got := eng.Decide(ctx, top, core.DecisionContext{}).Outcome; got != core.OutcomeAsk {
		t.Fatalf("upstream method: top_direct is inert: %s", got)
	}
	more := strings.Replace(withTop, "top_direct: [github.repo.delete]", "top_direct: [github.repo.delete, github.issue.create]", 1)
	v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+more)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("adding top_direct in upstream mode: %v", err)
	}
	// A version without a new relaxation still activates.
	e.activate(t, addLine(withTop, "rules:\n", "  - { id: d, match: { op: { kind: [write] } }, outcome: deny }\n"), false)
}

// What another gateway changed counts at once for a decision that asks for the latest version, with its message lost: the
// document, and the owner's entry and the way of confirming, which leave the document's hash as it was. An ordinary
// decision learns of them within MaxAge, or with the first of these.
func TestLatestPolicyNeedsNoMessage(t *testing.T) {
	ctx := context.Background()
	repo := func(e *personalEnv) core.Descriptor {
		return personalDesc("team", e.team, "shared", func(d *core.Descriptor) {
			d.Principal.Level = core.LevelTop
			d.Op = &core.OpRef{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}, Wire: "single"}
		})
	}
	withTop := strings.Replace(personalBase, "team: {}", "team: { top_direct: [github.repo.delete] }", 1)
	for name, c := range map[string]struct {
		desc     func(e *personalEnv) core.Descriptor
		change   func(e *personalEnv, there *Store) error
		sameHash bool
		want     core.Outcome
	}{
		"document": {desc: repo, want: core.OutcomeDeny, change: func(e *personalEnv, there *Store) error {
			v, err := there.Create(ctx, e.ta, e.admin, "version: 1\n"+addLine(withTop, "rules:\n", "  - { id: d, match: { op: { kind: [write] } }, outcome: deny }\n"))
			if err == nil {
				_, err = there.Activate(ctx, e.ta, v.Version, e.admin, "", false)
			}
			return err
		}},
		"owner's entry": {sameHash: true, want: core.OutcomeDeny, desc: func(e *personalEnv) core.Descriptor {
			return personalDesc("mine", e.mine, "personal", func(d *core.Descriptor) {
				d.Principal, d.Connection.Owner = e.bobP(), e.bob
				d.Op = &core.OpRef{ID: "github.issue.list", Version: 1, Kind: "read", Risk: 1, Wire: "single"}
			})
		}, change: func(e *personalEnv, there *Store) error {
			_, _, err := there.SetPersonalPolicy(ctx, e.bobP(), e.mine, []byte(`{"rules": [{"id": "never", "outcome": "deny", "match": {}}]}`), "", nil)
			return err
		}},
		"way of confirming": {sameHash: true, desc: repo, want: core.OutcomeAsk, change: func(e *personalEnv, _ *Store) error {
			e.f.Exec(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}', '{"method": "upstream"}') WHERE workspace_id = $1`, string(e.ta))
			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, nil)
			e.activate(t, withTop, true)
			d := c.desc(e)
			d.Workspace = e.ta
			eng := NewEngine(e.s)
			was := eng.Decide(ctx, d, core.DecisionContext{})
			if was.Outcome != core.OutcomeAllow {
				t.Fatalf("before: %+v", was)
			}
			if err := c.change(e, NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit})); err != nil {
				t.Fatal(err)
			}
			if got := eng.Decide(ctx, d, core.DecisionContext{}).Outcome; got != core.OutcomeAllow {
				t.Fatalf("a remembered version: %s; the message wasn't lost", got)
			}
			now := eng.Decide(ctx, d, core.DecisionContext{Latest: true})
			if now.Outcome != c.want || (now.PolicyVersion == was.PolicyVersion) != c.sameHash {
				t.Fatalf("the latest: %+v, want %s", now, c.want)
			}
			if got := eng.Decide(ctx, d, core.DecisionContext{}).Outcome; got != c.want {
				t.Fatalf("an ordinary decision after it: %s", got)
			}
		})
	}
}

// Refusals are recorded although their transaction rolls back: an activation that widens mine
// (policy.activation_refused, naming mine and the version), an admin's GET or PUT on B's entry and B's widening without
// step-up (connection.policy_refused). connection.policy_changed carries the step-up and the entry before and after.
func TestPersonalRefusalsAudited(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	find := func(event string, ok func(map[string]any) bool) bool {
		return slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool { return a.Event == event && ok(a.Fields) })
	}
	v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+addLine(personalBase, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.PersonalConnection {
		t.Fatalf("a widening of mine: %v", err)
	}
	if !find("policy.activation_refused", func(f map[string]any) bool {
		cs, _ := f["connections"].([]string)
		return f["code"] == string(problem.PersonalConnection) && f["version"] == v.Version && f["actor"] == string(e.admin) &&
			slices.Equal(cs, []string{string(e.mine)})
	}) {
		t.Fatalf("policy.activation_refused: %+v", e.audit.Entries())
	}
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.adminP(), e.mine, []byte(`{"shortcut": "read-only"}`), "", nil); code(err) != problem.PersonalConnection {
		t.Fatalf("admin PUT: %v", err)
	}
	if _, err := e.s.PersonalPolicy(ctx, e.adminP(), e.mine); code(err) != problem.PersonalConnection {
		t.Fatalf("admin GET: %v", err)
	}
	for _, action := range []string{"write", "read"} {
		if !find("connection.policy_refused", func(f map[string]any) bool {
			return f["code"] == string(problem.PersonalConnection) && f["actor"] == string(e.admin) &&
				f["connection"] == string(e.mine) && f["action"] == action
		}) {
			t.Fatalf("the admin's %s: %+v", action, e.audit.Entries())
		}
	}
	wide := []byte(`{"shortcut": "full-access", "rules": [{"id": "x", "match": {"op": {"kind": ["read"]}}, "outcome": "allow"}]}`)
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, "", nil); code(err) != problem.StepUpRequired {
		t.Fatalf("widening without step-up: %v", err)
	}
	if !find("connection.policy_refused", func(f map[string]any) bool {
		rs, _ := f["widening_reasons"].([]string)
		return f["code"] == string(problem.StepUpRequired) && f["actor"] == string(e.bob) && len(rs) > 0
	}) {
		t.Fatalf("B's widening without step-up: %+v", e.audit.Entries())
	}
	n := 0
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, "", stepped(&n)); err != nil {
		t.Fatal(err)
	}
	if !find("connection.policy_changed", func(f map[string]any) bool {
		b, _ := f["before"].(map[string]any)
		a, _ := f["after"].(map[string]any)
		ar, _ := a["rules"].([]string)
		br, _ := b["rules"].([]string)
		return f["step_up"] == true && b["shortcut"] == "" && len(br) == 0 && a["shortcut"] == ShortcutFullAccess && slices.Equal(ar, []string{"x"})
	}) {
		t.Fatalf("connection.policy_changed: %+v", e.audit.Entries())
	}
}

// The owner of a personal connection widens it through the workspace's policy with their own confirmation: an
// activation by the owner, with this request's step-up (core.WithStepUp) or as the run of a held activation the
// owner asked for (core.WithApproved), may widen the owner's own personal connections, by every widening the
// refusal names. Without a step-up of the request's own (an elevated request: setup mode, a change set) it is still
// refused, as is an admin's, and a version that also widens another member's personal connection.
func TestPersonalActivationByOwner(t *testing.T) {
	ctx := context.Background()
	for _, c := range personalWideningCases {
		if !c.widens {
			continue
		}
		e := newPersonalEnv(t, nil)
		v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+c.next)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := e.s.Activate(ctx, e.ta, v.Version, core.PrincipalID(e.bob), "", true); code(err) != problem.PersonalConnection {
			t.Fatalf("%s: the owner without a step-up of the request's own: %v", c.name, err)
		}
		if _, err := e.s.Activate(core.WithStepUp(ctx), e.ta, v.Version, e.admin, "", true); code(err) != problem.PersonalConnection {
			t.Fatalf("%s: an admin with step-up: %v", c.name, err)
		}
		got, err := e.s.Activate(e.shownStepUp(t, v.Version), e.ta, v.Version, core.PrincipalID(e.bob), "", true)
		if err != nil || got.Version != v.Version {
			t.Fatalf("%s: the owner with step-up: %+v %v", c.name, got, err)
		}
		if !slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool {
			ids, _ := a.Fields["owner_widened"].([]string)
			return a.Event == "policy.activated" && a.Fields["version"] == int32(v.Version) && slices.Equal(ids, []string{string(e.mine)})
		}) {
			t.Fatalf("%s: policy.activated names the owner's widened connection: %+v", c.name, e.audit.Entries())
		}
	}

	// The run of a held activation the owner asked for: the approval is its confirmation, for the connections its hold
	// bound (core.WithOwnerConfirmed).
	e := newPersonalEnv(t, nil)
	wide := addLine(personalBase, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n")
	v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+wide)
	if err != nil {
		t.Fatal(err)
	}
	approved := core.WithApproved(ctx, "apr_heldheldheldheldheldheldhe")
	if _, err := e.s.Activate(approved, e.ta, v.Version, core.PrincipalID(e.bob), "", true); code(err) != problem.PersonalConnection {
		t.Fatalf("an approved activation whose hold didn't bind mine: %v", err)
	}
	if _, err := e.s.Activate(core.WithOwnerConfirmed(approved, []core.ConnectionID{"con_other"}), e.ta, v.Version, core.PrincipalID(e.bob), "", true); code(err) != problem.PersonalConnection {
		t.Fatalf("an approved activation whose hold bound another connection: %v", err)
	}
	if _, err := e.s.Activate(core.WithOwnerConfirmed(approved, []core.ConnectionID{e.mine}), e.ta, v.Version, core.PrincipalID(e.bob), "", true); err != nil {
		t.Fatalf("an approved activation the owner asked for: %v", err)
	}

	// Another member's personal connection in the same version: refused, naming it.
	e = newPersonalEnv(t, nil)
	carol := e.f.ManagedUser(string(e.ta), "carol", "member")
	hers := ids.New(ids.PrefixConnection)
	group := e.f.Scalar(`SELECT broker_group_id FROM connections WHERE workspace_id = $1 AND id = $2`, string(e.ta), string(e.mine)).(string)
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'hers', 'github', 1, $3, 'active', 'local', 'personal', $4)`, string(e.ta), hers, group, carol)
	both := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, hers: {}", 1)
	e.activate(t, both, true)
	v, err = e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+addLine(both, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(core.WithStepUp(ctx), e.ta, v.Version, core.PrincipalID(e.bob), "", true); code(err) != problem.PersonalConnection ||
		!strings.Contains(err.Error(), "hers") || strings.Contains(err.Error(), "mine (") {
		t.Fatalf("a version that widens another member's connection too: %v", err)
	}
	// Scoped to the owner's connection alone, it activates.
	v, err = e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+strings.Replace(both, "mine: {}", "mine: { rules: [ { id: w, match: { op: { kind: [write] } }, outcome: allow } ] }", 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(e.shownStepUp(t, v.Version), e.ta, v.Version, core.PrincipalID(e.bob), "", true); err != nil {
		t.Fatalf("scoped to the owner's connection: %v", err)
	}
}

// Pinning a vendor MCP tool on a personal connection (kelso mcp pin, through the permission settings) is a widening
// of it: its owner pins with their step-up; an admin, or the owner without a step-up of the request's own, can't.
func TestPersonalPinsByOwner(t *testing.T) {
	ctx := context.Background()
	e := newPersonalEnv(t, nil)
	pin := func(ctx context.Context, by core.PrincipalID, stepUp bool) error {
		t.Helper()
		cur, err := e.s.Permissions(ctx, e.ta, nil, "en")
		if err != nil {
			t.Fatal(err)
		}
		var st map[string]any
		if err := json.Unmarshal(cur.Settings, &st); err != nil {
			t.Fatal(err)
		}
		st["services"] = map[string]any{"mine": map[string]any{"tools": map[string]string{"draft_message": "sha256:" + strings.Repeat("ab", 32)}}}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.s.PutPermissions(ctx, e.ta, by, raw, nil, cur.ETag, stepUp, "en")
		return err
	}
	if err := pin(core.WithStepUp(ctx), e.admin, true); code(err) != problem.PersonalConnection {
		t.Fatalf("an admin pins on B's connection: %v", err)
	}
	if err := pin(ctx, core.PrincipalID(e.bob), true); code(err) != problem.PersonalConnection {
		t.Fatalf("B without a step-up of the request's own: %v", err)
	}
	if err := pin(core.WithStepUp(ctx), core.PrincipalID(e.bob), false); code(err) != problem.StepUpRequired {
		t.Fatalf("B's pin without the step-up the store asks for: %v", err)
	}
	if err := pin(core.WithStepUp(ctx), core.PrincipalID(e.bob), true); err != nil {
		t.Fatalf("B pins on B's connection: %v", err)
	}
	p, err := e.s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if pins := p.Pins("mine"); len(pins["draft_message"]) != 32 {
		t.Fatalf("the pin: %v", pins)
	}
}

// A version's view and a permission settings preview count a widening of a personal connection as a widening (the
// activation's own step-up is what lets its owner through), naming the connection, though the workspace-wide
// classification may not: removing mine's entry, or its own settings, widens nothing workspace-wide.
func TestPersonalWideningInViews(t *testing.T) {
	ctx := context.Background()
	e := newPersonalEnv(t, nil)
	withSvc := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { shortcut: read-only } } }", 1)
	e.activate(t, withSvc, true)
	removed := strings.Replace(withSvc, "team: {}, mine: {}", "team: {}", 1)
	removed = strings.Replace(removed, ", services: { mine: { shortcut: read-only } }", "", 1)
	v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+removed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.s.Get(ctx, e.ta, v.Version)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Widening || !slices.ContainsFunc(got.WideningReasons, func(r string) bool { return strings.Contains(r, "personal connection mine") }) {
		t.Fatalf("the view of a version that removes mine's entry: %v %v", got.Widening, got.WideningReasons)
	}
	cur, err := e.s.Permissions(ctx, e.ta, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(cur.Settings, &st); err != nil {
		t.Fatal(err)
	}
	delete(st, "services")
	raw, _ := json.Marshal(st)
	pv, err := e.s.PreviewPermissions(ctx, e.ta, raw, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !pv.Widening || !slices.ContainsFunc(pv.WideningReasons, func(r string) bool { return strings.Contains(r, "personal connection mine") }) {
		t.Fatalf("the preview of dropping mine's own settings: %v %v", pv.Widening, pv.WideningReasons)
	}
}

// The step-up screen of an owner's widening of their personal connection lists why it widens in plain lines, as
// SetPersonalPolicy judges it, and changes nothing; a narrowing lists nothing.
func TestPersonalStepUpDetails(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	v, err := e.s.PersonalPolicy(ctx, e.bobP(), e.mine)
	if err != nil {
		t.Fatal(err)
	}
	wide := json.RawMessage(`{"shortcut": "full-access"}`)
	lines, err := e.s.PersonalStepUpDetails(ctx, e.bobP(), e.mine, wide, v.ETag)
	if err != nil || len(lines) < 2 || lines[0] != LooseningHeading || !strings.HasPrefix(lines[1], "- ") {
		t.Fatalf("details %q, %v", lines, err)
	}
	if got, _ := e.s.PersonalPolicy(ctx, e.bobP(), e.mine); got.Version != 0 {
		t.Fatal("the details changed the entry")
	}
	if _, err := e.s.PersonalStepUpDetails(ctx, e.bobP(), e.mine, wide, `"99"`); code(err) != problem.Conflict {
		t.Fatalf("a stale If-Match: %v", err)
	}
	narrow := json.RawMessage(`{"rules": [{"id": "no-delete", "match": {"op": {"id": ["github.repo.delete"]}}, "outcome": "deny"}]}`)
	if lines, err := e.s.PersonalStepUpDetails(ctx, e.bobP(), e.mine, narrow, ""); err != nil || len(lines) != 0 {
		t.Fatalf("a narrowing: %q, %v", lines, err)
	}
	if _, err := e.s.PersonalStepUpDetails(ctx, e.adminP(), e.mine, wide, ""); code(err) != problem.PersonalConnection {
		t.Fatalf("someone else's: %v", err)
	}
}

// A member saves the first entry of their connection while they leave, which locks their row and then the connection. The
// entry refers to the row too.
func TestAnEntryLocksItsOwnerBeforeTheConnection(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	locks, saved := storetest.Open(t, e.db.AppDSN), make(chan error, 1)
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		if _, err := q.TeamLockUser(ctx, string(e.ta), string(e.bob)); err != nil {
			return err
		}
		go func() {
			_, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, []byte(`{"shortcut": "read-only"}`), "", nil)
			saved <- err
		}()
		if !locks.WaitBlocked(ctx) {
			t.Error("the entry didn't wait")
		}
		_, err := q.MemberDisableConnection(ctx, time.Now(), string(e.ta), string(e.mine))
		return err
	}); err != nil {
		t.Errorf("the leave: %v", err)
	}
	if err := <-saved; err != nil {
		t.Errorf("the entry: %v", err)
	}
}
