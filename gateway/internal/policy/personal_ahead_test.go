package policy

import (
	"context"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// What an admin wrote ahead for a label is checked when a member creates (or adopts) a personal connection with
// it: the member's shortcut is the baseline, what narrows it stays, and what widens it refuses the creation, naming
// it, until the admin removes it.
func TestPersonalWrittenAhead(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	w := string(e.ta)
	id := conID("gh")
	// Only a change set that creates the connection can write for it ahead: it has the id from when the set is proposed.
	planned := core.WithNewConnections(ctx, []core.NewConnection{{ID: id, Label: "gh", Connector: "github"}})
	gh := core.ConnectionRef{ID: id, Label: "gh", Connector: "github", Scope: "personal", Owner: e.bob}
	withGH := func(entry, services string) string {
		src := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, gh: "+entry, 1)
		if services != "" {
			src = strings.Replace(src, "permissions: { shortcut: approve-writes }", "permissions: { shortcut: approve-writes, services: { gh: "+services+" } }", 1)
		}
		return src
	}
	refused := func(name string, wants ...string) {
		t.Helper()
		before, _ := e.s.Active(ctx, e.ta)
		for _, call := range []func() error{
			func() error {
				return e.s.CheckConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob))
			},
			func() error {
				_, err := e.s.EnsureConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob))
				return err
			},
		} {
			err := call()
			if code(err) != problem.PersonalConnection || !strings.Contains(err.Error(), "remove it from the policy first") {
				t.Fatalf("%s: %v", name, err)
			}
			for _, want := range wants {
				if !strings.Contains(byLabel(err.Error()), want) {
					t.Fatalf("%s: %q doesn't name %q", name, err, want)
				}
			}
		}
		if after, _ := e.s.Active(ctx, e.ta); after.Version != before.Version {
			t.Fatalf("%s: a version was activated", name)
		}
	}

	// The reviewer's case: an allow on writes and full-access, written ahead.
	e.activateIn(planned, t, withGH("{ rules: [ { id: all, match: { op: { kind: [write] } }, outcome: allow } ] }", "{ shortcut: full-access }"), true)
	refused("allow and full-access", "connections.gh.all", "permissions for gh")
	if !slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool {
		return a.Event == "policy.connection_refused" && a.Fields["label"] == "gh" && a.Fields["owner"] == string(e.bob)
	}) {
		t.Fatalf("policy.connection_refused: %+v", e.audit.Entries())
	}
	// Full-access alone is still looser than read-only.
	e.activateIn(planned, t, withGH("{}", "{ shortcut: full-access }"), true)
	refused("full-access", "permissions for gh")
	// So are a rule naming the label elsewhere, a weaker mode and a trusted domain, written ahead by label or by id.
	e.activateIn(planned, t, addLine(personalBase, "rules:\n", "  - { id: by-label, match: { connection: { label: [gh, team] }, op: { kind: [write] } }, outcome: allow }\n"), true)
	refused("a matcher naming gh", "by-label")
	e.activateIn(planned, t, strings.Replace(personalBase, "mine: { mode: enforce }", "mine: { mode: enforce }\n    gh: { mode: permissive }", 1), true)
	refused("a permissive mode")
	e.activateIn(planned, t, strings.Replace(personalBase, "connections: { mine: { domains: [corp.example] } }", "connections: { mine: { domains: [corp.example] }, "+string(id)+": { domains: [x.example] } }", 1), true)
	refused("trust by id")

	// What narrows stays: a deny on reads and a stricter service entry, written ahead, are kept and applied.
	e.activateIn(planned, t, withGH("{ rules: [ { id: no-reads, match: { op: { kind: [read] } }, outcome: deny } ] }", "{ read: deny, write: deny, outward: deny, high_risk: deny, send_as_you: deny }"), true)
	if err := e.s.CheckConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); err != nil {
		t.Fatalf("a narrowing written ahead: %v", err)
	}
	group := e.f.Scalar(`SELECT id FROM broker_groups WHERE workspace_id = $1 LIMIT 1`, w).(string)
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'gh', 'github', 1, $3, 'pending', 'local', 'personal', $4)`, w, string(id), group, string(e.bob))
	if _, err := e.s.EnsureConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); err != nil {
		t.Fatalf("a narrowing written ahead: %v", err)
	}
	e.f.Exec(`UPDATE connections SET status = 'active' WHERE workspace_id = $1 AND id = $2`, w, string(id))
	e.s.Invalidate(e.ta)
	eng := NewEngine(e.s)
	for _, o := range []func(*core.Descriptor){op("github.issue.get", "read", 1), op("github.issue.create", "write", 2)} {
		d := personalDesc("gh", id, "personal", o)
		d.Workspace, d.Connection.Owner = e.ta, e.bob
		d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.bob), agent}}
		if got := eng.Decide(ctx, d, core.DecisionContext{}).Outcome; got != core.OutcomeDeny {
			t.Fatalf("gh %s: %s, want deny (the narrowing kept)", d.Op.ID, got)
		}
	}
}

// With nothing written ahead, the creator's shortcut is written as the connection's service entry; a shared
// connection's entry written ahead keeps its settings.
func TestPersonalCreatedWithShortcut(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	gh := core.ConnectionRef{ID: conID("gh"), Label: "gh", Connector: "github", Scope: "personal", Owner: e.bob}
	if _, err := e.s.EnsureConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); err != nil {
		t.Fatal(err)
	}
	a, err := e.s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if s := servicesEntry(a.Document(), string(gh.ID)); s == nil || s.Read != "allow" || s.Write != "deny" {
		t.Fatalf("gh's service entry: %+v", s)
	}
	seedConnections(t, e.db, string(e.ta), "ci")
	e.activate(t, strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, ci: {}", 1), true)
	ci := core.ConnectionRef{ID: conID("ci"), Label: "ci", Connector: "github", Scope: "shared"}
	if _, err := e.s.EnsureConnection(ctx, e.ta, ci, ShortcutFullAccess, nil, e.admin); err != nil {
		t.Fatal(err)
	}
	if a, _ = e.s.ActivePolicy(ctx, e.ta); servicesEntry(a.Document(), string(ci.ID)) != nil {
		t.Fatal("a shared connection's entry written ahead gained the shortcut")
	}
}
