package policy

import (
	"context"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// A rule written ahead that names the new personal connection by its label or id, in a matcher or in a condition (==,
// in [...]), or by its owner in a condition, and a data rule or mode by id, each widening B's read-only, refuses the
// creation or adoption, both when asked first and under the lock.
func TestPersonalWrittenAheadByName(t *testing.T) {
	ctx := context.Background()
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	rule := func(r string) string { return addLine(personalBase, "rules:\n", "  - "+r+"\n") }
	cases := map[string]string{
		"entry allow and full-access": strings.Replace(strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, gh: { rules: [ { id: all, match: { op: { kind: [write] } }, outcome: allow } ] }", 1),
			"permissions: { shortcut: approve-writes }", "permissions: { shortcut: approve-writes, services: { gh: { shortcut: full-access } } }", 1),
		"matcher by id":         rule("{ id: byid, match: { connection: { label: [" + string(id) + "] }, op: { kind: [write] } }, outcome: allow }"),
		"when connection.label": rule(`{ id: cl, match: { connection: { connector: [slack] }, op: { kind: [write] } }, when: 'connection.label == "gh"', outcome: allow }`),
		"when connection.id":    rule(`{ id: cid, match: { connection: { connector: [slack] }, op: { kind: [write] } }, when: 'connection.id == "` + string(id) + `"', outcome: allow }`),
		"when connection.id in": rule(`{ id: cid2, match: { connection: { connector: [slack] }, op: { kind: [write] } }, when: 'connection.id in ["` + string(id) + `", "con_x"]', outcome: allow }`),
		"when connection.owner": rule(`{ id: own, match: { connection: { connector: [slack] }, op: { kind: [write] } }, when: 'connection.owner == "OWNER"', outcome: allow }`),
		"keep by id":            addLine(personalBase, "  rules:\n", "    - { name: k, match: { connection: "+string(id)+", detector: email }, action: keep }\n"),
		"mode by id":            strings.Replace(personalBase, "mine: { mode: enforce }", "mine: { mode: enforce }\n    "+string(id)+": { mode: permissive }", 1),
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, nil)
			gh := core.ConnectionRef{ID: id, Label: "gh", Connector: "slack", Scope: "personal", Owner: e.bob}
			e.activate(t, strings.ReplaceAll(src, "OWNER", string(e.bob)), true)
			if err := e.s.CheckConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); code(err) != problem.PersonalConnection {
				t.Fatalf("check: %v", err)
			}
			if _, err := e.s.EnsureConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); code(err) != problem.PersonalConnection {
				t.Fatalf("ensure: %v", err)
			}
		})
	}
	// A condition on another field (the connector) is the workspace's, as a matcher on it is: it stays in the
	// baseline, so a deny there is kept and an allow there isn't this connection's to refuse.
	e := newPersonalEnv(t, nil)
	e.activate(t, rule(`{ id: conn, match: { op: { kind: [write] } }, when: 'connection.connector == "slack"', outcome: deny }`), true)
	gh := core.ConnectionRef{ID: id, Label: "gh", Connector: "slack", Scope: "personal", Owner: e.bob}
	if err := e.s.CheckConnection(ctx, e.ta, gh, ShortcutReadOnly, nil, core.PrincipalID(e.bob)); err != nil {
		t.Fatalf("a condition on the connector: %v", err)
	}
}

// A pending personal connection (created, not yet in use) counts as one: its own creation writes its entry with
// whatever shortcut its creator chose, and its owner is told what an activation loosens for it before its first call.
func TestPersonalPendingCounts(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	w := string(e.ta)
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	group := e.f.Scalar(`SELECT id FROM broker_groups WHERE workspace_id = $1 LIMIT 1`, w).(string)
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'gh', 'github', 1, $3, 'pending', 'tunnel', 'personal', $4)`, w, string(id), group, string(e.bob))
	gh := core.ConnectionRef{ID: id, Label: "gh", Connector: "github", Scope: "personal", Owner: e.bob}
	if _, err := e.s.EnsureConnection(ctx, e.ta, gh, ShortcutFullAccess, nil, core.PrincipalID(e.bob)); err != nil {
		t.Fatalf("the creation's own entry, full-access: %v", err)
	}
	ahead := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, gh: {}", 1)
	ahead = strings.Replace(ahead, "permissions: { shortcut: approve-writes }", "permissions: { shortcut: approve-writes, services: { gh: { shortcut: full-access } } }", 1)
	wider := "version: 1\n" + strings.Replace(ahead, "mine: { mode: enforce }", "mine: { mode: enforce }\n    gh: { mode: permissive }", 1)
	v, err := e.s.Create(ctx, e.ta, e.admin, wider)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); err != nil {
		t.Fatalf("widening the pending gh: %v", err)
	}
	if got, err := e.s.PersonalPolicy(ctx, e.bobP(), id); err != nil || got.Kept == nil || !slices.ContainsFunc(got.Kept.Loosened, func(r string) bool { return strings.Contains(r, "mode") }) {
		t.Fatalf("the pending gh has no notice: %+v %v", got.Kept, err)
	}
}
