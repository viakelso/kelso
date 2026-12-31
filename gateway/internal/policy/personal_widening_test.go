package policy

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// Two-step widening: V1 removes mine's entry and adds widenings that reach mine; V2 restores mine's entry.
func TestPersonalTwoStep(t *testing.T) {
	v0 := mustDoc(t, personalBase)
	// V1: no entry for mine; add a workspace allow, drop mine's lock, trust another domain, weaken mode.
	v1src := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}", 1)
	v1src = addLine(v1src, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n")
	v1src = strings.Replace(v1src, "  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n", "", 1)
	v1src = strings.Replace(v1src, "domains: [corp.example]", "domains: [corp.example, evil.example]", 1)
	v1src = strings.Replace(v1src, "mine: { mode: enforce }", "mine: { mode: permissive }", 1)
	v1 := mustDoc(t, v1src)
	cons := []PersonalConnection{mine(nil)}
	if w := PersonalWidening(v0, v1, nil, cons); len(w) != 0 {
		t.Logf("V1 refused (good): %v", w)
		return
	}
	v2src := strings.Replace(v1src, "team: {}", "team: {}, mine: {}", 1)
	v2 := mustDoc(t, v2src)
	w2 := PersonalWidening(v1, v2, nil, cons)
	t.Logf("V1 allowed; V2 widening=%v", w2)
	direct := PersonalWidening(v0, v2, nil, cons)
	t.Logf("V0->V2 directly: %v", direct)
	if len(w2) == 0 && len(direct) > 0 {
		t.Errorf("BYPASS: V0->V1->V2 activates a widening of mine that V0->V2 refuses")
	}
}

// Workspace narrowing of mine's four permissions vs the owner's shortcut.
func TestPersonalPermNarrowOverridden(t *testing.T) {
	src := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { shortcut: read-only } } }", 1)
	d := mustDoc(t, src)
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	e := mustEntry(t, `{shortcut: full-access}`)
	eff, errs := p.WithPersonal([]PersonalConnection{mine(e)})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := eff.doc.Permissions.Services[string(conID("mine"))].CategoryPermissions; got != d.Permissions.Services[string(conID("mine"))].CategoryPermissions {
		t.Fatalf("the owner's full-access overrode the admin's read-only for mine: %+v", got)
	}
}

func TestPersonalTwoStepStore(t *testing.T) {
	e := newPersonalEnv(t, nil)
	v1src := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}", 1)
	v1src = addLine(v1src, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n")
	v1src = strings.Replace(v1src, "  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n", "", 1)
	v1src = strings.Replace(v1src, "domains: [corp.example]", "domains: [corp.example, evil.example]", 1)
	v1src = strings.Replace(v1src, "mine: { mode: enforce }", "mine: { mode: permissive }", 1)
	before := e.decides(t, "mine")
	// Trust is refused already in the first step, though mine has no entry there.
	if _, err := e.s.Activate(context.Background(), e.ta, e.create(t, v1src), e.admin, "", true); code(err) != problem.PersonalConnection {
		t.Fatalf("BYPASS through the store: the first step activated (%v)", err)
	}
	v1src = strings.Replace(strings.Replace(v1src, ", evil.example", "", 1), "shortcut: approve-writes", "shortcut: full-access", 1)
	e.activate(t, v1src, true)
	if got := e.decides(t, "mine")["github.issue.get standard"]; got != core.OutcomeDeny {
		t.Fatalf("a version without mine's entry: a read is %s", got)
	}
	e.activate(t, strings.Replace(v1src, "team: {}", "team: {}, mine: {}", 1), true)
	if got := e.decides(t, "mine"); !maps.Equal(got, before) {
		t.Fatalf("BYPASS through the store: mine decided %v, now %v", before, got)
	}
	if k := e.keeps(t); k == nil || !slices.ContainsFunc(k.Loosened, func(r string) bool { return strings.Contains(r, "lock") }) {
		t.Fatalf("the lock that went isn't in the notice: %+v", k)
	}
}

// The trigger trusts updated_by: kelso_app (any code path, e.g. an admin-side bug) writes a full-access entry by
// naming the owner as updated_by.
func TestPersonalTriggerTrustsUpdatedBy(t *testing.T) {
	e := newPersonalEnv(t, nil)
	_, err := e.f.AsApp(string(e.ta), `INSERT INTO connection_policies (workspace_id, connection_id, document, updated_by)
		VALUES ($1, '`+string(e.mine)+`', '{"shortcut":"full-access","rules":[]}', '`+string(e.bob)+`')`)
	t.Logf("insert err: %v", err)
	if err == nil {
		t.Errorf("kelso_app wrote B's entry as B without B: the trigger checks only the caller-supplied updated_by")
	}
}

// An ask override recording a looser category than the op's real one: the op index catches it in the general
// classification, PersonalWidening (no index) doesn't.
func TestPersonalAskOverrideIx(t *testing.T) {
	svc := "read: allow, write: ask, outward: deny, high_risk: deny"
	prev := mustDoc(t, strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { "+svc+" } } }", 1))
	next := mustDoc(t, strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { "+svc+", ops: { github.repo.delete: { permission: ask, categories: [write] } } } } }", 1))
	ix := OpIndex{string(conID("mine")): {"github.repo.delete": {Own: []string{"high_risk", "write"}}}, string(conID("team")): {}}
	ch := ClassifyChange(prev, next, ix, []PersonalConnection{mine(nil)})
	t.Logf("change: widening=%v reasons=%v personal=%v", ch.Widening, ch.Reasons, ch.PersonalWidening)
	if ch.Widening && len(ch.PersonalWidening) == 0 {
		t.Errorf("GAP: the general classifier finds the ask override looser, the personal one doesn't")
	}
}

// The owner's read-only under the admin's full-access for the connection: the stricter, the owner's, applies.
func TestPersonalCapShortcutField(t *testing.T) {
	src := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { shortcut: full-access } } }", 1)
	p := mustPolicyExact(t, "version: 1\n"+src)
	eff, errs := p.WithPersonal([]PersonalConnection{mine(mustEntry(t, `{shortcut: read-only}`))})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := Evaluate(eff, personalDesc("mine", mineID, "personal", op("github.issue.create", "write", 2)), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeDeny {
		t.Fatalf("owner read-only under the admin's full-access: a write is %s", got)
	}
}
