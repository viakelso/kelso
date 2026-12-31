package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Personal connections stay private in team mode: the owner's entry for a personal connection, the effective policy it
// makes with the workspace-wide document, and the classifier that finds a workspace-wide change widening a personal
// connection.

const (
	mineID = core.ConnectionID("con_minemineminemineminemine")
	teamID = core.ConnectionID("con_teamteamteamteamteamteam")
	bob    = core.UserID("usr_bobbobbobbobbobbobbobbob")
)

// personalBase is a workspace document with a shared connection (team) and B's personal one (mine).
const personalBase = `
permissions: { shortcut: approve-writes }
connections: { team: {}, mine: {} }
rules:
  - { id: reads, match: { op: { kind: [read] } }, outcome: allow }
masking:
  rules:
    - { name: cards, match: { detector: card }, action: mask }
  locks:
    - { connection: mine, never_pass: [otp, auth_link] }
trust:
  connections: { mine: { domains: [corp.example] } }
modes:
  connections:
    mine: { mode: enforce }
`

func mine(entry *PersonalEntry) PersonalConnection {
	return PersonalConnection{ID: mineID, Label: "mine", Connector: "github", Owner: bob, Entry: entry}
}

func mustEntry(t testing.TB, src string) *PersonalEntry {
	t.Helper()
	e, err := ParsePersonalEntry([]byte(src))
	if err != nil {
		t.Fatalf("entry: %v\n%s", err, src)
	}
	return e
}

func addLine(base, after, line string) string {
	if !strings.Contains(base, after) {
		panic("addLine: " + after)
	}
	return strings.Replace(base, after, after+line, 1)
}

// personalWideningCases are workspace-wide changes from personalBase: each one either widens mine (an allow, a keep, a
// flag, a removed lock, a trusted author, a weaker mode, an approver spec other than the owner, and looser permission
// settings that reach it) or doesn't (narrowing, or scoped away from it).
var personalWideningCases = []struct {
	name    string
	next    string
	widens  bool
	because string
}{
	{"workspace allow", addLine(personalBase, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"), true, "rule w"},
	{"allow on mine", strings.Replace(personalBase, "mine: {} }", "mine: { rules: [ { id: w, match: { op: { kind: [write] } }, outcome: allow } ] } }", 1), true, "connections.mine.w"},
	{"keep", addLine(personalBase, "  rules:\n", "    - { name: k, match: { detector: email }, action: keep }\n"), true, "masking rule k (keep)"},
	{"flag", addLine(personalBase, "  rules:\n", "    - { name: f, match: { detector: email }, action: flag }\n"), true, "masking rule f (flag)"},
	{"keep on mine", addLine(personalBase, "  rules:\n", "    - { name: k, match: { connection: mine, detector: email }, action: keep }\n"), true, "masking rule k (keep)"},
	{"removed lock", strings.Replace(personalBase, "  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n", "", 1), true, "lock"},
	{"trusted author", strings.Replace(personalBase, "domains: [corp.example]", "domains: [corp.example, other.example]", 1), true, "trust"},
	{"weaker mode", strings.Replace(personalBase, "mine: { mode: enforce }", "mine: { mode: audit }", 1), true, "mode"},
	{"approver other than the owner", addLine(personalBase, "rules:\n", "  - { id: a, match: { op: { kind: [write] } }, outcome: ask, approvers: { roles: [admin] } }\n"), true, "approvers other than the connection's owner"},
	{"two approvers", addLine(personalBase, "rules:\n", "  - { id: a, match: { op: { kind: [write] } }, outcome: ask, approvers: { connection_owner: true, min: 2 } }\n"), true, "approvers other than the connection's owner"},
	{"reviewer approvers", addLine(personalBase, "rules:\n", "  - { id: a, match: { op: { kind: [write] } }, outcome: ask, approvers: { connection_owner: true, reviewers: true } }\n"), true, "approvers other than the connection's owner"},
	{"looser workspace settings", strings.Replace(personalBase, "shortcut: approve-writes", "shortcut: full-access", 1), true, "permissions"},
	{"top_direct on mine", strings.Replace(personalBase, "mine: {} }", "mine: { top_direct: [github.issue.create] } }", 1), true, "top_direct"},

	{"deny", addLine(personalBase, "rules:\n", "  - { id: d, match: { op: { kind: [write] } }, outcome: deny }\n"), false, ""},
	{"ask the owner", addLine(personalBase, "rules:\n", "  - { id: a, match: { op: { kind: [write] } }, outcome: ask, approvers: { connection_owner: true } }\n"), false, ""},
	{"ask, default approvers", addLine(personalBase, "rules:\n", "  - { id: a, match: { op: { kind: [write] } }, outcome: ask }\n"), false, ""},
	{"mask", addLine(personalBase, "  rules:\n", "    - { name: m, match: { detector: email }, action: mask }\n"), false, ""},
	{"lock added", addLine(personalBase, "  locks:\n", "    - { connection: \"*\", never_pass: [auth_mail] }\n"), false, ""},
	{"allow scoped to team", addLine(personalBase, "rules:\n", "  - { id: w, match: { connection: { label: [team] }, op: { kind: [write] } }, outcome: allow }\n"), false, ""},
	{"allow on shared only", addLine(personalBase, "rules:\n", "  - { id: w, match: { connection: { scope: [shared] }, op: { kind: [write] } }, outcome: allow }\n"), false, ""},
	{"allow on another connector", addLine(personalBase, "rules:\n", "  - { id: w, match: { connection: { connector: [slack] }, op: { kind: [write] } }, outcome: allow }\n"), false, ""},
	{"keep on team", addLine(personalBase, "  rules:\n", "    - { name: k, match: { connection: team, detector: email }, action: keep }\n"), false, ""},
	{"team's settings", strings.Replace(personalBase, "team: {}", "team: { shortcut: full-access }", 1), false, ""},
	{"approvers on team", addLine(personalBase, "rules:\n", "  - { id: a, match: { connection: { label: [team] }, op: { kind: [write] } }, outcome: ask, approvers: { roles: [admin] } }\n"), false, ""},
	{"mine's entry removed", strings.Replace(personalBase, "team: {}, mine: {}", "team: {}", 1), true, "connections.mine: removed"},
}

func TestPersonalWideningCases(t *testing.T) {
	prev := mustDoc(t, personalBase)
	cons := []PersonalConnection{mine(nil)}
	for _, c := range personalWideningCases {
		t.Run(c.name, func(t *testing.T) {
			next := mustDoc(t, c.next)
			got := PersonalWidening(prev, next, nil, cons)
			reasons, ok := got[mineID]
			if ok != c.widens {
				t.Fatalf("widens mine = %v, want %v (%v)", ok, c.widens, got)
			}
			if c.widens && !slices.ContainsFunc(reasons, func(r string) bool { return strings.Contains(r, c.because) }) {
				t.Fatalf("reasons %q lack %q", reasons, c.because)
			}
		})
	}
}

// Removing a personal connection's entry, or its permissions.services entry, is refused (an empty one written back
// later would lift the admin's rules and caps in it), and every other change that reaches it is still listed. An
// entry missing from the start is compared as an empty one: an empty entry back isn't a widening, a wider one is.
func TestPersonalWideningMissingEntry(t *testing.T) {
	cons := []PersonalConnection{mine(nil)}
	full := mustDoc(t, personalBase)
	removed := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}", 1)
	gone := mustDoc(t, removed)
	has := func(got map[core.ConnectionID][]string, want string) bool {
		return slices.ContainsFunc(got[mineID], func(r string) bool { return strings.Contains(r, want) })
	}
	if got := PersonalWidening(full, gone, nil, cons); !has(got, "connections.mine: removed (to stop the connection, disable or remove it)") {
		t.Fatalf("removing the entry: %v", got)
	}
	capped := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { write: deny } } }", 1)
	if got := PersonalWidening(mustDoc(t, capped), full, nil, cons); !has(got, "permissions.services.mine: removed") {
		t.Fatalf("removing services.mine: %v", got)
	}
	// The two steps the entry's removal would allow: a deny in mine's entry, the entry dropped, an empty one back.
	strict := mustDoc(t, strings.Replace(personalBase, "mine: {}", "mine: { rules: [ { id: nw, match: { op: { kind: [write] } }, outcome: deny } ] }", 1))
	if got := PersonalWidening(strict, gone, nil, cons); len(got) == 0 {
		t.Fatal("dropping an entry with the admin's deny isn't listed")
	}
	// The other sections are compared as if the entry stayed.
	for name, src := range map[string]string{
		"allow":  addLine(removed, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"),
		"lock":   strings.Replace(removed, "  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n", "", 1),
		"trust":  strings.Replace(removed, "domains: [corp.example]", "domains: [corp.example, other.example]", 1),
		"mode":   strings.Replace(removed, "mine: { mode: enforce }", "mine: { mode: permissive }", 1),
		"looser": strings.Replace(removed, "shortcut: approve-writes", "shortcut: full-access", 1),
	} {
		if got := PersonalWidening(full, mustDoc(t, src), nil, cons); len(got[mineID]) < 2 {
			t.Errorf("%s with the entry removed: %v", name, got)
		}
		// And while the entry is missing in both versions.
		if got := PersonalWidening(gone, mustDoc(t, src), nil, cons); len(got) == 0 {
			t.Errorf("%s while the entry is missing isn't listed", name)
		}
	}
	if got := PersonalWidening(gone, gone, nil, cons); len(got) != 0 {
		t.Fatalf("missing in both: %v", got)
	}
	if got := PersonalWidening(gone, full, nil, cons); len(got) != 0 {
		t.Fatalf("an empty entry where there was none: %v", got)
	}
	for _, wide := range []string{"mine: { shortcut: full-access }", "mine: { rules: [ { id: w, match: { op: { kind: [write] } }, outcome: allow } ] }"} {
		if got := PersonalWidening(gone, mustDoc(t, strings.Replace(personalBase, "mine: {}", wide, 1)), nil, cons); len(got) == 0 {
			t.Fatalf("a wider entry where there was none (%s) isn't listed", wide)
		}
	}
	if got := PersonalWidening(nil, full, nil, cons); len(got) != 0 {
		t.Fatalf("no active version: %v", got)
	}
}

// The owner's shortcut replaces the workspace's default four permissions; what the admin set for the connection in
// permissions.services caps it per category, the stricter winning; and loosening the workspace default reaches a
// personal connection whose owner set no shortcut.
func TestPersonalPermissionsCap(t *testing.T) {
	write := op("github.issue.create", "write", 2)
	decide := func(src string, entry *PersonalEntry) core.Outcome {
		p := mustPolicyExact(t, "version: 1\n"+src)
		eff, errs := p.WithPersonal([]PersonalConnection{mine(entry)})
		if len(errs) != 0 {
			t.Fatal(errs)
		}
		return Evaluate(eff, personalDesc("mine", mineID, "personal", write), core.DecisionContext{}).Decision.Outcome
	}
	full := mustEntry(t, `{"shortcut": "full-access"}`)
	if got := decide(personalBase, full); got != core.OutcomeAllow {
		t.Fatalf("the owner's shortcut replaces the workspace default: %s", got)
	}
	capped := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { shortcut: read-only } } }", 1)
	if got := decide(capped, full); got != core.OutcomeDeny {
		t.Fatalf("the admin's services.mine caps the owner's shortcut: %s", got)
	}
	askWrites := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { write: ask } } }", 1)
	if got := decide(askWrites, full); got != core.OutcomeAsk {
		t.Fatalf("a single category the admin set caps it: %s", got)
	}
	// Classification: loosening the admin's cap widens mine; loosening the default doesn't when the owner set a
	// shortcut, and does when the owner didn't.
	cons := []PersonalConnection{mine(full)}
	if got := PersonalWidening(mustDoc(t, capped), mustDoc(t, personalBase), nil, cons); len(got) == 0 {
		t.Fatal("lifting the admin's cap isn't listed")
	}
	looser := mustDoc(t, strings.Replace(personalBase, "shortcut: approve-writes", "read: allow, write: allow, outward: allow, high_risk: allow", 1))
	if got := PersonalWidening(mustDoc(t, personalBase), looser, nil, cons); len(got) != 0 {
		t.Fatalf("the default, with the owner's shortcut: %v", got)
	}
	if got := PersonalWidening(mustDoc(t, personalBase), looser, nil, []PersonalConnection{mine(nil)}); len(got) == 0 {
		t.Fatal("the default, without the owner's shortcut, isn't listed")
	}
}

// Looser workspace settings don't reach a personal connection whose owner set their own shortcut: the owner's
// entry decides its four permissions.
func TestPersonalWideningOwnerShortcut(t *testing.T) {
	prev := mustDoc(t, personalBase)
	next := mustDoc(t, strings.Replace(personalBase, "shortcut: approve-writes", "read: allow, write: allow, outward: allow, high_risk: allow", 1))
	cons := []PersonalConnection{mine(mustEntry(t, `{"shortcut": "read-only"}`))}
	if got := PersonalWidening(prev, next, nil, cons); len(got) != 0 {
		t.Fatalf("the owner's shortcut decides: %v", got)
	}
	// How far they reach is the workspace's where the entry doesn't say it, and the owner's where it does.
	full := mustDoc(t, strings.Replace(personalBase, "shortcut: approve-writes", "shortcut: full-access", 1))
	if got := PersonalWidening(prev, full, nil, cons); len(got) == 0 {
		t.Fatal("how far the permissions reach, not set by the owner, isn't listed")
	}
	own := []PersonalConnection{mine(mustEntry(t, `{"shortcut": "read-only", "marked": "own_choice", "unknown": "deny", "tool_definitions": "pinned", "sensitive": "hold"}`))}
	if got := PersonalWidening(prev, full, nil, own); len(got) != 0 {
		t.Fatalf("the owner's values decide: %v", got)
	}
	// An entry with rules only still follows the workspace's settings.
	cons = []PersonalConnection{mine(mustEntry(t, `{"rules": [{"id": "r", "match": {"op": {"kind": ["read"]}}, "outcome": "deny"}]}`))}
	if got := PersonalWidening(prev, next, nil, cons); len(got) == 0 {
		t.Fatal("without a shortcut the workspace's settings reach the connection")
	}
}

func personalDesc(label string, id core.ConnectionID, scope string, opts ...func(*core.Descriptor)) core.Descriptor {
	return desc(append([]func(*core.Descriptor){func(d *core.Descriptor) {
		d.Connection.Label, d.Connection.ID, d.Connection.Scope = label, id, scope
		if scope == "personal" {
			d.Connection.Owner = bob
			d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(bob), agent}}
		}
	}}, opts...)...)
}

// The effective policy of a personal connection is the owner's entry narrowed by the workspace-wide document: the
// owner's shortcut sets its four permissions, the owner's rules join the connection's, and the workspace's deny and
// ask rules still apply.
func TestPersonalEffectivePolicy(t *testing.T) {
	base := mustPolicyExact(t, "version: 1\n"+personalBase)
	write := op("github.issue.create", "write", 2)
	if got := Evaluate(base, personalDesc("mine", mineID, "personal", write), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAsk {
		t.Fatalf("without an entry the workspace's approve-writes asks: %s", got)
	}
	entry := mustEntry(t, `{"shortcut": "full-access", "rules": [{"id": "no-delete", "match": {"op": {"id": ["github.repo.delete"]}}, "outcome": "deny"}]}`)
	eff, errs := base.WithPersonal([]PersonalConnection{mine(entry)})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if eff.Hash() != base.Hash() {
		t.Fatal("the effective policy keeps the version's hash (grants and approvals name the version)")
	}
	if got := Evaluate(eff, personalDesc("mine", mineID, "personal", write), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAllow {
		t.Fatalf("the owner's full-access allows the write: %s", got)
	}
	if got := Evaluate(eff, personalDesc("team", teamID, "shared", write), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAsk {
		t.Fatalf("the owner's entry reaches no other connection: %s", got)
	}
	del := Evaluate(eff, personalDesc("mine", mineID, "personal", op("github.repo.delete", "write", 3, "destructive")), core.DecisionContext{}).Decision
	if del.Outcome != core.OutcomeDeny || !slices.Contains(del.Rules, "connections.mine.owner.no-delete") {
		t.Fatalf("the owner's rule: %+v", del)
	}
	// A workspace-wide deny narrows the owner's entry.
	narrowed := mustPolicyExact(t, "version: 1\n"+addLine(personalBase, "rules:\n", "  - { id: no-writes, match: { op: { kind: [write] } }, outcome: deny }\n"))
	eff2, errs := narrowed.WithPersonal([]PersonalConnection{mine(entry)})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if got := Evaluate(eff2, personalDesc("mine", mineID, "personal", write), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeDeny {
		t.Fatalf("the workspace's deny narrows the owner's entry: %s", got)
	}
	// Without the connection's entry in the workspace document the owner's entry doesn't make one: the connection
	// stays denied (an admin may disable it this way).
	gone := mustPolicyExact(t, "version: 1\npermissions: { shortcut: approve-writes }\nconnections: { team: {} }\n")
	eff3, _ := gone.WithPersonal([]PersonalConnection{mine(entry)})
	if got := Evaluate(eff3, personalDesc("mine", mineID, "personal", write), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeDeny {
		t.Fatalf("no workspace entry, no use: %s", got)
	}
}

// An owner's rule id can't collide with an admin's: owner. is reserved in the workspace document.
func TestPersonalOwnerPrefixReserved(t *testing.T) {
	_, err := ParseDocument([]byte("version: 1\nconnections: { mine: { rules: [ { id: owner.x, match: {}, outcome: deny } ] } }\n"))
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("owner. in the workspace document: %v", err)
	}
}

func TestParsePersonalEntry(t *testing.T) {
	for _, bad := range []string{
		`{"shortcut": "everything"}`,
		`{"rules": [{"id": "x", "match": {}, "outcome": "maybe"}]}`,
		`{"rules": [{"id": "x", "match": {}, "outcome": "deny"}, {"id": "x", "match": {}, "outcome": "deny"}]}`,
		`{"unknown": 1}`,
		`{"rules": [{"id": "x", "match": {}, "outcome": "deny", "when": "nonsense ++"}]}`,
		`[]`,
	} {
		if _, err := ParsePersonalEntry([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	e := mustEntry(t, `{"shortcut": "read-only", "rules": [{"id": "x", "match": {"op": {"kind": ["write"]}}, "outcome": "ask"}]}`)
	b, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	again := mustEntry(t, string(b))
	if b2, _ := again.Canonical(); string(b2) != string(b) {
		t.Fatalf("canonical form isn't stable: %s vs %s", b, b2)
	}
}

// In the upstream confirmation method top_direct relaxations are inert (ADR-0027 §4).
func TestTopDirectInert(t *testing.T) {
	p := mustPolicyExact(t, `
version: 1
permissions: { shortcut: approve-writes }
connections: { github-org: { top_direct: [github.repo.delete] } }
`)
	top := func(d *core.Descriptor) {
		d.Principal.Level = core.LevelTop
		d.Op = &core.OpRef{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}, Wire: "single"}
	}
	if got := Evaluate(p, desc(top), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAllow {
		t.Fatalf("passkey method: top_direct relaxes the ask: %s", got)
	}
	if got := Evaluate(p.WithTopDirectInert(), desc(top), core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAsk {
		t.Fatalf("upstream method: top_direct is inert: %s", got)
	}
}

// Property: whatever workspace-wide rules an admin adds that reach B's personal connection, PersonalWidening lists
// it exactly when the projection onto it widens; and a rule that can't reach it never lists it.
func TestPersonalWideningProperty(t *testing.T) {
	prev := mustDoc(t, personalBase)
	cons := []PersonalConnection{mine(nil)}
	outcomes := []string{"allow", "ask", "deny"}
	rapid.Check(t, func(rt *rapid.T) {
		var lines []string
		reaches, widens := false, false
		for i := range rapid.IntRange(1, 4).Draw(rt, "rules") {
			outcome := rapid.SampledFrom(outcomes).Draw(rt, "outcome")
			scope := rapid.SampledFrom([]string{"", "label: [team]", "label: [mine]", "scope: [shared]", "scope: [personal]", "connector: [github]"}).Draw(rt, "scope")
			appr := ""
			if outcome == "ask" {
				appr = rapid.SampledFrom([]string{"", ", approvers: { connection_owner: true }", ", approvers: { roles: [admin] }"}).Draw(rt, "approvers")
			}
			conn := ""
			if scope != "" {
				conn = "connection: { " + scope + " }, "
			}
			lines = append(lines, "  - { id: g"+string(rune('a'+i))+", match: { "+conn+"op: { kind: [write] } }, outcome: "+outcome+appr+" }\n")
			r := scope == "" || scope == "label: [mine]" || scope == "scope: [personal]" || scope == "connector: [github]"
			if r {
				reaches = true
				if outcome == "allow" || strings.Contains(appr, "roles") {
					widens = true
				}
			}
		}
		next, err := ParseDocument([]byte("version: 1\n" + addLine(personalBase, "rules:\n", strings.Join(lines, ""))))
		if err != nil {
			rt.Fatal(err)
		}
		_, got := PersonalWidening(prev, next, nil, cons)[mineID]
		if got != widens {
			rt.Fatalf("widens = %v, want %v (reaches %v)\n%s", got, widens, reaches, strings.Join(lines, ""))
		}
	})
}

// What the owner of a personal connection set is told as theirs, since no admin can change it; what an admin set, the default
// or a gate decides stays with its own place, also where the owner's entry says the same.
func TestTheOwnersLimitIsNamed(t *testing.T) {
	write := op("github.issue.create", "write", 2)
	readOnly := `{"shortcut": "read-only"}`
	rule := `{"rules": [{"id": "nowrite", "match": {"op": {"kind": ["write"]}}, "outcome": "deny"}]}`
	adminToo := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { write: deny } } }", 1)
	person := func(d *core.Descriptor) {
		d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(bob)}}
		d.Principal.ID, d.Principal.App = core.PrincipalID(bob), ""
	}
	device := func(d *core.Descriptor) {
		dev := core.PrincipalID("dev_00000000000000000000000000")
		d.Principal.Chain, d.Principal.ID, d.Principal.App = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(bob), dev}}, dev, ""
	}
	app := func(d *core.Descriptor) {
		person(d)
		d.Principal.App = "app_00000000000000000000000000"
	}
	oneAction := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
		"permissions: { shortcut: approve-writes, services: { mine: { ops: { github.issue.create: deny } } } }", 1)
	for name, tc := range map[string]struct {
		src, entry, rule string
		layer            kelso.Layer
		opts             []func(*core.Descriptor)
		caller           bool
	}{
		"shortcut":           {personalBase, readOnly, "permissions.services.mine.write", kelso.LayerConnection, nil, false},
		"rule":               {personalBase, rule, "connections.mine.owner.nowrite", kelso.LayerConnection, nil, false},
		"the owner calls":    {personalBase, readOnly, "permissions.services.mine.write", kelso.LayerConnection, []func(*core.Descriptor){person}, true},
		"the owner's device": {personalBase, readOnly, "permissions.services.mine.write", kelso.LayerConnection, []func(*core.Descriptor){device}, true},
		"the owner's app":    {personalBase, readOnly, "permissions.services.mine.write", kelso.LayerConnection, []func(*core.Descriptor){app}, false},
		"an admin's setting for one action": {oneAction, `{"shortcut": "full-access"}`, "permissions.services.mine.ops.github.issue.create",
			kelso.LayerWorkspace, nil, false},
		"an admin's setting": {adminToo, `{"shortcut": "full-access"}`, "permissions.services.mine.write", kelso.LayerWorkspace, nil, false},
		"both set it":        {adminToo, readOnly, "permissions.services.mine.write", kelso.LayerWorkspace, nil, false},
		"a workspace rule": {addLine(personalBase, "rules:\n", "  - { id: no-writes, match: { op: { kind: [write] } }, outcome: deny }\n"), readOnly,
			"no-writes", kelso.LayerWorkspace, nil, false},
		"the ceiling": {personalBase, `{"shortcut": "full-access"}`, "hard.access_read", kelso.LayerBroker,
			[]func(*core.Descriptor){func(d *core.Descriptor) { d.Connection.Access = "read" }}, false},
	} {
		t.Run(name, func(t *testing.T) {
			eff, errs := mustPolicyExact(t, "version: 1\n"+tc.src).WithPersonal([]PersonalConnection{mine(mustEntry(t, tc.entry))})
			if len(errs) != 0 {
				t.Fatal(errs)
			}
			dec := Evaluate(eff, personalDesc("mine", mineID, "personal", append([]func(*core.Descriptor){write}, tc.opts...)...), core.DecisionContext{}).Decision
			by := core.Denial(dec).DecidedBy()
			if dec.Outcome != core.OutcomeDeny || by == nil || by.Layer != tc.layer || by.Rule != tc.rule || by.Caller != tc.caller {
				t.Fatalf("%+v: %+v", dec, by)
			}
		})
	}
}

// TestPersonalAllowByNameUnderALimit: an owner's allow with the exact id sets aside the owner's own category of an op
// the call covers, and not one while the admin limits the connection. It catches a member who lifts a limit set for them.
func TestPersonalAllowByNameUnderALimit(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	forward := op("mail.message.forward", "write", 3, "outward")
	entry := mustEntry(t, `{"shortcut": "full-access", "rules": [{"id": "fwd", "match": {"op": {"id": ["mail.message.forward"]}}, "outcome": "allow"}]}`)
	strict := mustEntry(t, `{"rules": [{"id": "fwd", "match": {"op": {"id": ["mail.message.forward"]}}, "outcome": "allow"}]}`)
	const src = "permissions: { shortcut: full-access%s }\nconnections: { mine: {} }\n"
	asks := strings.Replace(src, "shortcut: full-access", "shortcut: full-access, read: ask", 1)
	for _, c := range []struct {
		name, src, services string
		entry               *PersonalEntry
		want                core.Outcome
	}{
		{"no limit", src, "", entry, core.OutcomeAllow},
		{"no limit, the workspace's default asks for reads", asks, "", strict, core.OutcomeAllow},
		{"reads denied", src, ", services: { mine: { read: deny } }", entry, core.OutcomeDeny},
		{"reads ask", src, ", services: { mine: { read: ask } }", entry, core.OutcomeAsk},
		{"an entry that only allows", src, ", services: { mine: { read: allow } }", entry, core.OutcomeAllow},
	} {
		base, err := Compile(mustDoc(t, fmt.Sprintf(c.src, c.services)), WithCovers(ix))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		eff, errs := base.WithPersonal([]PersonalConnection{mine(c.entry)}, WithCovers(ix))
		if len(errs) != 0 {
			t.Fatal(errs)
		}
		if got := Evaluate(eff, personalDesc("mine", mineID, "personal", forward), core.DecisionContext{}).Decision; got.Outcome != c.want {
			t.Errorf("%s: %s by %v as %v, want %s", c.name, got.Outcome, got.Rules, got.DecidedAs, c.want)
		}
	}

	// Lifting the limit widens the connection also when the owner's own categories are as strict.
	own := mustEntry(t, `{"shortcut": "approve-writes", "rules": [{"id": "fwd", "match": {"op": {"id": ["mail.message.forward"]}}, "outcome": "allow"}]}`)
	limited, free := mustDoc(t, fmt.Sprintf(src, ", services: { mine: { outward: ask } }")), mustDoc(t, fmt.Sprintf(src, ", services: { mine: { outward: allow } }"))
	cons := []PersonalConnection{mine(own)}
	if got := PersonalWidening(limited, free, nil, cons)[mineID]; !slices.ContainsFunc(got, func(r string) bool { return strings.Contains(r, "owner.fwd") }) {
		t.Errorf("lifting the limit: %v", got)
	}
	if got := PersonalWidening(free, limited, nil, cons); len(got) != 0 {
		t.Errorf("setting the limit: %v", got)
	}
}
