package policy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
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
		*c.id = conID(c.label)
		f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
			VALUES ($1, $2, $3, 'github', 1, $4, 'active', 'local', $5, $6)`, w, string(*c.id), c.label, group, c.scope, c.owner)
	}
	pe.active = pe.activate(t, personalBase, true)
	e.s.gate = gate // after the base: a holding gate would hold it
	return pe
}

func (e *personalEnv) activate(t *testing.T, src string, stepUp bool) int {
	t.Helper()
	return e.activateIn(context.Background(), t, src, stepUp)
}

func (e *personalEnv) activateIn(ctx context.Context, t *testing.T, src string, stepUp bool) int {
	t.Helper()
	v, err := e.s.Create(ctx, e.ta, e.admin, "version: 1\n"+src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", stepUp); err != nil {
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

// decides is what the engine answers for a read, a write and a deletion on mine or team, by an agent and at top level.
func (e *personalEnv) decides(t *testing.T, label string) map[string]core.Outcome {
	t.Helper()
	id, scope := e.team, "shared"
	if label != "team" {
		id, scope = e.mine, "personal"
	}
	out := map[string]core.Outcome{}
	for _, o := range []func(*core.Descriptor){op("github.issue.get", "read", 1), op("github.issue.create", "write", 2), op("github.repo.delete", "write", 4, "destructive")} {
		for _, lvl := range []core.Level{core.LevelStandard, core.LevelTop} {
			d := personalDesc(label, id, scope, o, func(d *core.Descriptor) { d.Workspace, d.Principal.Level = e.ta, lvl })
			if scope == "personal" {
				d.Connection.Owner = e.bob
				d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.bob), agent}}
			}
			out[d.Op.ID+" "+string(lvl)] = NewEngine(e.s).Decide(context.Background(), d, core.DecisionContext{}).Outcome
		}
	}
	return out
}

// keeps is what a loosening by somebody else left with mine, as its owner sees it; nil without one.
func (e *personalEnv) keeps(t *testing.T) *KeptView {
	t.Helper()
	v, err := e.s.PersonalPolicy(context.Background(), e.bobP(), e.mine)
	if err != nil {
		t.Fatal(err)
	}
	return v.Kept
}

func (e *personalEnv) create(t *testing.T, src string) int {
	t.Helper()
	v, err := e.s.Create(context.Background(), e.ta, e.admin, "version: 1\n"+src)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	return v.Version
}

func (e *personalEnv) audited(event string, ok func(map[string]any) bool) bool {
	return slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool { return a.Event == event && ok(a.Fields) })
}

// wideWrites lets writes through in the whole workspace: a rule and the settings, of which the stricter decides.
var wideWrites = strings.Replace(addLine(personalBase, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"),
	"shortcut: approve-writes", "shortcut: trusted-writes", 1)

// keptWidenings and refusedWidenings are the cases of personalWideningCases that mine keeps its former value in, and those
// that somebody else can't make; what the others loosen holds for mine as for everybody.
var (
	keptWidenings    = []string{"looser workspace settings", "top_direct on mine"}
	refusedWidenings = []string{"trusted author"}
)

// A version by an admin that widens B's personal connection activates, with step-up, whether or not a gate is asked. What
// it loosens in the permission settings mine keeps, the answer and the log naming it; what else it loosens B reads in the
// notice; only trust is refused. No call on mine is decided looser, and one that widens nothing leaves nothing.
func TestPersonalActivation(t *testing.T) {
	ctx := context.Background()
	for i, c := range personalWideningCases {
		var gate core.ActivationGate
		if i%2 == 1 {
			gate = fakes.ActivationGate{}
		}
		e := newPersonalEnv(t, gate)
		before := e.decides(t, "mine")
		n := e.create(t, c.next)
		got, err := e.s.Activate(ctx, e.ta, n, e.admin, "", true)
		if slices.Contains(refusedWidenings, c.name) {
			if a, _ := e.s.Active(ctx, e.ta); code(err) != problem.PersonalConnection || !strings.Contains(err.Error(), "personal connection "+string(e.mine)) ||
				a.Version != e.active || e.keeps(t) != nil {
				t.Fatalf("%s: %v, active %d", c.name, err, a.Version)
			}
			if v, err := e.s.Get(core.WithPrincipal(ctx, e.adminP()), e.ta, n); err != nil || v.PersonalRefusal == nil || len(v.PersonalRefusal.Reasons) == 0 {
				t.Fatalf("%s: the version doesn't say so: %+v %v", c.name, v.PersonalRefusal, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		after, left := e.decides(t, "mine"), e.keeps(t)
		if c.because == "connections.mine: removed" { // the version stops mine: that loosens nothing
			for o, x := range after {
				if x != core.OutcomeDeny {
					t.Errorf("%s: %s is %s", c.name, o, x)
				}
			}
		} else if !maps.Equal(before, after) && c.widens {
			t.Errorf("%s: mine decided %v, now %v", c.name, before, after)
		}
		if !c.widens || c.because == "connections.mine: removed" {
			if left != nil || len(got.KeepsSettings) != 0 {
				t.Errorf("%s: loosens nothing for mine, but leaves %+v %v", c.name, left, got.KeepsSettings)
			}
			continue
		}
		keeps := slices.Contains(keptWidenings, c.name)
		if left == nil || left.Since.IsZero() || (len(left.Kept) > 0) != keeps || slices.Equal(got.KeepsSettings, []string{"mine"}) != keeps ||
			!keeps && !slices.ContainsFunc(left.Loosened, func(r string) bool { return strings.Contains(byLabel(r), c.because) }) {
			t.Errorf("%s: the notice %+v, the answer %v", c.name, left, got.KeepsSettings)
		}
		if !e.audited(audit.EventConnectionSettingsKept, func(f map[string]any) bool {
			return f["connection"] == string(e.mine) && f["actor"] == string(e.admin)
		}) || e.audited("policy.activated", func(f map[string]any) bool {
			ids, _ := f["personal_kept"].([]string)
			return slices.Equal(ids, []string{string(e.mine)})
		}) != keeps {
			t.Errorf("%s: the log: %+v", c.name, e.audit.Entries())
		}
	}
	// Everything else changes: writes on the shared connection go through.
	e := newPersonalEnv(t, nil)
	e.activate(t, wideWrites, true)
	if got := e.decides(t, "team")["github.issue.create standard"]; got != core.OutcomeAllow {
		t.Fatalf("a write on team: %s", got)
	}
}

// The admin who trusts a domain for a whole service gets the form that leaves other members' connections out, and a version
// in that form activates.
func TestPersonalTrustForTheSharedOnes(t *testing.T) {
	ctx := context.Background()
	e := newPersonalEnv(t, nil)
	src := "version: 1\n" + strings.Replace(personalBase, "trust:\n", "trust:\n  connectors: { github: { domains: [partner.example] } }\n", 1)
	v, err := e.s.Create(ctx, e.ta, e.admin, src)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.s.Get(core.WithPrincipal(ctx, e.adminP()), e.ta, v.Version); err != nil || got.PersonalRefusal == nil || !got.PersonalRefusal.TrustShared {
		t.Fatalf("the version doesn't offer the form: %+v %v", got.PersonalRefusal, err)
	}
	if _, err := e.s.ActivationStepUpDetails(core.WithPrincipal(ctx, e.adminP()), e.ta, strconv.Itoa(v.Version), ""); code(err) != problem.PersonalConnection {
		t.Fatalf("a touch is asked for a version that can't be activated: %v", err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.PersonalConnection || !strings.Contains(err.Error(), `"shared"`) {
		t.Fatalf("activated, or without the form: %v", err)
	}
	d, err := e.s.DraftRule(ctx, e.ta, core.PolicyRuleDraft{Source: src, Kind: DraftTrustShared})
	if err != nil {
		t.Fatal(err)
	}
	// It still trusts more on the shared connections, so it takes the caller's own step-up.
	if v, err = e.s.Create(ctx, e.ta, e.admin, d.Source); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", false); code(err) != problem.StepUpRequired {
		t.Fatalf("activated without a step-up: %v", err)
	}
	e.activate(t, strings.TrimPrefix(d.Source, "version: 1\n"), true)
	if e.keeps(t) != nil {
		t.Fatalf("it reached mine: %+v", e.keeps(t))
	}
}

// A held activation changes nothing before it is approved, mine's kept settings included.
func TestPersonalActivationHeldKeepsNothing(t *testing.T) {
	e := newPersonalEnv(t, fakes.ActivationGate{Held: &core.Approval{ID: "apr_heldheldheldheldheldheldhe"}})
	var held *core.HeldError
	if _, err := e.s.Activate(context.Background(), e.ta, e.create(t, wideWrites), e.admin, "", true); !errors.As(err, &held) {
		t.Fatalf("not held: %v", err)
	}
	if a, _ := e.s.Active(context.Background(), e.ta); a.Version != e.active || e.keeps(t) != nil {
		t.Fatalf("active %d, kept %+v", a.Version, e.keeps(t))
	}
}

// What the workspace tightens holds for a connection that keeps its settings, now and after further versions, and going
// back and forth writes nothing twice. The kept rules stay until B follows the workspace.
func TestPersonalKeptTightens(t *testing.T) {
	const noDelete = "  - { id: no-delete, match: { op: { id: [github.repo.delete] } }, outcome: deny }\n"
	e := newPersonalEnv(t, nil)
	before := e.decides(t, "mine")
	e.activate(t, wideWrites, true)
	e.activate(t, addLine(wideWrites, "rules:\n", noDelete), true)
	after := e.decides(t, "mine")
	if after["github.repo.delete standard"] != core.OutcomeDeny || after["github.issue.create standard"] != before["github.issue.create standard"] {
		t.Fatalf("a deny added while mine keeps its settings: %v, before %v", after, before)
	}
	// Taking the deny away again is a loosening like any other, and it names an exact action: mine keeps the deny too.
	wider := strings.Replace(wideWrites, "shortcut: trusted-writes", "shortcut: full-access", 1)
	e.activate(t, wider, true)
	if got := e.decides(t, "mine"); !maps.Equal(got, after) {
		t.Fatalf("a second loosening widened mine: %v, before %v", got, after)
	}
	kept := e.keeps(t)
	for _, src := range []string{addLine(personalBase, "rules:\n", noDelete), wider} {
		e.activate(t, src, true)
		if got := e.decides(t, "mine"); !maps.Equal(got, after) {
			t.Fatalf("back and forth: %v, before %v", got, after)
		}
	}
	if got := e.keeps(t); got == nil || !slices.Equal(got.Kept, kept.Kept) || !got.Since.Equal(kept.Since) {
		t.Fatalf("kept %+v, before %+v", got, kept)
	}
}

// An owner's entry that can't be read any more closes its connection, instead of leaving the workspace's rules alone on it.
// Another connection goes on.
func TestAnUnreadableEntryClosesItsConnection(t *testing.T) {
	e := newPersonalEnv(t, nil)
	n := 0
	if _, _, err := e.s.SetPersonalPolicy(context.Background(), e.bobP(), e.mine,
		[]byte(`{"rules": [{"id": "no-reads", "match": {"op": {"kind": ["read"]}}, "outcome": "deny"}]}`), "", stepped(&n)); err != nil {
		t.Fatal(err)
	}
	const read, write = "github.issue.get standard", "github.issue.create standard"
	team := e.decides(t, "team")
	if got := e.decides(t, "mine"); got[read] != core.OutcomeDeny || got[write] != core.OutcomeAsk || team[read] != core.OutcomeAllow {
		t.Fatalf("with the owner's rule: mine %v, team %v", got, team)
	}
	if n, err := e.f.AsApp(string(e.ta), `WITH who AS (SELECT set_config('kelso.actor', '`+string(e.bob)+`', true) AS a)
		UPDATE connection_policies SET document = document || '{"unreadable": 1}', version = version + 1
		FROM who WHERE a IS NOT NULL AND workspace_id = $1 AND connection_id = '`+string(e.mine)+`'`); err != nil || n != 1 {
		t.Fatalf("%d entries damaged: %v", n, err)
	}
	e.s.Invalidate(e.ta) // no listener runs here to hear of the change
	for call, got := range e.decides(t, "mine") {
		if got != core.OutcomeDeny {
			t.Errorf("%s on the connection of the unreadable entry: %s", call, got)
		}
	}
	if got := e.decides(t, "team"); !maps.Equal(got, team) {
		t.Errorf("another connection: %v, before %v", got, team)
	}
}

// The database lets anybody but the owner only add marked rules that ask or refuse: no other rule, no change to what is
// there, whoever's name the row carries.
func TestOthersOnlyAddKeptRules(t *testing.T) {
	e := newPersonalEnv(t, nil)
	n := 0
	if _, _, err := e.s.SetPersonalPolicy(context.Background(), e.bobP(), e.mine,
		[]byte(`{"shortcut": "approve-writes", "rules": [{"id": "own", "match": {"op": {"id": ["a.b"]}}, "outcome": "deny"}]}`), "", stepped(&n)); err != nil {
		t.Fatal(err)
	}
	doc := e.f.Scalar(`SELECT document::text FROM connection_policies WHERE workspace_id = $1 AND connection_id = $2`, string(e.ta), string(e.mine)).(string)
	var entry map[string]any
	if err := json.Unmarshal([]byte(doc), &entry); err != nil {
		t.Fatal(err)
	}
	write := func(actor string, change func(m map[string]any, rules []any) []any) error {
		m := maps.Clone(entry)
		m["rules"] = change(m, slices.Clone(entry["rules"].([]any)))
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.f.AsApp(string(e.ta), `WITH who AS (SELECT set_config('kelso.actor', '`+actor+`', true) AS a)
			INSERT INTO connection_policies (workspace_id, connection_id, document, updated_by)
			SELECT $1, '`+string(e.mine)+`', '`+string(raw)+`'::jsonb, '`+string(e.bob)+`' FROM who WHERE a IS NOT NULL
			ON CONFLICT (workspace_id, connection_id) DO UPDATE SET document = EXCLUDED.document, updated_by = EXCLUDED.updated_by`)
		return err
	}
	rule := func(id, outcome string) map[string]any {
		return map[string]any{"id": id, "match": map[string]any{}, "outcome": outcome}
	}
	for name, change := range map[string]func(map[string]any, []any) []any{
		"an allow":           func(_ map[string]any, r []any) []any { return append(r, rule("kept-x", "allow")) },
		"an unmarked rule":   func(_ map[string]any, r []any) []any { return append(r, rule("x", "deny")) },
		"no outcome":         func(_ map[string]any, r []any) []any { return append(r, map[string]any{"id": "kept-x"}) },
		"a removed rule":     func(_ map[string]any, r []any) []any { return r[:0] },
		"a changed rule":     func(_ map[string]any, r []any) []any { return []any{rule("own", "ask")} },
		"a rule put first":   func(_ map[string]any, r []any) []any { return append([]any{rule("kept-x", "deny")}, r...) },
		"another shortcut":   func(m map[string]any, r []any) []any { m["shortcut"] = "full-access"; return r },
		"no shortcut":        func(m map[string]any, r []any) []any { delete(m, "shortcut"); return r },
		"an added field too": func(m map[string]any, r []any) []any { m["more"] = 1; return append(r, rule("kept-x", "deny")) },
	} {
		if err := write(string(e.admin), change); !storetest.Guarded(err, "only a personal connection's owner") {
			t.Errorf("%s: somebody else writes it: %v", name, err)
		}
	}
	for name, rules := range map[string]string{"missing": `{}`, "null": `{"rules": null}`, "an object": `{"rules": {}}`, "a string": `{"rules": "kept-x"}`} {
		for _, prev := range []string{`"shortcut": "approve-writes"`, ""} { // the owner's rules, or none
			doc := strings.TrimSuffix(rules, "}")
			if prev != "" && rules != "{}" {
				doc += ", "
			}
			if _, err := e.f.AsApp(string(e.ta), `WITH who AS (SELECT set_config('kelso.actor', '`+string(e.admin)+`', true) AS a)
				UPDATE connection_policies SET document = '`+doc+prev+`}'::jsonb FROM who WHERE a IS NOT NULL AND workspace_id = $1 AND connection_id = '`+string(e.mine)+`'`); !storetest.Guarded(err, "the rules of a policy entry are a list") {
				t.Errorf("rules %s: somebody else writes it: %v", name, err)
			}
		}
	}
	added := func(_ map[string]any, r []any) []any { return append(r, rule("kept-x", "ask"), rule("kept-y", "deny")) }
	if err := write("", added); !storetest.Guarded(err, "only a personal connection's owner") {
		t.Errorf("nobody in particular writes it: %v", err)
	}
	if err := write(string(e.admin), added); err != nil {
		t.Fatalf("added marked rules: %v", err)
	}
}

// An entry stays with its connection, also when its owner writes it: without it the connection would follow the workspace.
func TestAnEntryStaysWithItsConnection(t *testing.T) {
	e := newPersonalEnv(t, nil)
	e.activate(t, wideWrites, true)
	other := ids.New(ids.PrefixConnection)
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		SELECT workspace_id, $2, 'elsewhere', connector, connector_major, broker_group_id, status, origin, scope, owner_user_id
		FROM connections WHERE id = $1`, string(e.mine), other)
	for name, actor := range map[string]string{"its owner": string(e.bob), "an admin": string(e.admin)} {
		for _, set := range []string{"connection_id = '" + other + "'", "connection_id = '" + other + `', document = '{"rules": []}'`, "workspace_id = '" + string(e.tb) + "'"} {
			if _, err := e.f.AsApp(string(e.ta), `WITH who AS (SELECT set_config('kelso.actor', '`+actor+`', true) AS a)
				UPDATE connection_policies SET `+set+` FROM who WHERE a IS NOT NULL AND workspace_id = $1 AND connection_id = '`+string(e.mine)+`'`); !storetest.Guarded(err, "a policy entry stays with its connection") &&
				(!strings.HasPrefix(set, "workspace_id") || !storetest.Guarded(err, "only a personal connection's owner")) {
				t.Errorf("%s moves the entry (%s): %v", name, set, err)
			}
		}
	}
	if e.keeps(t) == nil {
		t.Fatal("mine lost what it keeps")
	}
}

// An admin tightens the workspace and B lets mine follow it again, both while the policy is being loaded: whichever
// statement they fall between, the load doesn't put the loose version together with the entry that no longer keeps
// anything, which neither moment had.
func TestPolicyLoadsAVersionWithItsEntries(t *testing.T) {
	e := newPersonalEnv(t, nil)
	for at, fired := 1, true; fired; at++ {
		e.activate(t, wideWrites, true)
		if got := e.decides(t, "mine")["github.issue.create standard"]; got != core.OutcomeAsk {
			t.Fatalf("a write on mine before: %s", got)
		}
		fired = false
		before := func(n int) {
			if n != at {
				return
			}
			fired = true
			e.activate(t, personalBase, true)
			n = 0
			if _, err := e.s.FollowWorkspace(context.Background(), e.bobP(), e.mine, stepped(&n)); err != nil {
				t.Error(err)
			}
		}
		loading := &personalEnv{storeEnv: &storeEnv{ta: e.ta}, bob: e.bob, mine: e.mine, team: e.team}
		loading.s = NewStore(StoreConfig{Clock: e.clock, WithWorkspace: func(_ context.Context, wsp core.WorkspaceID, fn func(*store.Queries) error) error {
			return storetest.BeforeStatements(t, e.db.AppDSN, wsp, before, fn)
		}})
		p, err := loading.s.LatestPolicy(context.Background(), e.ta)
		if err != nil {
			t.Fatal(err)
		}
		d := personalDesc("mine", e.mine, "personal", op("github.issue.create", "write", 2), func(d *core.Descriptor) {
			d.Workspace, d.Connection.Owner = e.ta, e.bob
			d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.bob), agent}}
		})
		if got := Evaluate(p, d, core.DecisionContext{}).Decision.Outcome; got != core.OutcomeAsk {
			t.Errorf("both before statement %d of the load: a write on mine is %s", at, got)
		}
		if at == 1 && !fired {
			t.Fatal("nothing ran while the policy was loaded")
		}
	}
}

// Only B, and only with a step-up, lets B's connection follow the workspace again. Nothing kept needs no step-up and
// changes nothing.
func TestPersonalFollowWorkspace(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	n := 0
	if v, err := e.s.FollowWorkspace(ctx, e.bobP(), e.mine, stepped(&n)); err != nil || v.Kept != nil || n != 0 {
		t.Fatalf("nothing kept: %+v %v, %d step-ups", v, err, n)
	}
	e.activate(t, wideWrites, true)
	agentOfBob := e.bobP()
	agentOfBob.ID, agentOfBob.Kind = agent, "agent"
	agentOfBob.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.bob), agent}}
	carol := e.principal(core.PrincipalID(e.f.ManagedUser(string(e.ta), "carol", "member")), core.ScopeAdminPersonalConnections)
	for name, c := range map[string]struct {
		p    core.Principal
		want problem.Code
	}{"an admin": {e.adminP(), problem.PersonalConnection}, "another member": {carol, problem.NotFound}, "B's agent": {agentOfBob, problem.NotFound}} {
		if _, err := e.s.FollowWorkspace(ctx, c.p, e.mine, stepped(&n)); code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.s.FollowWorkspace(ctx, e.bobP(), e.mine, nil); code(err) != problem.StepUpRequired || n != 0 {
		t.Fatalf("B without a step-up: %v, %d step-ups", err, n)
	}
	if e.keeps(t) == nil || e.decides(t, "mine")["github.issue.create standard"] != core.OutcomeAsk {
		t.Fatal("a refused request loosened mine")
	}
	// What B set themselves stays, also when they changed a kept rule.
	cur, err := e.s.PersonalPolicy(ctx, e.bobP(), e.mine)
	if err != nil {
		t.Fatal(err)
	}
	own := mustEntry(t, `{"rules": [{"id": "own", "match": {"op": {"id": ["github.repo.delete"]}}, "outcome": "deny"}]}`)
	own.Rules = append(slices.Clone(cur.Entry.Rules), own.Rules...)
	raw, err := own.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if v, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, raw, "", nil); err != nil || v.Kept == nil || !v.Kept.Since.Equal(cur.Kept.Since) {
		t.Fatalf("B adds a rule: %+v %v", v.Kept, err)
	}
	lines, err := e.s.FollowStepUpDetails(ctx, e.bobP(), "mine")
	if err != nil || len(lines) < 2 || lines[0] != LooseningHeading || !strings.Contains(strings.Join(lines, "\n"), "kept since") {
		t.Fatalf("the step-up's lines: %q %v", lines, err)
	}
	v, err := e.s.FollowWorkspace(ctx, e.bobP(), "mine", stepped(&n))
	if err != nil || v.Kept != nil || n != 1 || e.keeps(t) != nil {
		t.Fatalf("B follows: %+v %v, %d step-ups", v, err, n)
	}
	if got := e.decides(t, "mine"); got["github.issue.create standard"] != core.OutcomeAllow || got["github.repo.delete standard"] != core.OutcomeDeny {
		t.Fatalf("after following: %v", got)
	}
	if !e.audited(audit.EventConnectionFollowsWorkspace, func(f map[string]any) bool {
		return f["connection"] == string(e.mine) && f["actor"] == string(e.bob) && f["step_up"] == true
	}) {
		t.Fatalf("the log: %+v", e.audit.Entries())
	}
}

// A notice about what loosened for everybody goes at its owner's word, without a step-up: that loosens nothing.
func TestPersonalNoticeAlone(t *testing.T) {
	e := newPersonalEnv(t, nil)
	e.activate(t, strings.Replace(personalBase, "mine: { mode: enforce }", "mine: { mode: audit }", 1), true)
	if k := e.keeps(t); k == nil || len(k.Kept) != 0 || len(k.Loosened) == 0 {
		t.Fatalf("the notice: %+v", k)
	}
	if v, err := e.s.FollowWorkspace(context.Background(), e.bobP(), e.mine, nil); err != nil || v.Kept != nil || e.keeps(t) != nil {
		t.Fatalf("read: %+v %v", v, err)
	}
}

// A connection that keeps its settings goes on keeping them under a new label.
func TestPersonalKeptThroughARename(t *testing.T) {
	e := newPersonalEnv(t, nil)
	before := e.decides(t, "mine")
	e.activate(t, wideWrites, true)
	e.f.Exec(`UPDATE connections SET label = 'renamed' WHERE workspace_id = $1 AND id = $2`, string(e.ta), string(e.mine))
	e.s.Invalidate(e.ta)
	if got := e.decides(t, "renamed"); !maps.Equal(got, before) || e.keeps(t) == nil {
		t.Fatalf("renamed: %v, before %v, kept %+v", got, before, e.keeps(t))
	}
}

// The other activation paths leave a personal connection as it is too: they all activate through the same step. A new
// connection's entry doesn't touch mine; a version without mine's entry stops mine, and writing an empty entry back
// later, with an allow beside it, gives it what it had and no more.
func TestPersonalActivationEveryPath(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	strict := strings.Replace(personalBase, "permissions: { shortcut: approve-writes }", "permissions: { shortcut: approve-writes, services: { mine: { shortcut: read-only } } }", 1)
	e.activate(t, strict, true)
	before := e.decides(t, "mine")
	if _, err := e.s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("other"), Label: "other"}, ShortcutFullAccess, nil, e.admin); err != nil {
		t.Fatal(err)
	}
	if e.keeps(t) != nil {
		t.Fatal("a new connection's entry touched mine")
	}
	e.activate(t, strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, other: {}", 1), true)
	if got := e.decides(t, "mine")["github.issue.get standard"]; got != core.OutcomeDeny {
		t.Fatalf("a read on mine without its entry: %s", got)
	}
	e.activate(t, strings.Replace(wideWrites, "team: {}, mine: {}", "team: {}, mine: {}, other: {}", 1), true)
	if got := e.decides(t, "mine"); !maps.Equal(got, before) {
		t.Fatalf("mine's entry dropped and written back empty: %v, before %v", got, before)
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
	// The word alone says nothing of the reach: what holds is the workspace's, then the entry's, then an admin's cap.
	reach := func(want core.PermissionReach) {
		t.Helper()
		if v, err := e.s.PersonalPolicy(ctx, e.bobP(), e.mine); err != nil || v.Reach != want {
			t.Fatalf("reach %+v, %v; want %+v", v.Reach, err, want)
		}
	}
	strict, full := shortcutReach(""), shortcutReach(ShortcutFullAccess)
	reach(strict)
	v, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, []byte(`{"shortcut": "full-access", "marked": "follow", "unknown": "allow", "tool_definitions": "any", "sensitive": "mark"}`), "", stepped(&n))
	if err != nil || v.Reach != full {
		t.Fatalf("the answer to the change says %+v, %v", v.Reach, err)
	}
	reach(full)
	e.activate(t, strings.Replace(personalBase, "shortcut: approve-writes", "shortcut: approve-writes, services: { mine: { tool_definitions: pinned } }", 1), false)
	reach(core.PermissionReach{Marked: MarkedFollow, Unknown: UnknownAllow, ToolDefinitions: ToolDefinitionsPinned, Sensitive: SensitiveMark})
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
			// What watches compare (DecidingVersion) changes with each of the three, and only then.
			deciding := func(document [32]byte) string {
				v, err := e.s.DecidingVersion(ctx, e.ta, document[:])
				if err != nil {
					t.Fatal(err)
				}
				return string(v)
			}
			before := deciding(was.PolicyVersion)
			if deciding(was.PolicyVersion) != before {
				t.Fatal("the deciding version changed by itself")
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
			if deciding(now.PolicyVersion) == before {
				t.Fatal("the deciding version is still the old one")
			}
			if got := eng.Decide(ctx, d, core.DecisionContext{}).Outcome; got != c.want {
				t.Fatalf("an ordinary decision after it: %s", got)
			}
		})
	}
}

// Refusals are recorded although their transaction rolls back: an activation that adds top_direct where the workspace
// confirms upstream (policy.activation_refused, naming the version), an admin's GET or PUT on B's entry and B's widening without
// step-up (connection.policy_refused). connection.policy_changed carries the step-up and the entry before and after.
func TestPersonalRefusalsAudited(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	find := func(event string, ok func(map[string]any) bool) bool {
		return slices.ContainsFunc(e.audit.Entries(), func(a core.AuditEntry) bool { return a.Event == event && ok(a.Fields) })
	}
	e.f.Exec(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}', '{"method": "upstream"}') WHERE workspace_id = $1`, string(e.ta))
	top := e.create(t, strings.Replace(personalBase, "team: {}", "team: { top_direct: [github.repo.delete] }", 1))
	if _, err := e.s.Activate(ctx, e.ta, top, e.admin, "", true); code(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("adding top_direct in upstream mode: %v", err)
	}
	if !find("policy.activation_refused", func(f map[string]any) bool {
		return f["code"] == string(problem.ConfirmationMethodMismatch) && f["version"] == top && f["actor"] == string(e.admin)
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
// activation by the owner, with this request's step-up (core.WithStepUp), with their touch over a change set or a setup
// mode that listed why it widens the connection (core.WithOwnerTouch), or as the run of a held activation the owner asked
// for (core.WithApproved). Without one of these mine keeps its settings, as under an admin's step-up.
func TestPersonalActivationByOwner(t *testing.T) {
	ctx := context.Background()
	keeps := func(e *personalEnv, name string, ctx context.Context, n int, by core.PrincipalID) {
		t.Helper()
		before := e.decides(t, "mine")
		if _, err := e.s.Activate(ctx, e.ta, n, by, "", true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if e.keeps(t) == nil || !maps.Equal(before, e.decides(t, "mine")) {
			t.Fatalf("%s widened mine: %v, before %v", name, e.decides(t, "mine"), before)
		}
		// Back to the start, for the next one.
		if _, err := e.s.Activate(context.Background(), e.ta, e.active, e.admin, "", true); err != nil {
			t.Fatal(err)
		}
		touches := 0
		if _, err := e.s.FollowWorkspace(context.Background(), e.bobP(), e.mine, stepped(&touches)); err != nil || e.keeps(t) != nil {
			t.Fatalf("%s: mine doesn't follow again: %v", name, err)
		}
	}
	for _, c := range personalWideningCases {
		if !c.widens {
			continue
		}
		e := newPersonalEnv(t, nil)
		n := e.create(t, c.next)
		got, err := e.s.Activate(e.shownStepUp(t, n), e.ta, n, core.PrincipalID(e.bob), "", true)
		if err != nil || got.Version != n || len(got.KeepsSettings) != 0 || e.keeps(t) != nil {
			t.Fatalf("%s: the owner with step-up: %+v %v, kept %+v", c.name, got, err, e.keeps(t))
		}
		if !e.audited("policy.activated", func(f map[string]any) bool {
			ids, _ := f["owner_widened"].([]string)
			return f["version"] == int32(n) && slices.Equal(ids, []string{string(e.mine)})
		}) {
			t.Fatalf("%s: policy.activated names the owner's widened connection: %+v", c.name, e.audit.Entries())
		}
	}

	e := newPersonalEnv(t, nil)
	bob := core.PrincipalID(e.bob)
	wide := e.create(t, wideWrites)
	lines, err := e.s.ActivationWidening(ctx, e.ta, wide)
	if err != nil || !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "personal connection "+string(e.mine)+": ") }) {
		t.Fatalf("the lines a change set lists: %q %v", lines, err)
	}
	approved := core.WithApproved(ctx, "apr_heldheldheldheldheldheldhe")
	keeps(e, "the owner without a confirmation", ctx, wide, bob)
	keeps(e, "an admin with step-up", e.shownStepUp(t, wide), wide, e.admin)
	keeps(e, "an admin's touch over a set that listed mine", core.WithOwnerTouch(ctx, lines), wide, e.admin)
	keeps(e, "an admin's undo of a set", core.WithOwnerUndo(ctx), wide, e.admin)
	keeps(e, "the owner's touch over a set that didn't list mine", core.WithOwnerTouch(ctx, []string{"rule w (allow) is new or less restrictive"}), wide, bob)
	keeps(e, "the owner's touch over a set that listed something else about mine",
		core.WithOwnerTouch(ctx, []string{"personal connection " + string(e.mine) + ": permissions: other_changes"}), wide, bob)
	byName := make([]string, len(lines)) // what a set would list for the connection that had the name before
	for i, l := range lines {
		byName[i] = strings.ReplaceAll(l, string(e.mine), "mine")
	}
	keeps(e, "the owner's touch over a set that listed the name mine, not the connection", core.WithOwnerTouch(ctx, byName), wide, bob)
	keeps(e, "an approved activation whose hold didn't bind mine", approved, wide, bob)
	keeps(e, "an approved activation whose hold bound another connection", core.WithOwnerConfirmed(approved, []core.ConnectionID{"con_other"}), wide, bob)
	for name, ctx := range map[string]context.Context{
		"the owner's touch over a set that listed mine": core.WithOwnerTouch(ctx, lines),
		"the owner's undo of a set":                     core.WithOwnerUndo(ctx),
		"an approved activation the owner asked for":    core.WithOwnerConfirmed(approved, []core.ConnectionID{e.mine}),
	} {
		if _, err := e.s.Activate(ctx, e.ta, wide, bob, "", true); err != nil || e.keeps(t) != nil ||
			e.decides(t, "mine")["github.issue.create standard"] != core.OutcomeAllow {
			t.Fatalf("%s: %v, kept %+v", name, err, e.keeps(t))
		}
		if _, err := e.s.Activate(ctx, e.ta, e.active, e.admin, "", true); err != nil {
			t.Fatal(err)
		}
	}

	// Another member's personal connection in the same version keeps its settings, the owner's follows.
	carol := e.f.ManagedUser(string(e.ta), "carol", "member")
	hers := string(conID("hers"))
	group := e.f.Scalar(`SELECT broker_group_id FROM connections WHERE workspace_id = $1 AND id = $2`, string(e.ta), string(e.mine)).(string)
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'hers', 'github', 1, $3, 'active', 'local', 'personal', $4)`, string(e.ta), hers, group, carol)
	both := strings.Replace(personalBase, "team: {}, mine: {}", "team: {}, mine: {}, hers: {}", 1)
	e.activate(t, both, true)
	n := e.create(t, strings.Replace(wideWrites, "team: {}, mine: {}", "team: {}, mine: {}, hers: {}", 1))
	asBob := core.WithPrincipal(ctx, e.bobP())
	v, err := e.s.Get(asBob, e.ta, n)
	if err != nil || !slices.Equal(v.KeepsSettings, []string{"hers"}) ||
		slices.ContainsFunc(v.WideningReasons, func(r string) bool { return strings.Contains(r, "hers") || strings.Contains(r, hers) }) ||
		!slices.ContainsFunc(v.WideningReasons, func(r string) bool { return strings.Contains(r, "personal connection "+string(e.mine)) }) {
		t.Fatalf("the version as B sees it: %+v %v", v, err)
	}
	shown, err := e.s.ActivationStepUpDetails(asBob, e.ta, strconv.Itoa(n), "")
	if err != nil || !slices.ContainsFunc(shown, func(l string) bool { return strings.Contains(l, "personal connection hers of another member keeps") }) ||
		slices.ContainsFunc(shown, func(l string) bool { return strings.Contains(l, "permissions for "+hers) }) {
		t.Fatalf("what B's step-up shows: %q %v", shown, err)
	}
	stepped, _ := core.WithStepUpShown(asBob)
	core.VerifiedStepUpShown(stepped, shown)
	got, err := e.s.Activate(core.WithStepUp(stepped), e.ta, n, bob, "", true)
	if err != nil || !slices.Equal(got.KeepsSettings, []string{"hers"}) || e.keeps(t) != nil {
		t.Fatalf("a version that widens another member's connection too: %+v %v", got, err)
	}
	if c := e.f.Scalar(`SELECT count(*) FROM connection_policies WHERE workspace_id = $1 AND connection_id = $2 AND notice IS NOT NULL`, string(e.ta), hers); c != int64(1) {
		t.Fatalf("hers has %v notices", c)
	}
}

// Pinning a vendor MCP tool on a personal connection (kelso mcp pin, through the permission settings) is a widening
// of it: its owner pins with their step-up. A pin by an admin, or by the owner without a confirmation, is
// refused.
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
		st["services"] = map[string]any{string(e.mine): map[string]any{"tools": map[string]string{"draft_message": "sha256:" + strings.Repeat("ab", 32)}}}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.s.PutPermissions(ctx, e.ta, by, raw, nil, cur.ETag, stepUp, "en")
		return err
	}
	mine := core.ConnectionRef{ID: e.mine, Label: "mine"}
	for name, try := range map[string]func() error{
		"an admin":                 func() error { return pin(core.WithStepUp(ctx), e.admin, true) },
		"B without a confirmation": func() error { return pin(ctx, core.PrincipalID(e.bob), true) },
	} {
		if err := try(); code(err) != problem.PersonalConnection {
			t.Fatalf("%s: %v", name, err)
		}
		if pins, _, err := NewEngine(e.s).Pins(ctx, e.ta, mine, false); err != nil || len(pins) != 0 {
			t.Fatalf("%s pinned a tool on B's connection: %v %v", name, pins, err)
		}
	}
	if err := pin(core.WithStepUp(ctx), core.PrincipalID(e.bob), false); code(err) != problem.StepUpRequired {
		t.Fatalf("B's pin without the step-up the store asks for: %v", err)
	}
	if err := pin(core.WithStepUp(ctx), core.PrincipalID(e.bob), true); err != nil {
		t.Fatalf("B pins on B's connection: %v", err)
	}
	if pins, _, err := NewEngine(e.s).Pins(ctx, e.ta, mine, false); err != nil || len(pins["draft_message"]) != 32 {
		t.Fatalf("the pin: %v %v", pins, err)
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
	if !got.Widening || !slices.ContainsFunc(got.WideningReasons, func(r string) bool { return strings.Contains(r, "personal connection "+string(e.mine)) }) {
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
	if !pv.Widening || !slices.ContainsFunc(pv.WideningReasons, func(r string) bool { return strings.Contains(r, "personal connection "+string(e.mine)) }) {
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
