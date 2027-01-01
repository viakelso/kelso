package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// permCons is one GitHub connection with a few ops of each category, two of which share a label.
func permCons() []core.PermissionConnection {
	def := func(id, kind string, risk int, effects []string, explicit bool, en string) core.OpDef {
		return core.OpDef{Op: core.OpRef{ID: id, Version: 1, Kind: kind, Risk: risk, Effects: effects, Explicit: explicit},
			Title: id, Labels: map[string]manifest.OpMessage{"en": {Label: en, Description: en + "."}}}
	}
	return []core.PermissionConnection{{
		Connection: core.ConnectionRef{ID: conID("github-org"), Label: "github-org", Connector: "github", Access: "read_write"},
		Ops: []core.OpDef{
			def("github.issue.list", "read", 1, nil, false, "Read issues"),
			def("github.search.issues", "read", 1, nil, true, "Search all issues"),
			def("github.issue.label.add", "write", 2, []string{"outward"}, false, "Label issues"),
			def("github.issue.label.remove", "write", 2, nil, false, "Label issues"),
			def("github.issue.comment.create", "write", 3, []string{"outward"}, false, "Comment on issues"),
			def("github.repo.delete", "write", 4, []string{"destructive", "irreversible"}, false, "Delete repositories"),
		},
	}}
}

const srcPerms = `
version: 1
connections: { github-org: {} }
rules:
  - { id: no-delete, match: { op: { id: [github.repo.delete] } }, outcome: ask }
`

func TestStorePermissions(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s, cons := e.s, permCons()
	v1, err := s.Create(ctx, e.ta, owner, srcPerms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, v1.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}

	// GET: the default shortcut, resolved for the connection, with the policy's rule.
	view, err := s.Permissions(ctx, e.ta, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	if view.Version != 1 || view.ETag == "" || view.Shortcut != ShortcutTrustedWrites || len(view.Services) != 1 ||
		view.Changed != nil || view.Steering != SteeringOff || view.Services[0].Steering != SteeringOff {
		t.Fatalf("view: %+v", view)
	}
	gs := view.Services[0]
	if gs.Connection != "github-org" || gs.Connector != "github" || gs.Own || gs.Shortcut != ShortcutTrustedWrites ||
		gs.Permissions["high_risk"] != core.OutcomeAsk || !slices.Equal(gs.ConfirmBy["write"], []string{"person"}) {
		t.Fatalf("service: %+v", gs)
	}
	if len(view.Rules) != 1 || view.Rules[0].ID != "no-delete" || view.Rules[0].Outcome != core.OutcomeAsk {
		t.Fatalf("rules: %+v", view.Rules)
	}

	// Preview full-access: it loosens, says so, and lists each action under its strictest category.
	full := json.RawMessage(`{"shortcut": "full-access"}`)
	pv, err := s.PreviewPermissions(ctx, e.ta, full, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !pv.Widening || len(pv.WideningReasons) == 0 || pv.Shortcut != ShortcutFullAccess ||
		pv.Summary != "Agents can read, make changes, send and publish and take risky actions without asking." {
		t.Fatalf("preview: %+v", pv)
	}
	if len(pv.Services) != 1 || len(pv.Services[0].Categories) != 4 {
		t.Fatalf("preview services: %+v", pv.Services)
	}
	cats := pv.Services[0].Categories
	if cats[3].Name != "Risky actions" || len(cats[1].Actions) != 1 || cats[1].Actions[0].Label != "Label issues" ||
		len(cats[1].Actions[0].Ops) != 2 || cats[1].Actions[0].Permission != core.OutcomeAllow {
		t.Fatalf("write actions: %+v", cats[1])
	}
	marked := func(cats []core.PermissionCategory) (a *core.PermissionAction) {
		for i := range cats[0].Actions {
			if cats[0].Actions[i].Explicit {
				a = &cats[0].Actions[i]
			}
		}
		return a
	}
	var del *core.PermissionAction
	if len(cats[3].Actions) == 1 {
		del = &cats[3].Actions[0]
	}
	// Full access reaches an explicit op, the four alone don't; a policy rule still asks before deleting a repository.
	if a := marked(cats); a == nil || a.DecidedBy != "category" || a.Permission != core.OutcomeAllow || a.Coverage != core.CoverageCovered {
		t.Fatalf("explicit action under full access: %+v", a)
	}
	four, err := s.PreviewPermissions(ctx, e.ta, json.RawMessage(`{"read": "allow", "write": "allow", "outward": "allow", "high_risk": "allow"}`), cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	if a := marked(four.Services[0].Categories); a == nil || a.DecidedBy != "rules" || a.Permission != "" || a.Coverage != core.CoverageNeedsRule {
		t.Fatalf("explicit action under the four: %+v", a)
	}
	if del == nil || del.Permission != core.OutcomeAllow || len(del.Rules) != 1 || del.Rules[0].ID != "no-delete" {
		t.Fatalf("risky action: %+v", del)
	}
	// A locale kelso doesn't ship reads in English.
	other, err := s.PreviewPermissions(ctx, e.ta, json.RawMessage(`{"shortcut": "approve-writes"}`), cons, "ru-RU")
	if err != nil {
		t.Fatal(err)
	}
	if other.Widening || other.Categories[3].Name != "Risky actions" ||
		other.Summary != "Agents can read without asking. They ask you before they make changes, send and publish or take risky actions." ||
		other.Services[0].Categories[1].Actions[0].Label != "Label issues" {
		t.Fatalf("ru-RU preview: %+v", other)
	}

	// PUT: If-Match is required and must be the active version's.
	if _, err := s.PutPermissions(ctx, e.ta, owner, full, cons, "", true, "en"); code(err) != problem.InvalidInput {
		t.Fatalf("no If-Match: %v", err)
	}
	if _, err := s.PutPermissions(ctx, e.ta, owner, full, cons, `"stale"`, true, "en"); code(err) != problem.Conflict {
		t.Fatalf("stale If-Match: %v", err)
	}
	// A loosening needs the step-up, and stores nothing without it.
	if _, err := s.PutPermissions(ctx, e.ta, owner, full, cons, view.ETag, false, "en"); code(err) != problem.StepUpRequired ||
		!strings.Contains(err.Error(), "permissions") {
		t.Fatalf("loosening without step-up: %v", err)
	}
	if a, _ := s.Active(ctx, e.ta); a.Version != 1 {
		t.Fatalf("a refused loosening stored a version: %+v", a)
	}
	// A tightening applies at once.
	tight, err := s.PutPermissions(ctx, e.ta, owner, json.RawMessage(`{"shortcut": "approve-writes"}`), cons, view.ETag, false, "en")
	if err != nil {
		t.Fatal(err)
	}
	if tight.Version != 2 || tight.ETag == view.ETag || !*tight.Changed || *tight.Widening || tight.Shortcut != ShortcutApproveWrites {
		t.Fatalf("tightened: %+v", tight)
	}
	// The same settings again change nothing.
	same, err := s.PutPermissions(ctx, e.ta, owner, json.RawMessage(`{"read":"allow","write":"ask","outward":"ask","high_risk":"ask"}`), cons, tight.ETag, false, "en")
	if err != nil || *same.Changed || same.Version != 2 {
		t.Fatalf("unchanged: %+v %v", same, err)
	}
	// A per-action override sent without categories records the op's current ones; allowing a risky action is a
	// loosening.
	ov := json.RawMessage(`{"shortcut":"approve-writes","services":{"` + string(conID("github-org")) + `":{"ops":{"github.repo.delete":{"permission":"allow"}}}}}`)
	if _, err := s.PutPermissions(ctx, e.ta, owner, ov, cons, tight.ETag, false, "en"); code(err) != problem.StepUpRequired {
		t.Fatalf("allow override without step-up: %v", err)
	}
	loose, err := s.PutPermissions(ctx, e.ta, owner, ov, cons, tight.ETag, true, "en")
	if err != nil {
		t.Fatal(err)
	}
	o := loose.Services[0].Overrides
	if !*loose.Widening || !loose.Services[0].Own || len(o) != 1 || o[0].Label != "Delete repositories" ||
		!slices.Equal(o[0].Categories, []string{"high_risk"}) || o[0].ChangedSince {
		t.Fatalf("override: %+v", loose)
	}
	var changed map[string]any
	for _, en := range e.audit.Entries() {
		if en.Event == "permissions.changed" {
			changed = en.Fields
		}
	}
	if changed == nil || changed["widening"] != true || changed["step_up"] != true || changed["old"] == nil {
		t.Fatalf("audit: %+v", changed)
	}

	// An override set when the op was in fewer categories stops applying, and both views say so.
	stale := json.RawMessage(`{"shortcut":"approve-writes","services":{"` + string(conID("github-org")) + `":{"ops":{"github.repo.delete":{"permission":"allow","categories":["write"]}}}}}`)
	// (Recording other categories counts as a loosening: the widening check doesn't know which are fewer.)
	if _, err := s.PutPermissions(ctx, e.ta, owner, stale, cons, loose.ETag, true, "en"); err != nil {
		t.Fatal(err)
	}
	sv, err := s.Permissions(ctx, e.ta, cons, "en")
	if err != nil || !sv.Services[0].Overrides[0].ChangedSince {
		t.Fatalf("stale override in view: %+v %v", sv, err)
	}
	sp, err := s.PreviewPermissions(ctx, e.ta, stale, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	if d := sp.Services[0].Categories[3].Actions[0]; !d.ChangedSinceSet || d.DecidedBy != "category" || d.Permission != core.OutcomeAsk {
		t.Fatalf("stale override in preview: %+v", d)
	}

	// The protection against steering: ask for the workspace with one service off previews as such; turning it on
	// applies at once, turning it off again is a loosening.
	steer := json.RawMessage(`{"shortcut":"approve-writes","steering":"ask"}`)
	stp, err := s.PreviewPermissions(ctx, e.ta, json.RawMessage(`{"shortcut":"approve-writes","steering":"ask","services":{"`+string(conID("github-org"))+`":{"steering":"off"}}}`), cons, "en")
	if err != nil || stp.Steering != SteeringAsk || stp.Services[0].Steering != SteeringOff {
		t.Fatalf("steering preview: %+v %v", stp, err)
	}
	cur, err := s.Permissions(ctx, e.ta, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	on, err := s.PutPermissions(ctx, e.ta, owner, steer, cons, cur.ETag, false, "en")
	if err != nil || on.Steering != SteeringAsk || on.Services[0].Steering != SteeringAsk || !*on.Changed {
		t.Fatalf("steering on: %+v %v", on, err)
	}
	if _, err := s.PutPermissions(ctx, e.ta, owner, json.RawMessage(`{"shortcut":"approve-writes"}`), cons, on.ETag, false, "en"); code(err) != problem.StepUpRequired {
		t.Fatalf("steering off without step-up: %v", err)
	}

	// Bad documents are invalid input, naming the path.
	for name, body := range map[string]string{
		"unknown field":   `{"read":"allow","write":"allow","outward":"ask","high_risk":"ask","steer":"off"}`,
		"bad permission":  `{"shortcut":"approve-writes","write":"maybe"}`,
		"missing":         `{"read":"allow"}`,
		"unknown service": `{"shortcut":"approve-writes","services":{"` + string(conID("nope")) + `":{"read":"deny"}}}`,
		"unknown op":      `{"shortcut":"approve-writes","services":{"` + string(conID("github-org")) + `":{"ops":{"github.nope.get":{"permission":"allow"}}}}}`,
		"two objects":     `{"shortcut":"approve-writes"} {}`,
		"bad steering":    `{"shortcut":"approve-writes","steering":"maybe"}`,
	} {
		if _, err := s.PreviewPermissions(ctx, e.ta, json.RawMessage(body), cons, "en"); code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Before the first version the settings are the defaults, and what is saved over them is the first version: a loosening
// of the defaults needs the step-up and says what it loosens, a tightening doesn't. The first connection keeps both.
func TestPermissionsBeforeTheFirstConnection(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		shortcut string
		loosens  bool
		write    core.Outcome
		highRisk core.Outcome
	}{
		{ShortcutFullAccess, true, core.OutcomeAllow, core.OutcomeAllow},
		{ShortcutReadOnly, false, core.OutcomeDeny, core.OutcomeDeny},
		{DefaultShortcut, false, core.OutcomeAllow, core.OutcomeAsk}, // chosen as they are: the first version all the same
	} {
		t.Run(tc.shortcut, func(t *testing.T) {
			e := newStoreEnv(t, nil)
			s, body := e.s, json.RawMessage(`{"shortcut": "`+tc.shortcut+`"}`)
			view, err := s.Permissions(ctx, e.ta, nil, "en")
			if err != nil {
				t.Fatal(err)
			}
			if view.Version != 0 || view.ETag != core.NoPolicyETag || view.Shortcut != DefaultShortcut || view.Steering != SteeringOff ||
				len(view.Services) != 0 || len(view.Rules) != 0 {
				t.Fatalf("view: %+v", view)
			}
			pv, err := s.PreviewPermissions(ctx, e.ta, body, nil, "en")
			if err != nil || pv.Widening != tc.loosens || pv.Shortcut != tc.shortcut {
				t.Fatalf("preview: %+v %v", pv, err)
			}
			lines, err := s.PermissionsStepUpDetails(ctx, e.ta, body, view.ETag)
			if err != nil || (len(lines) > 1) != tc.loosens {
				t.Fatalf("step-up lines: %q %v", lines, err)
			}
			if _, err := s.PutPermissions(ctx, e.ta, owner, body, nil, `"x"`, true, "en"); code(err) != problem.Conflict {
				t.Fatalf("another ETag: %v", err)
			}
			if tc.loosens {
				if _, err := s.PutPermissions(ctx, e.ta, owner, body, nil, view.ETag, false, "en"); code(err) != problem.StepUpRequired {
					t.Fatalf("loosened without a step-up: %v", err)
				}
				if v, err := s.Permissions(ctx, e.ta, nil, "en"); err != nil || v.Version != 0 {
					t.Fatalf("a refused change was stored: %+v %v", v, err)
				}
			}
			first, err := s.PutPermissions(ctx, e.ta, owner, body, nil, view.ETag, tc.loosens, "en")
			if err != nil || first.Version != 1 || first.Shortcut != tc.shortcut || !*first.Changed || *first.Widening != tc.loosens {
				t.Fatalf("first version: %+v %v", first, err)
			}
			// The ETag said that there is no version: the second of two first choices doesn't replace the other.
			if _, err := s.PutPermissions(ctx, e.ta, owner, body, nil, view.ETag, true, "en"); code(err) != problem.Conflict {
				t.Fatalf("a second first version: %v", err)
			}
			person := team.New(t, e.db).Scalar(`SELECT id FROM users WHERE workspace_id = $1 LIMIT 1`, string(e.ta)).(string)
			for _, con := range []core.ConnectionRef{pendingPolicyConnection(t, e, "shared", ""),
				pendingPolicyConnection(t, e, "own", core.UserID(person))} {
				if _, err := s.EnsureConnection(ctx, e.ta, con, "", nil, owner); err != nil {
					t.Fatal(err)
				}
			}
			after, err := s.Permissions(ctx, e.ta, nil, "en")
			if err != nil || after.Shortcut != tc.shortcut || len(after.Services) != 2 {
				t.Fatalf("after the first connections: %+v %v", after, err)
			}
			for _, c := range after.Services {
				if c.Own || c.Permissions["write"] != tc.write || c.Permissions["high_risk"] != tc.highRisk {
					t.Errorf("%s: %+v", c.Connection, c)
				}
			}
		})
	}
}

// The two-person rule holds a first version that loosens the defaults, and only that; approved, it is activated while
// there is still none.
func TestFirstPermissionsAskTheGate(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	g := &recordingGate{held: core.Approval{ID: "apr_held"}}
	s := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit, Gate: g})
	var h *core.HeldError
	if _, err := s.PutPermissions(ctx, e.ta, owner, json.RawMessage(`{"shortcut":"full-access"}`), nil, core.NoPolicyETag, true, "en"); !errors.As(err, &h) ||
		len(g.holds) != 1 || g.holds[0].ActiveETag != "" {
		t.Fatalf("loosening: %v %+v", err, g.holds)
	}
	if v, err := s.Permissions(ctx, e.ta, nil, "en"); err != nil || v.Version != 0 || v.Shortcut != DefaultShortcut {
		t.Fatalf("a held change is active: %+v %v", v, err)
	}
	if v, err := s.PutPermissions(ctx, e.tb, owner, json.RawMessage(`{"shortcut":"read-only"}`), nil, core.NoPolicyETag, false, "en"); err != nil ||
		v.Shortcut != ShortcutReadOnly || len(g.holds) != 1 {
		t.Fatalf("tightening: %+v %v %+v", v, err, g.holds)
	}
	if _, err := e.s.Activate(ctx, e.ta, g.holds[0].Version, owner, core.NoActiveVersion, true); err != nil {
		t.Fatalf("approved: %v", err)
	}
	if v, err := s.Permissions(ctx, e.ta, nil, "en"); err != nil || v.Shortcut != ShortcutFullAccess {
		t.Fatalf("approved: %+v %v", v, err)
	}
}

func TestPermissionsSummary(t *testing.T) {
	cp := CategoryPermissions{core.OutcomeAllow, core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny}
	if got := permissionsSummary("en", cp, 2); got != "Agents can read and make changes without asking. They ask you before they send and publish. They can't take risky actions. 2 services have their own settings." {
		t.Fatal(got)
	}
	for in, want := range map[string]string{"": "en", "en": "en", "EN-gb": "en", "en_US": "en", "de": "en", "ru": "en", "ru-RU": "en"} {
		if got := Locale(in); got != want {
			t.Errorf("Locale(%q) = %q", in, got)
		}
	}
}

// An ask override that records categories other than the op's current ones is judged against the op's current
// categories too: on an explicit op a category's allow doesn't reach, an ask with made-up categories (whose
// permission is ask) still opens it, so it needs the step-up.
func TestPutPermissionsOverrideCategoriesNotTheOps(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s, cons := e.s, permCons()
	v1, err := s.Create(ctx, e.ta, owner, srcPerms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, v1.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	view, err := s.Permissions(ctx, e.ta, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	// trusted-writes: read allow (which doesn't reach the explicit search), outward ask.
	body := json.RawMessage(`{"shortcut":"trusted-writes","services":{"` + string(conID("github-org")) + `":{"ops":{
		"github.search.issues":{"permission":"ask","categories":["outward"]}}}}}`)
	pv, err := s.PreviewPermissions(ctx, e.ta, body, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !pv.Widening {
		t.Fatalf("preview: an ask on an explicit op that no rule decided is a loosening: %+v", pv.WideningReasons)
	}
	if _, err := s.PutPermissions(ctx, e.ta, owner, body, cons, view.ETag, false, "en"); code(err) != problem.StepUpRequired {
		t.Fatalf("put without step-up: %v", err)
	}
	// Re-sending an override as stored, unchanged, needs nothing.
	if _, err := s.PutPermissions(ctx, e.ta, owner, body, cons, view.ETag, true, "en"); err != nil {
		t.Fatal(err)
	}
	cur, err := s.Permissions(ctx, e.ta, cons, "en")
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.PutPermissions(ctx, e.ta, owner, cur.Settings, cons, cur.ETag, false, "en")
	if err != nil || *again.Changed || *again.Widening {
		t.Fatalf("unchanged: %+v %v", again, err)
	}
}

// The policy document route judges an ask override by the op's current categories too (the store's op index), as
// the settings API does: a version whose override records made-up categories on an explicit op needs the step-up
// to activate, and says it widens.
func TestActivateOverrideCategoriesNotTheOps(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	s.UseOpCategories(func(_ context.Context, wsp core.WorkspaceID) (OpIndex, error) {
		if wsp != e.ta {
			return nil, nil
		}
		return opCategoriesOf(permCons()), nil
	})
	v1, err := s.Create(ctx, e.ta, owner, srcPerms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, v1.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	// trusted-writes: read allow (which doesn't reach the explicit search), outward ask.
	v2, err := s.Create(ctx, e.ta, owner, srcPerms+`
permissions:
  shortcut: trusted-writes
  services:
    github-org:
      ops:
        github.search.issues: { permission: ask, categories: [outward] }
`)
	if err != nil {
		t.Fatal(err)
	}
	if !v2.Widening || !slices.ContainsFunc(v2.WideningReasons, func(r string) bool { return strings.Contains(r, "github.search.issues") }) {
		t.Fatalf("v2 widening: %v %v", v2.Widening, v2.WideningReasons)
	}
	if got, err := s.Get(ctx, e.ta, v2.Version); err != nil || !got.Widening {
		t.Fatalf("get v2: %+v %v", got.WideningReasons, err)
	}
	if _, err := s.Activate(ctx, e.ta, v2.Version, owner, "", false); code(err) != problem.StepUpRequired {
		t.Fatalf("activate without step-up: %v", err)
	}
	if _, err := s.Activate(ctx, e.ta, v2.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
}

// The step-up screen gets every reason a change loosens, in full, judged as the change itself is; a stale If-Match
// gets none, and a tightening has nothing to show.
func TestStepUpDetails(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	s.UseOpCategories(func(context.Context, core.WorkspaceID) (OpIndex, error) { return opCategoriesOf(permCons()), nil })
	v1, err := s.Create(ctx, e.ta, owner, srcPerms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, v1.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	act, err := s.Active(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	// Many reasons, one made up of categories that aren't the op's: every one is listed, none cut.
	body := json.RawMessage(`{"shortcut":"full-access","high_risk_touch":"group","steering":"off","services":{"` + string(conID("github-org")) + `":{"ops":{
		"github.search.issues":{"permission":"ask","categories":["outward"]},
		"github.repo.delete":{"permission":"allow"}}}}}`)
	lines, err := s.PermissionsStepUpDetails(ctx, e.ta, body, act.ETag)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := s.PreviewPermissions(ctx, e.ta, body, permCons(), "en")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{LooseningHeading}
	for _, r := range pv.WideningReasons {
		want = append(want, "- "+r)
	}
	if !slices.Equal(lines, want) || len(lines) < 6 ||
		!slices.Contains(allByLabel(lines), "- permissions for github-org: the override of github.search.issues is looser") {
		t.Fatalf("details:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if _, err := s.PermissionsStepUpDetails(ctx, e.ta, body, `"stale"`); code(err) != problem.Conflict {
		t.Fatalf("stale If-Match: %v", err)
	}
	if lines, err := s.PermissionsStepUpDetails(ctx, e.ta, json.RawMessage(`{"shortcut":"read-only"}`), act.ETag); err != nil || lines != nil {
		t.Fatalf("tightening: %v %v", lines, err)
	}
	// Activating a version: the same, from the version's document.
	v2, err := s.Create(ctx, e.ta, owner, srcPerms+`
permissions:
  shortcut: trusted-writes
  services:
    github-org:
      ops:
        github.search.issues: { permission: ask, categories: [outward] }
`)
	if err != nil {
		t.Fatal(err)
	}
	lines, err = s.ActivationStepUpDetails(ctx, e.ta, strconv.Itoa(v2.Version), act.ETag)
	if err != nil || !slices.Equal(allByLabel(lines), []string{LooseningHeading, "- permissions for github-org: the override of github.search.issues is looser"}) {
		t.Fatalf("activation details: %q %v", lines, err)
	}
	if _, err := s.ActivationStepUpDetails(ctx, e.ta, "99", act.ETag); code(err) != problem.NotFound {
		t.Fatalf("unknown version: %v", err)
	}
}

// A change set compares the settings a version would make active with those now (a permissions item after a version
// replaces them): DraftSettings and VersionSettings give them as Permissions shows them once the version is active.
func TestStoreDraftAndVersionSettings(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s, cons := e.s, permCons()
	withPerms := srcPerms + "permissions: { read: allow, write: deny, outward: ask, high_risk: ask }\n"
	for _, src := range []string{srcPerms, withPerms} {
		draft, err := s.DraftSettings(ctx, e.ta, src)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.Create(ctx, e.ta, owner, src)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := s.VersionSettings(ctx, e.ta, v.Version)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Activate(ctx, e.ta, v.Version, owner, "", true); err != nil {
			t.Fatal(err)
		}
		view, err := s.Permissions(ctx, e.ta, cons, "en")
		if err != nil {
			t.Fatal(err)
		}
		if string(draft) != string(view.Settings) || string(stored) != string(view.Settings) {
			t.Fatalf("%q: draft %s, stored %s, active %s", src, draft, stored, view.Settings)
		}
	}
	if _, err := s.DraftSettings(ctx, e.ta, "version: ["); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a draft that doesn't parse: %v", err)
	}
	if _, err := s.VersionSettings(ctx, e.ta, 99); err == nil {
		t.Fatal("an unknown version has settings")
	}
}
