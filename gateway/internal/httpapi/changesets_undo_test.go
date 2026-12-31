package httpapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	teamfix "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/twoperson"
)

// wideningRollback is a ChangeSetPolicy under which activating any version loosens the active one.
type wideningRollback struct{ settingsPolicy }

func (wideningRollback) ActivationWidening(context.Context, core.WorkspaceID, int) ([]string, error) {
	return []string{"rules: a rule allows more"}, nil
}

// An undo whose policy rollback the two-person rule would hold undoes nothing. Renaming the connections back first and
// then answering conflict for the held rollback would leave a set partly undone.
func TestChangeSetUndoWithHeldRollbackUndoesNothing(t *testing.T) {
	adm := &renameAdmin{id: "con_" + strings.Repeat("a", 26), label: "work"}
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		adm.c, cfg.Admin = c, adm
		tp, err := twoperson.New(twoperson.Config{Store: c.st, Audit: c.audit})
		if err != nil {
			t.Fatal(err)
		}
		cfg.TwoPerson, cfg.ChangeSetPolicy = tp, wideningRollback{settingsPolicy{c}}
	})
	c.activate("connection: work")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"}),
		item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}))
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	fx := teamfix.New(t, c.db)
	fx.Member(string(c.wsp), fx.Account("Ben"), "ben", "admin")
	fx.Exec(`UPDATE workspaces SET settings = '{"team": {"two_person": "on"}}' WHERE workspace_id = $1`, string(c.wsp)) // the rule holds from now
	active := c.activeVersion()
	c.vias.held = heldApprovalFor(c)
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	wantProblem(t, r, http.StatusConflict, problem.Conflict)
	if adm.label != "home" || c.activeVersion() != active {
		t.Fatalf("after the refused undo: label %q, active %d (was %d)", adm.label, c.activeVersion(), active)
	}
	var got gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
	for _, it := range got.Items {
		if it.Status != "applied" {
			t.Fatalf("item %d is %s after the refused undo", it.Index, it.Status)
		}
	}
}

// Undoing the set that wrote a workspace's first settings brings the defaults back, whichever way the set went: there is
// no version before it to activate, and a set shown as undone while its settings hold would say the opposite of what
// agents may do.
func TestChangeSetUndoOfTheFirstSettingsBringsTheDefaultsBack(t *testing.T) {
	for _, shortcut := range []string{"full-access", "read-only"} {
		t.Run(shortcut, func(t *testing.T) {
			var ps *policy.Store
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
				cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps, ps
			})
			settings := func() (string, core.PermissionsView) {
				v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
				if err != nil {
					t.Fatal(err)
				}
				var four struct {
					Read, Write, Outward string
					HighRisk             string `json:"high_risk"`
				}
				if err := json.Unmarshal(v.Settings, &four); err != nil {
					t.Fatal(err)
				}
				return strings.Join([]string{v.Shortcut, four.Read, four.Write, four.Outward, four.HighRisk}, " "), v
			}
			defaults, _ := settings()
			v := c.proposed(c.agentP(c.agent), item("PUT", "/v1/admin/permissions", map[string]any{"shortcut": shortcut}))
			if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
				t.Fatalf("confirm: %d %s", r.code, r.body)
			}
			if got, _ := settings(); !strings.HasPrefix(got, shortcut+" ") {
				t.Fatalf("after the set: %s", got)
			}
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
			if r.code != http.StatusOK {
				t.Fatalf("undo: %d %s", r.code, r.body)
			}
			var un gen.ChangeSet
			r.json(&un)
			got, view := settings()
			if got != defaults || view.Version == 0 || un.Status != "undone" || un.Items[0].Status != "undone" {
				t.Fatalf("after the undo: settings %q (version %d), want %q; the set is %s, its item %s", got, view.Version, defaults, un.Status, un.Items[0].Status)
			}
		})
	}
}

// meddledStore is the policy store with somebody else's change made just before it activates a version.
type meddledStore struct {
	*policy.Store
	before func()
}

func (s *meddledStore) Activate(ctx context.Context, wsp core.WorkspaceID, version int, by core.PrincipalID, ifMatch string, stepUp bool) (core.PolicyVersion, error) {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	return s.Store.Activate(ctx, wsp, version, by, ifMatch, stepUp)
}

// An undo writes over the policy it was checked against and no other. Somebody who chooses read-only while the undo is
// being confirmed, or while it runs, keeps that choice: taking the version that is active at the end for the undo's own
// would bring looser settings back over it.
func TestChangeSetUndoKeepsAChoiceMadeMeanwhile(t *testing.T) {
	for _, tc := range []struct{ name, first, when string }{
		{"first settings, during the touch", "", "touch"},
		{"first settings, during the undo", "", "undo"},
		{"an older version, during the touch", "approve-writes", "touch"},
		{"an older version, during the undo", "approve-writes", "undo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ps *meddledStore
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				ps = &meddledStore{Store: policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})}
				cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps.Store, ps.Store
			})
			ctx := context.Background()
			now := func() core.PermissionsView {
				v, err := ps.Permissions(ctx, c.wsp, nil, "en")
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			choose := func(shortcut string) {
				if _, err := ps.PutPermissions(ctx, c.wsp, c.owner, json.RawMessage(`{"shortcut":"`+shortcut+`"}`), nil, now().ETag, true, "en"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.first != "" {
				choose(tc.first)
			}
			v := c.proposed(c.agentP(c.agent), item("PUT", "/v1/admin/permissions", map[string]any{"shortcut": "full-access"}))
			if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK || now().Shortcut != "full-access" {
				t.Fatalf("confirm: %d %s; now %s", r.code, r.body, now().Shortcut)
			}
			if tc.when == "touch" {
				c.authn.StepUp = func(core.Principal, [32]byte, core.StepUpAssertion) error {
					choose("read-only")
					return nil
				}
			} else {
				ps.before = func() { choose("read-only") }
			}
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
			var got gen.ChangeSet
			c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
			if s := now().Shortcut; s != "read-only" || got.Status != "applied" || got.Items[0].Status != "applied" {
				t.Fatalf("after the undo (%d): settings %s, the set is %s, its item %s", r.code, s, got.Status, got.Items[0].Status)
			}
			wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
		})
	}
}

// A rename back writes a policy version of its own, and the rollback after it builds on that one. A change made between the
// two isn't the undo's, not even one that activates an older version and so takes no new number.
func TestChangeSetUndoKeepsAChoiceMadeAfterItsRename(t *testing.T) {
	c, adm := newRenameWorld(t)
	older := c.activate("connection: work\nmine: true").Version
	c.activate("connection: work\nother: true")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"}),
		item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}))
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	adm.renamed = func() {
		if _, err := c.pstore.Activate(context.Background(), c.wsp, older, c.owner, "", true); err != nil {
			t.Fatal(err)
		}
	}
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
	var got gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
	if c.activeVersion() != older || adm.label != "work" || got.Items[0].Status != "applied" || got.Items[1].Status != "undone" {
		t.Fatalf("active %d, want %d; label %s; items %s, %s", c.activeVersion(), older, adm.label, got.Items[0].Status, got.Items[1].Status)
	}
}

// The policy is rolled back after the undo's other steps. A change made during the touch stops the undo before any of them,
// and one made while they run stays: read again just before the rollback, it would pass for the version to roll back from.
func TestChangeSetUndoStopsBeforeAChangedPolicy(t *testing.T) {
	for _, when := range []string{"touch", "undo"} {
		t.Run(when, func(t *testing.T) {
			c, adm := newRenameWorld(t)
			v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"}),
				item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "new", "broker_group": "grp_x"}))
			if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
				t.Fatalf("confirm: %d %s", r.code, r.body)
			}
			theirs := 0
			change := func() { theirs = c.activate("connection: work\ntheirs: true").Version }
			disabled := 1
			if when == "touch" {
				disabled = 0
				c.authn.StepUp = func(core.Principal, [32]byte, core.StepUpAssertion) error { change(); return nil }
			} else {
				adm.onDisable = change
			}
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
			if theirs == 0 || c.activeVersion() != theirs || adm.disabled != disabled {
				t.Fatalf("undo: %d %s; active %d, want %d; disabled %d connections, want %d", r.code, r.body, c.activeVersion(), theirs, adm.disabled, disabled)
			}
			wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
		})
	}
}

// A change made while the set's later items run isn't the set's. Kept as the version the set left, the undo would take it for
// the set's own and roll it back with the rest.
func TestChangeSetUndoKeepsAChangeMadeWhileTheSetWasApplied(t *testing.T) {
	c, adm := newRenameWorld(t)
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"}),
		item("POST", "/v1/admin/connections/"+adm.id+"/disable", nil))
	theirs := 0
	adm.onDisable = func() { theirs = c.activate("connection: work\nmore: true\ntheirs: true").Version }
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK || theirs == 0 {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if c.activeVersion() != theirs {
		t.Fatalf("undo: %d %s; active %d, want %d", r.code, r.body, c.activeVersion(), theirs)
	}
	wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
}

// A policy item that changed nothing leaves the version it found. An undo without that record would roll back whatever was
// activated since.
func TestChangeSetUndoOfAnUnchangedPolicyKeepsALaterChange(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []"}))
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	theirs := c.activate("rules: []\ntheirs: true").Version
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	if c.activeVersion() != theirs {
		t.Fatalf("undo: %d %s; active %d, want %d", r.code, r.body, c.activeVersion(), theirs)
	}
	wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
}

// A gateway that can't write the defaults back refuses the undo, and the set stays applied.
func TestChangeSetUndoOfTheFirstPolicyWithoutDefaultsIsRefused(t *testing.T) {
	c := newCSWorld(t)
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "rules: []\nmore: true"}))
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	active := c.activeVersion()
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	wantProblem(t, r, http.StatusConflict, problem.Conflict)
	var got gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
	if active == 0 || c.activeVersion() != active || got.Items[0].Status != "applied" {
		t.Fatalf("after the refused undo: active %d (was %d), item %s", c.activeVersion(), active, got.Items[0].Status)
	}
}

// settingsInMode are a shortcut's four categories, which a setup mode may choose. It may not choose how far full access reaches
// for unknown requests, tools and sensitive text.
func settingsInMode(shortcut string) map[string]any {
	return map[string]any{"shortcut": shortcut, "unknown": "deny", "tool_definitions": "pinned", "sensitive": "hold"}
}

// Undo all of a setup mode goes back to the policy from before the mode's first change. What somebody else chose meanwhile
// isn't undone without a word: the undo stops and names it, and goes on when the person asks for that too. A choice from
// before the mode's first change stays in any case, and one made after the mode's end is never undone.
func TestSetupModeUndoNamesWhatOthersChanged(t *testing.T) {
	const theirs, first, last = "theirs", "full-access", "trusted-writes" // theirs is read-only, chosen by the owner directly
	for _, tc := range []struct {
		name  string
		steps []string
		after bool // somebody chooses read-only after the end
		asks  bool
		want  string // the settings after the undo that is asked for everything
	}{
		{"between two changes of the mode", []string{first, theirs, last}, false, true, "approve-writes"},
		{"after the mode's last change", []string{first, theirs}, false, true, "approve-writes"},
		{"before the mode's first change", []string{theirs, first}, false, false, "read-only"},
		{"by nobody", []string{first, last}, false, false, "approve-writes"},
		{"after the end", []string{first}, true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ps *policy.Store
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
				cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps, ps
			})
			now := func() core.PermissionsView {
				v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			choose := func(shortcut string) {
				if _, err := ps.PutPermissions(context.Background(), c.wsp, c.owner, json.RawMessage(`{"shortcut":"`+shortcut+`"}`), nil, now().ETag, true, "en"); err != nil {
					t.Fatal(err)
				}
			}
			choose("approve-writes")
			m := c.openMode()
			for _, s := range tc.steps {
				if s == theirs {
					choose("read-only")
					continue
				}
				if r := c.send(c.agentP(c.agent), http.MethodPut, "/v1/admin/permissions", settingsInMode(s), "If-Match", now().ETag); r.code != http.StatusOK {
					t.Fatalf("%s in the mode: %d %s", s, r.code, r.body)
				}
			}
			if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
				t.Fatalf("end: %d %s", r.code, r.body)
			}
			if tc.after {
				choose("read-only")
			}
			undo := func(body map[string]any) resp {
				return c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", body, "Kelso-Step-Up", stepUpHeader())
			}
			set := func() (v gen.ChangeSet) {
				c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+m.ChangeSet, nil).json(&v)
				return v
			}
			if tc.asks {
				left := now()
				r := undo(map[string]any{})
				wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
				if v := set(); now().Version != left.Version || v.Items[0].Status != "applied" {
					t.Fatalf("the refused undo left version %d (was %d), item %s", now().Version, left.Version, v.Items[0].Status)
				}
				if tc.after {
					wantProblem(t, undo(map[string]any{"undo_others": true}), http.StatusConflict, problem.ChangeSetStale)
					if now().Version != left.Version {
						t.Fatal("a choice made after the mode's end was undone")
					}
					return
				}
				by := set().PolicyChangesByOthers
				if by == nil || len(*by) != 1 || (*by)[0].By != string(c.owner) || *(*by)[0].Name != "The Owner" || (*by)[0].At.IsZero() ||
					(*by)[0].Lines == nil || len(*(*by)[0].Lines) == 0 {
					t.Fatalf("the set names %+v", by)
				}
				if s := string(r.body); !strings.Contains(s, "you activated version "+strconv.Itoa((*by)[0].Version)+" at 2026-12-13T") {
					t.Fatalf("the refusal doesn't say who changed what and when: %s", s)
				}
			} else if by := set().PolicyChangesByOthers; by != nil {
				t.Fatalf("nothing of others would be undone, but the set names %+v", *by)
			}
			body := map[string]any{}
			if tc.asks {
				body["undo_others"] = true
			}
			if r := undo(body); r.code != http.StatusOK || now().Shortcut != tc.want {
				t.Fatalf("undo: %d %s; settings %s, want %s", r.code, r.body, now().Shortcut, tc.want)
			}
		})
	}
}

// lateStore runs a change of the setup mode's permission settings only after meanwhile, on the policy as it is then.
type lateStore struct {
	*policy.Store
	meanwhile func()
}

func (s *lateStore) PutPermissions(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, settings json.RawMessage,
	cons []core.PermissionConnection, ifMatch string, stepUp bool, lang string) (core.PermissionsView, error) {
	if f := s.meanwhile; f != nil {
		s.meanwhile = nil
		f()
		v, err := s.Permissions(ctx, wsp, cons, lang)
		if err != nil {
			return v, err
		}
		ifMatch = v.ETag
	}
	return s.Store.PutPermissions(ctx, wsp, by, settings, cons, ifMatch, stepUp, lang)
}

// A change of the mode that finishes after the mode's end lies over what somebody chose since, which no log names. Undo all
// is refused then, also when it is asked for everything.
// The refusal says how to go on by hand.
func TestSetupModeUndoStopsAtAChangeItCannotName(t *testing.T) {
	for _, first := range []string{"approve-writes", ""} {
		t.Run(first, func(t *testing.T) { undoStopsAtAGap(t, first) })
	}
}

func undoStopsAtAGap(t *testing.T, first string) {
	ps := &lateStore{}
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		ps.Store = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
		cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps.Store, ps
	})
	now := func() core.PermissionsView {
		v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	choose := func(shortcut string) {
		if _, err := ps.Store.PutPermissions(context.Background(), c.wsp, c.owner, json.RawMessage(`{"shortcut":"`+shortcut+`"}`), nil, now().ETag, true, "en"); err != nil {
			t.Fatal(err)
		}
	}
	way := "the default settings applied: choose Balanced on the Permissions page or with kelso permissions set --shortcut trusted-writes, " +
		"and remove the rules and connection settings that setup mode added"
	if first != "" {
		choose(first)
		n := strconv.Itoa(now().Version)
		way = "policy version " + n + " was active: activate it on the Policy page or with kelso policy activate " + n + ", which also takes back what was changed in the policy since"
	}
	m := c.openMode()
	ps.meanwhile = func() {
		if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
			t.Fatalf("end: %d %s", r.code, r.body)
		}
		choose("read-only")
	}
	c.send(c.agentP(c.agent), http.MethodPut, "/v1/admin/permissions", settingsInMode("full-access"), "If-Match", now().ETag)
	left := now()
	if left.Shortcut != "full-access" {
		t.Fatalf("the late change left %s", left.Shortcut)
	}
	for _, body := range []map[string]any{{}, {"undo_others": true}} {
		r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", body, "Kelso-Step-Up", stepUpHeader())
		wantProblem(t, r, http.StatusConflict, problem.ChangeSetStale)
		if !strings.Contains(string(r.body), "the record of the policy changes has a gap") ||
			!strings.Contains(string(r.body), way) ||
			!strings.Contains(string(r.body), "kelso admin change-sets undo "+m.ChangeSet+" --item N, as numbered on the page") || now().Version != left.Version {
			t.Fatalf("undo %v: %s; version %d, was %d", body, r.body, now().Version, left.Version)
		}
	}
}

// A setup mode that made no policy version active, as it only stored one or saved the settings already in force, moves no
// policy when it is undone: taking the version from before it for the one to go back to would silently put looser settings
// over what somebody chose since.
func TestSetupModeUndoWithoutAPolicyChangeKeepsTheSettings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		during bool // somebody chooses read-only while the mode is open, not after it
		change func(c *csWorld, etag string) resp
	}{
		{"stored a version", false, storesAVersion},
		{"stored a version, chosen during the mode", true, storesAVersion},
		{"saved the settings in force", false, savesTheSame},
		{"saved the settings in force, chosen during the mode", true, savesTheSame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ps *policy.Store
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
				cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps, ps
			})
			now := func() core.PermissionsView {
				v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			choose := func(shortcut string) {
				if _, err := ps.PutPermissions(context.Background(), c.wsp, c.owner, json.RawMessage(`{"shortcut":"`+shortcut+`"}`), nil, now().ETag, true, "en"); err != nil {
					t.Fatal(err)
				}
			}
			choose("approve-writes")
			before := now().Version
			m := c.openMode()
			if r := tc.change(c, now().ETag); r.code >= 300 || now().Version != before {
				t.Fatalf("in the mode: %d %s; version %d, was %d", r.code, r.body, now().Version, before)
			}
			if tc.during {
				choose("read-only")
			}
			if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
				t.Fatalf("end: %d %s", r.code, r.body)
			}
			if !tc.during {
				choose("read-only")
			}
			left := now().Version
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
			var v gen.ChangeSet
			r.json(&v)
			if r.code != http.StatusOK || now().Shortcut != "read-only" || now().Version != left {
				t.Fatalf("undo: %d %s; settings %s, version %d, was %d", r.code, r.body, now().Shortcut, now().Version, left)
			}
			if v.Status != "undone" || len(v.Items) != 1 || v.Items[0].Status != "undone" {
				t.Fatalf("the set after the undo: %+v", v)
			}
		})
	}
}

// heldStore holds each activation for a second person, as the two-person rule does, until approved is set.
type heldStore struct {
	*policy.Store
	approved bool
}

func (s *heldStore) PutPermissions(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, settings json.RawMessage,
	cons []core.PermissionConnection, ifMatch string, stepUp bool, lang string) (core.PermissionsView, error) {
	if !s.approved {
		return core.PermissionsView{}, &core.HeldError{Approval: core.Approval{ID: "apr_held", Workspace: wsp, Op: core.OpPolicyActivate, Status: core.ApprovalPending}}
	}
	return s.Store.PutPermissions(ctx, wsp, by, settings, cons, ifMatch, stepUp, lang)
}

// A policy change of the mode that the two-person rule holds isn't made by the mode, and its log says so, with the approval.
// Shown as applied, Undo all would call it undone while it holds, once somebody approved it.
func TestSetupModeHeldChangeIsNotApplied(t *testing.T) {
	for _, during := range []bool{true, false} {
		for _, other := range []bool{true, false} { // the mode made another change too
			t.Run("approved during the mode "+strconv.FormatBool(during)+", another change "+strconv.FormatBool(other), func(t *testing.T) {
				ps := &heldStore{approved: true}
				c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
					ps.Store = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
					cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps.Store, ps
				})
				now := func() core.PermissionsView {
					v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
					if err != nil {
						t.Fatal(err)
					}
					return v
				}
				choose := func(shortcut string) {
					if _, err := ps.Store.PutPermissions(context.Background(), c.wsp, c.owner, json.RawMessage(`{"shortcut":"`+shortcut+`"}`), nil, now().ETag, true, "en"); err != nil {
						t.Fatal(err)
					}
				}
				choose("read-only")
				m := c.openMode()
				ps.approved = false
				if r := c.send(c.agentP(c.agent), http.MethodPut, "/v1/admin/permissions", settingsInMode("full-access"), "If-Match", now().ETag); r.code != http.StatusAccepted {
					t.Fatalf("in the mode: %d %s", r.code, r.body)
				}
				if other {
					if r := storesAVersion(c, ""); r.code != http.StatusCreated {
						t.Fatalf("another change: %d %s", r.code, r.body)
					}
				}
				if during {
					choose("full-access") // what the approval runs, as the opener and outside the mode
				}
				if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
					t.Fatalf("end: %d %s", r.code, r.body)
				}
				if !during {
					choose("full-access")
				}
				left := now().Version
				held := func() {
					t.Helper()
					it := c.set(m.ChangeSet).Items[0]
					if it.Status != "failed" || it.ProblemDetail == nil || !strings.Contains(*it.ProblemDetail, "held for approval apr_held") {
						t.Fatalf("the held change is shown as %+v", it)
					}
				}
				held()
				r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
				if other && r.code != http.StatusOK {
					t.Fatalf("undo: %d %s", r.code, r.body)
				} else if !other {
					wantProblem(t, r, http.StatusConflict, problem.Conflict)
				}
				// Shown as undone, the set would say that nothing of it holds.
				if s := c.set(m.ChangeSet).Status; s != "ended" {
					t.Fatalf("with its held change in force the set is %s", s)
				}
				held()
				if now().Shortcut != "full-access" || now().Version != left {
					t.Fatalf("settings %s, version %d, was %d", now().Shortcut, now().Version, left)
				}
			})
		}
	}
}

func storesAVersion(c *csWorld, _ string) resp {
	return c.send(c.agentP(c.agent), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "version: 1\nrules: []\n"})
}

func savesTheSame(c *csWorld, etag string) resp {
	return c.send(c.agentP(c.agent), http.MethodPut, "/v1/admin/permissions", map[string]any{"shortcut": "approve-writes"}, "If-Match", etag)
}

// A setup mode that began without any policy goes back to none, that is to the defaults: not to the mode's own first version,
// nor to one that somebody chose between the mode's changes.
func TestSetupModeUndoGoesBackToNoPolicy(t *testing.T) {
	for _, between := range []bool{false, true} {
		t.Run(strconv.FormatBool(between), func(t *testing.T) {
			var ps *policy.Store
			c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
				ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
				cfg.PolicyStore, cfg.ChangeSetPolicy, cfg.Permissions = ps, ps, ps
			})
			now := func() core.PermissionsView {
				v, err := ps.Permissions(context.Background(), c.wsp, nil, "en")
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			defaults := now()
			m := c.openMode()
			set := func(shortcut string) {
				if r := c.send(c.agentP(c.agent), http.MethodPut, "/v1/admin/permissions", settingsInMode(shortcut), "If-Match", now().ETag); r.code != http.StatusOK {
					t.Fatalf("%s in the mode: %d %s", shortcut, r.code, r.body)
				}
			}
			set("full-access")
			if between {
				if _, err := ps.PutPermissions(context.Background(), c.wsp, c.owner, json.RawMessage(`{"shortcut":"read-only"}`), nil, now().ETag, true, "en"); err != nil {
					t.Fatal(err)
				}
			}
			set("trusted-writes")
			if r := c.send(c.web(), http.MethodPost, "/v1/admin/setup-mode/end", nil); r.code != http.StatusOK {
				t.Fatalf("end: %d %s", r.code, r.body)
			}
			r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+m.ChangeSet+"/undo", map[string]any{"undo_others": between}, "Kelso-Step-Up", stepUpHeader())
			if got := now(); r.code != http.StatusOK || got.Shortcut != defaults.Shortcut || got.Version == 0 {
				t.Fatalf("undo: %d %s; settings %s (version %d), want the defaults, %s", r.code, r.body, got.Shortcut, got.Version, defaults.Shortcut)
			}
		})
	}
}
