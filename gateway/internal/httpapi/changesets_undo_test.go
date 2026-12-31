package httpapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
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
