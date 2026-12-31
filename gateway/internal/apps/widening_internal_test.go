package apps

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// wideningVectors is api/testvectors/app-widening.json: the web admin's app form reads the same file, so its
// step-up decision and the patches it sends are checked against this rule, not against a copy.
type wideningVectors struct {
	Cases []struct {
		Name string `json:"name"`
		Old  struct {
			Name         string   `json:"name"`
			RedirectURIs []string `json:"redirect_uris"`
			Grants       []string `json:"grants"`
			Scopes       []string `json:"scopes"`
			Automation   string   `json:"automation"`
			Floor        string   `json:"mint_taint_floor"`
			Level        string   `json:"level"`
			Status       string   `json:"status"`
			JWKSURL      string   `json:"jwks_url"`
			Signed       bool     `json:"signed_approval_decisions"`
			MaxAge       int64    `json:"approval_max_age"` // seconds
			WithoutAgent bool     `json:"without_agent"`
		} `json:"old"`
		Patch struct {
			Name         *string         `json:"name"`
			RedirectURIs []string        `json:"redirect_uris"`
			JWKS         json.RawMessage `json:"jwks"`
			JWKSURL      *string         `json:"jwks_url"`
			Grants       []string        `json:"grants"`
			Scopes       []string        `json:"scopes"`
			Level        *core.Level     `json:"level"`
			Automation   *string         `json:"automation"`
			Floor        *core.Taint     `json:"mint_taint_floor"`
			Status       *string         `json:"status"`
			Signed       *bool           `json:"signed_approval_decisions"`
			MaxAge       *int64          `json:"approval_max_age"` // seconds; 0 is the default
			WithoutAgent *bool           `json:"without_agent"`
		} `json:"patch"`
		Reasons []string `json:"reasons"`
		Error   string   `json:"error"`
	} `json:"cases"`
}

func TestWideningVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/app-widening.json")
	if err != nil {
		t.Fatal(err)
	}
	var v wideningVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			o := c.Old
			old := spec{name: o.Name, redirects: o.RedirectURIs, jwksURL: o.JWKSURL, grants: o.Grants, scopes: o.Scopes,
				level: core.Level(o.Level), automation: core.AppAutomation(o.Automation), floor: core.Taint(o.Floor),
				status: o.Status, signed: o.Signed, maxAge: time.Duration(o.MaxAge) * time.Second}
			old.state(o.WithoutAgent, "usr_a", time.Now())
			if err := old.check(); err != nil {
				t.Fatalf("old app: %v", err)
			}
			p := c.Patch
			patch := core.AppPatch{Name: p.Name, RedirectURIs: p.RedirectURIs, JWKS: p.JWKS, JWKSURL: p.JWKSURL,
				Grants: p.Grants, Scopes: p.Scopes, Level: p.Level, MintTaintFloor: p.Floor, Status: p.Status}
			patch.SignedApprovalDecisions, patch.WithoutAgent = p.Signed, p.WithoutAgent
			if p.MaxAge != nil {
				d := time.Duration(*p.MaxAge) * time.Second
				patch.ApprovalMaxAge = &d
			}
			if p.Automation != nil {
				a := core.AppAutomation(*p.Automation)
				patch.Automation = &a
			}
			s, err := apply(old, patch, "usr_a", time.Now())
			if c.Error != "" {
				if err == nil || !strings.Contains(err.Error(), c.Error) {
					t.Fatalf("apply: %v; want %q", err, c.Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			w := widening(old, s)
			if !slices.Equal(w.Reasons, c.Reasons) || w.Widening != (len(c.Reasons) > 0) {
				t.Fatalf("reasons %q (widening %v); want %q", w.Reasons, w.Widening, c.Reasons)
			}
		})
	}
}

// A change's step-up names what it widens, item by item with its value: the scopes it adds and the setting turned on,
// not the whole new list; what the same change narrows isn't listed, and a narrowing has no lines.
func TestWideningLines(t *testing.T) {
	old := spec{name: "board", redirects: []string{"https://board.example/cb"}, grants: []string{"authorization_code"},
		scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}, level: core.LevelStandard,
		automation: core.AutomationInteractive, floor: core.TaintBase, status: StatusActive, jwksURL: "https://board.example/k"}
	on := true
	mixed, err := apply(old, core.AppPatch{SignedApprovalDecisions: &on,
		Scopes: []string{core.ScopeOpsRead, core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll}}, "usr_a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := widening(old, mixed)
	want := []string{WideningLine + "scope added: " + core.ScopeApprovalsDecide,
		WideningLine + "scope added: " + core.ScopeApprovalsReadAll, WideningLine + "signed_approval_decisions turned on"}
	if !slices.Equal(w.Lines, want) || !slices.Equal(w.Reasons, []string{"scopes added", "signed_approval_decisions turned on"}) {
		t.Fatalf("lines %q reasons %q", w.Lines, w.Reasons)
	}
	off := false
	narrow, err := apply(mixed, core.AppPatch{SignedApprovalDecisions: &off, Scopes: []string{core.ScopeOpsRead}}, "usr_a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := widening(mixed, narrow); w.Widening || len(w.Lines) != 0 {
		t.Fatalf("a narrowing: %+v", w)
	}
	floor, age := core.TaintNone, 900*time.Second
	more, err := apply(old, core.AppPatch{MintTaintFloor: &floor, ApprovalMaxAge: &age}, "usr_a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := widening(old, more); !slices.Equal(w.Lines, []string{WideningLine + "mint_taint_floor lowered: base → none",
		WideningLine + "approval_max_age raised: 300s → 900s"}) {
		t.Fatalf("values: %q", w.Lines)
	}
}
